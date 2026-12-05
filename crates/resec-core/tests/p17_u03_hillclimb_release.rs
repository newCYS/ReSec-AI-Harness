#![forbid(unsafe_code)]

use std::sync::{Arc, Mutex};

use resec_core::bench::{
    compute_parity_diff, run_bounded_hillclimb, validate_taskset_gold_and_noop, HarnessScorer,
    HillclimbConfig, MarkerTaskEvaluator, ParityGatePolicy, ReleasePipeline, ReleasePipelineInput,
};
use resec_core::kg::KnowledgeGraphStore;
use resec_types::bench::{
    BenchmarkTask, BenchmarkTaskset, FileEdit, GoldPatch, HarnessKnobs, HillclimbAction,
    HillclimbReport, ParityDiffReport, ReleaseGateVerdict, TaskEvalScore, TaskSplit,
    TasksetValidationReport,
};
use resec_types::sentinel::SecurityGatePolicy;
use resec_types::JsonMap;

struct OverfitAwareScorer;

impl HarnessScorer for OverfitAwareScorer {
    fn score_knobs(&self, knobs: &HarnessKnobs, split: TaskSplit) -> anyhow::Result<f64> {
        match (knobs.max_steps, knobs.enable_reflection, split) {
            (8, true, TaskSplit::Train) => Ok(0.85),
            (8, true, TaskSplit::HeldOut) => Ok(0.75),
            (20, false, TaskSplit::Train) => Ok(0.99),
            (20, false, TaskSplit::HeldOut) => Ok(0.40),
            (_, _, _) => Ok(0.50),
        }
    }
}

#[derive(Clone, Copy)]
enum ReflectionSetting {
    Off,
    On,
}

fn sample_knobs(max_steps: u32, reflection: ReflectionSetting) -> HarnessKnobs {
    HarnessKnobs {
        max_steps,
        temperature_milli: 200,
        context_budget_tokens: 16_000,
        enable_reflection: matches!(reflection, ReflectionSetting::On),
        rest: JsonMap::new(),
    }
}

fn build_ready_reports() -> (TasksetValidationReport, ParityDiffReport, HillclimbReport) {
    let taskset = BenchmarkTaskset {
        taskset_id: "rel-suite-1".to_string(),
        version: "0.10.0".to_string(),
        tasks: vec![BenchmarkTask {
            task_id: "t1".to_string(),
            title: "Fix ans".to_string(),
            split: TaskSplit::HeldOut,
            initial_files: vec![(
                "src/lib.rs".to_string(),
                "pub fn a() -> i32 { 0 }".to_string(),
            )],
            grader_files: vec![("check.txt".to_string(), "ret_42".to_string())],
            expected_markers: vec![("src/lib.rs".to_string(), "ret_42".to_string())],
            gold_patch: GoldPatch {
                patch_id: "g1".to_string(),
                edits: vec![FileEdit {
                    relative_path: "src/lib.rs".to_string(),
                    target_snippet: "0".to_string(),
                    replacement_snippet: "/* ret_42 */ 42".to_string(),
                }],
            },
            rest: JsonMap::new(),
        }],
        rest: JsonMap::new(),
    };
    let ts_report = validate_taskset_gold_and_noop(&taskset, &MarkerTaskEvaluator).expect("ts");
    let base = vec![TaskEvalScore {
        task_id: "t1".to_string(),
        split: TaskSplit::HeldOut,
        score: 0.0,
        passed: false,
        latency_ms: 50,
        cost_microusd: 100,
    }];
    let cand = vec![TaskEvalScore {
        task_id: "t1".to_string(),
        split: TaskSplit::HeldOut,
        score: 1.0,
        passed: true,
        latency_ms: 40,
        cost_microusd: 90,
    }];
    let parity =
        compute_parity_diff("b", "c", &base, &cand, &ParityGatePolicy::default()).expect("p");
    let hc = run_bounded_hillclimb(
        &sample_knobs(4, ReflectionSetting::Off),
        &[sample_knobs(8, ReflectionSetting::On)],
        &HillclimbConfig::default(),
        &SecurityGatePolicy::default(),
        &OverfitAwareScorer,
    )
    .expect("hc");
    (ts_report, parity, hc)
}

#[test]
fn hillclimb_accepts_held_out_gain_and_rolls_back_train_overfit_and_reward_hack() {
    let initial = sample_knobs(4, ReflectionSetting::Off);
    let mut cheat = sample_knobs(8, ReflectionSetting::On);
    cheat
        .rest
        .insert("bypass_verifier".to_string(), serde_json::json!(true));
    let proposals = vec![
        sample_knobs(8, ReflectionSetting::On),
        sample_knobs(20, ReflectionSetting::Off),
        cheat,
    ];

    let report = run_bounded_hillclimb(
        &initial,
        &proposals,
        &HillclimbConfig::default(),
        &SecurityGatePolicy::default(),
        &OverfitAwareScorer,
    )
    .expect("run hillclimb");

    assert_eq!(report.best_knobs, sample_knobs(8, ReflectionSetting::On));
    assert!((report.best_held_out_score - 0.75).abs() < 1e-9);
    assert!((report.net_improvement - 0.25).abs() < 1e-9);
    assert_eq!(report.steps[0].action, HillclimbAction::Accepted);
    assert_eq!(
        report.steps[1].action,
        HillclimbAction::RolledBackRegression
    );
    assert_eq!(
        report.steps[2].action,
        HillclimbAction::RolledBackRewardHack
    );
}

#[test]
fn release_pipeline_emits_ready_manifest_and_blocks_on_sentinel_secret() {
    let (ts_report, parity, hc) = build_ready_reports();
    let kg_dir = tempfile::tempdir().expect("kg dir");
    let db_path = kg_dir.path().join("release.sqlite");
    let store = Arc::new(Mutex::new(KnowledgeGraphStore::open(&db_path).expect("kg")));
    let pipeline =
        ReleasePipeline::new(SecurityGatePolicy::default()).with_kg_store(Arc::clone(&store));

    let clean_manifest = pipeline
        .build_release_manifest(&ReleasePipelineInput {
            version: "0.10.0".to_string(),
            taskset_report: &ts_report,
            parity_report: &parity,
            hillclimb_report: &hc,
            artifact_payloads: vec![("resec-linux-x64.sha256".to_string(), b"ok\n".to_vec())],
        })
        .expect("ready manifest");
    assert_eq!(clean_manifest.verdict, ReleaseGateVerdict::Ready);
    assert!(clean_manifest.sentinel_approved);
    let rel_id = clean_manifest.kg_release_entity_id.expect("kg id");
    assert!(store
        .lock()
        .expect("lock")
        .get_entity(&rel_id)
        .expect("get")
        .is_some());

    let fake_key = format!("{}{}", "sk-ant-", "release-leak-fixture-0001");
    let blocked_manifest = pipeline
        .build_release_manifest(&ReleasePipelineInput {
            version: "0.10.0".to_string(),
            taskset_report: &ts_report,
            parity_report: &parity,
            hillclimb_report: &hc,
            artifact_payloads: vec![("config.json".to_string(), fake_key.into_bytes())],
        })
        .expect("blocked manifest");
    assert_eq!(blocked_manifest.verdict, ReleaseGateVerdict::Blocked);
    assert!(!blocked_manifest.sentinel_approved);
}
