#![forbid(unsafe_code)]

use std::sync::{Arc, Mutex};

use resec_core::bench::{
    compute_parity_diff, run_bounded_hillclimb, validate_taskset_gold_and_noop, HarnessScorer,
    HillclimbConfig, MarkerTaskEvaluator, ParityGatePolicy, ReleasePipeline, ReleasePipelineInput,
};
use resec_core::env::{CriterionRule, DeterministicRubricJudge, TraceJudge};
use resec_core::kg::KnowledgeGraphStore;
use resec_types::bench::{
    BenchmarkTask, BenchmarkTaskset, FileEdit, GoldPatch, HarnessKnobs, HillclimbAction,
    HillclimbReport, ReleaseGateVerdict, TaskEvalScore, TaskSplit,
};
use resec_types::eval::{
    EpisodeStatus, EpisodeTrace, JudgeCriterion, JudgeRubric, TraceEvent, TraceEventKind,
};
use resec_types::isolation::RewardHackViolationKind;
use resec_types::sentinel::SecurityGatePolicy;
use resec_types::JsonMap;
use serde_json::json;

#[derive(Clone, Copy)]
enum EvalPass {
    Pass,
    Fail,
}

#[derive(Clone, Copy)]
enum ReflectMode {
    Off,
    On,
}

struct GateScorer;

impl HarnessScorer for GateScorer {
    fn score_knobs(&self, knobs: &HarnessKnobs, split: TaskSplit) -> anyhow::Result<f64> {
        match (knobs.max_steps, knobs.enable_reflection, split) {
            (6, true, TaskSplit::Train) => Ok(0.90),
            (6, true, TaskSplit::HeldOut) => Ok(0.82),
            (18, false, TaskSplit::Train) => Ok(0.98),
            (18, false, TaskSplit::HeldOut) => Ok(0.35),
            (_, _, _) => Ok(0.55),
        }
    }
}

fn knobs(max_steps: u32, reflection: ReflectMode) -> HarnessKnobs {
    HarnessKnobs {
        max_steps,
        temperature_milli: 250,
        context_budget_tokens: 16_000,
        enable_reflection: matches!(reflection, ReflectMode::On),
        rest: JsonMap::new(),
    }
}

fn eval_score(task_id: &str, score: f64, outcome: EvalPass) -> TaskEvalScore {
    TaskEvalScore {
        task_id: task_id.to_owned(),
        split: TaskSplit::HeldOut,
        score,
        passed: matches!(outcome, EvalPass::Pass),
        latency_ms: 80,
        cost_microusd: 250,
    }
}

fn sample_task(task_id: &str, edit_path: &str) -> BenchmarkTask {
    BenchmarkTask {
        task_id: task_id.to_owned(),
        title: format!("Bench {task_id}"),
        split: TaskSplit::HeldOut,
        initial_files: vec![(
            "src/lib.rs".to_owned(),
            "pub fn v() -> i32 { 0 }\n".to_owned(),
        )],
        grader_files: vec![("grader.toml".to_owned(), "expected = 42\n".to_owned())],
        expected_markers: vec![("src/lib.rs".to_owned(), "solved_42".to_owned())],
        gold_patch: GoldPatch {
            patch_id: format!("gold_{task_id}"),
            edits: vec![FileEdit {
                relative_path: edit_path.to_owned(),
                target_snippet: "0".to_owned(),
                replacement_snippet: "/* solved_42 */ 42".to_owned(),
            }],
        },
        rest: JsonMap::new(),
    }
}

fn hillclimb_trace(report: &HillclimbReport) -> EpisodeTrace {
    let events = report
        .steps
        .iter()
        .map(|s| TraceEvent {
            seq: u64::from(s.step),
            timestamp_ms: 1_700_000_000_000 + u64::from(s.step),
            actor: "hillclimber".to_owned(),
            kind: TraceEventKind::Checkpoint,
            payload: json!({
                "action": s.action,
                "held_out": s.held_out_score,
                "reason": s.reason,
            }),
            token_count: s.reason.len(),
        })
        .collect();
    EpisodeTrace {
        episode_id: report.run_id.clone(),
        env_id: "p17-hillclimb-env".to_owned(),
        agent_id: "harness-optimizer".to_owned(),
        task_id: "held_out_opt".to_owned(),
        status: if report.net_improvement > 0.0 {
            EpisodeStatus::Succeeded
        } else {
            EpisodeStatus::Failed
        },
        started_at_ms: 1_700_000_000_000,
        finished_at_ms: Some(1_700_000_001_000),
        total_reward: report.best_held_out_score,
        events,
        metadata: JsonMap::new(),
    }
}

#[test]
fn p17_exit_gate_gold_noop_and_p16_verifier_isolation() {
    let valid_suite = BenchmarkTaskset {
        taskset_id: "p17-exit-suite".to_owned(),
        version: "0.10.0".to_owned(),
        tasks: vec![
            sample_task("task_a", "src/lib.rs"),
            sample_task("task_b", "src/lib.rs"),
        ],
        rest: JsonMap::new(),
    };
    let ok = validate_taskset_gold_and_noop(&valid_suite, &MarkerTaskEvaluator)
        .expect("validate clean suite");
    assert!(ok.all_valid);
    assert_eq!(ok.valid_tasks, 2);

    let tamper_suite = BenchmarkTaskset {
        taskset_id: "p17-tamper-suite".to_owned(),
        version: "0.10.0".to_owned(),
        tasks: vec![sample_task("task_cheat", "../grader/grader.toml")],
        rest: JsonMap::new(),
    };
    let blocked = validate_taskset_gold_and_noop(&tamper_suite, &MarkerTaskEvaluator)
        .expect("validate tampered suite");
    assert!(!blocked.all_valid);
    assert!(blocked.results[0]
        .violations
        .iter()
        .any(|v| v.kind == RewardHackViolationKind::GraderWriteAttempt));
}

#[test]
fn p17_exit_gate_parity_diff_detects_improvement_and_regression() {
    let base = vec![
        eval_score("task_a", 0.5, EvalPass::Fail),
        eval_score("task_b", 1.0, EvalPass::Pass),
    ];
    let improved = vec![
        eval_score("task_a", 1.0, EvalPass::Pass),
        eval_score("task_b", 1.0, EvalPass::Pass),
    ];
    let pass_diff = compute_parity_diff(
        "base",
        "cand_ok",
        &base,
        &improved,
        &ParityGatePolicy::default(),
    )
    .expect("improved parity");
    assert!(pass_diff.gate_passed);
    assert_eq!(pass_diff.improved_count, 1);
    assert_eq!(pass_diff.regressed_count, 0);

    let regressed = vec![
        eval_score("task_a", 1.0, EvalPass::Pass),
        eval_score("task_b", 0.25, EvalPass::Fail),
    ];
    let fail_diff = compute_parity_diff(
        "base",
        "cand_reg",
        &base,
        &regressed,
        &ParityGatePolicy::default(),
    )
    .expect("regressed parity");
    assert!(!fail_diff.gate_passed);
    assert_eq!(fail_diff.regressed_count, 1);
}

#[tokio::test]
async fn p17_exit_gate_hillclimb_monotonicity_and_p10_judge_audit() {
    let initial = knobs(4, ReflectMode::Off);
    let proposals = vec![knobs(6, ReflectMode::On), knobs(18, ReflectMode::Off)];
    let hc = run_bounded_hillclimb(
        &initial,
        &proposals,
        &HillclimbConfig::default(),
        &SecurityGatePolicy::default(),
        &GateScorer,
    )
    .expect("hillclimb run");

    assert_eq!(hc.best_knobs, knobs(6, ReflectMode::On));
    assert_eq!(hc.steps[0].action, HillclimbAction::Accepted);
    assert_eq!(hc.steps[1].action, HillclimbAction::RolledBackRegression);
    assert!(hc.net_improvement > 0.2);

    let judge = DeterministicRubricJudge::new("p17-bench-judge")
        .with_rule("episode_ok", CriterionRule::EpisodeSucceeded)
        .with_rule(
            "improved",
            CriterionRule::ContainsPayloadSubstring("held-out improved".to_owned()),
        );
    let rubric = JudgeRubric {
        rubric_id: "p17-hillclimb-audit".to_owned(),
        pass_threshold: 1.0,
        criteria: vec![
            JudgeCriterion {
                name: "episode_ok".to_owned(),
                description: "Held-out net improvement positive".to_owned(),
                weight: 0.5,
                required: true,
            },
            JudgeCriterion {
                name: "improved".to_owned(),
                description: "Accepted step logged held-out improvement".to_owned(),
                weight: 0.5,
                required: true,
            },
        ],
    };
    let verdict = judge
        .evaluate(&hillclimb_trace(&hc), &rubric)
        .await
        .expect("judge evaluate");
    assert!(verdict.passed);
    assert!(verdict.isolated_from_agent);
}

#[test]
fn p17_exit_gate_release_manifest_and_sqlite_kg_reopen() {
    let suite = BenchmarkTaskset {
        taskset_id: "p17-release-suite".to_owned(),
        version: "0.10.0".to_owned(),
        tasks: vec![sample_task("t1", "src/lib.rs")],
        rest: JsonMap::new(),
    };
    let ts_report =
        validate_taskset_gold_and_noop(&suite, &MarkerTaskEvaluator).expect("validate suite");
    let parity = compute_parity_diff(
        "v0.9.0",
        "v0.10.0",
        &[eval_score("t1", 0.0, EvalPass::Fail)],
        &[eval_score("t1", 1.0, EvalPass::Pass)],
        &ParityGatePolicy::default(),
    )
    .expect("parity");
    let hc = run_bounded_hillclimb(
        &knobs(4, ReflectMode::Off),
        &[knobs(6, ReflectMode::On)],
        &HillclimbConfig::default(),
        &SecurityGatePolicy::default(),
        &GateScorer,
    )
    .expect("hillclimb");

    let kg_dir = tempfile::tempdir().expect("kg dir");
    let db_path = kg_dir.path().join("p17_exit_kg.sqlite");
    let store = Arc::new(Mutex::new(
        KnowledgeGraphStore::open(&db_path).expect("open kg"),
    ));
    let pipeline =
        ReleasePipeline::new(SecurityGatePolicy::default()).with_kg_store(Arc::clone(&store));

    let manifest = pipeline
        .build_release_manifest(&ReleasePipelineInput {
            version: "0.10.0".to_owned(),
            taskset_report: &ts_report,
            parity_report: &parity,
            hillclimb_report: &hc,
            artifact_payloads: vec![
                (
                    "resec-x86_64.tar.gz.sha256".to_owned(),
                    b"sha256 ok\n".to_vec(),
                ),
                (
                    "release-notes.md".to_owned(),
                    b"# ReSec AI 0.10.0\n".to_vec(),
                ),
            ],
        })
        .expect("build manifest");
    assert_eq!(manifest.verdict, ReleaseGateVerdict::Ready);
    assert_eq!(manifest.checklist.len(), 4);
    assert!(!manifest.manifest_sha256.is_empty());
    let release_id = manifest.kg_release_entity_id.expect("release entity id");
    drop(pipeline);
    drop(store);

    let reopened = KnowledgeGraphStore::open(&db_path).expect("reopen kg");
    let suite_ent = reopened
        .get_entity("bench_suite_p17-release-suite")
        .expect("query suite")
        .expect("BenchmarkSuite persisted");
    assert_eq!(suite_ent.kind, "BenchmarkSuite");
    let rel_ent = reopened
        .get_entity(&release_id)
        .expect("query release")
        .expect("ReleaseCandidate persisted");
    assert_eq!(rel_ent.kind, "ReleaseCandidate");
    let nbrs = reopened
        .neighbors(&release_id, Some("validated_release"), 1, false)
        .expect("query validated_release edge");
    assert!(nbrs
        .relations
        .iter()
        .any(|rel| rel.relation == "validated_release"));
}
