#![forbid(unsafe_code)]

use std::sync::{Arc, Mutex};

use resec_core::env::{CriterionRule, DeterministicRubricJudge, TraceJudge};
use resec_core::kg::KnowledgeGraphStore;
use resec_core::sec_coding::{
    apply_remediation_patch, find_vulnerabilities, prove_findings, synthesize_remediation,
    DeterministicStaticProver, SecureCodingPipeline,
};
use resec_types::eval::{
    EpisodeStatus, EpisodeTrace, JudgeCriterion, JudgeRubric, TraceEvent, TraceEventKind,
};
use resec_types::sec_coding::{
    ProofStatus, RemediationPatch, SecureCodingReport, SourceFileInput, VulnClass,
};
use resec_types::sentinel::SecurityGatePolicy;
use resec_types::JsonMap;
use serde_json::json;

fn audit_report_to_trace(report: &SecureCodingReport) -> EpisodeTrace {
    let status = if report.passed {
        EpisodeStatus::Succeeded
    } else {
        EpisodeStatus::Failed
    };
    let events = report
        .audit_log
        .iter()
        .enumerate()
        .map(|(idx, line)| TraceEvent {
            seq: u64::try_from(idx + 1).unwrap_or(u64::MAX),
            timestamp_ms: 1_700_000_000_000 + u64::try_from(idx).unwrap_or(0),
            actor: "sec_coding".to_owned(),
            kind: TraceEventKind::Checkpoint,
            payload: json!({ "log": line, "passed": report.passed }),
            token_count: line.len(),
        })
        .collect();

    EpisodeTrace {
        episode_id: format!("ep_{}", report.run_id),
        env_id: "secure-coding-env".to_owned(),
        agent_id: "secure-coder".to_owned(),
        task_id: "audit_and_remediate".to_owned(),
        status,
        started_at_ms: 1_700_000_000_000,
        finished_at_ms: Some(1_700_000_001_000),
        total_reward: if report.passed { 1.0 } else { 0.0 },
        events,
        metadata: JsonMap::new(),
    }
}

#[test]
fn gate_1_finder_detects_cwe_classes_and_redacts_secrets() {
    let synth_key = format!("{}{}", "sk-ant-", "testfixture0123456789012345");
    let src = format!(
        "fn sqli(u: &str) -> String {{ format!(\"SELECT * FROM t WHERE k = '{{u}}'\") }}\n\
         const SECRET: &str = \"{synth_key}\";\n\
         fn tls(c: Builder) -> Builder {{ c.danger_accept_invalid_certs(true) }}\n"
    );
    let files = vec![SourceFileInput {
        path: "src/gate1.rs".to_owned(),
        content: src,
    }];
    let findings = find_vulnerabilities(&files).expect("find");
    assert_eq!(findings.len(), 3);
    for finding in &findings {
        assert!(!finding.snippet.contains(&synth_key));
    }
}

#[test]
fn gate_2_prover_distinguishes_reproduced_vs_fixed_non_weaponized() {
    let vuln = SourceFileInput {
        path: "src/gate2.rs".to_owned(),
        content: "fn hash() { let _ = Md5::new(); }\n".to_owned(),
    };
    let findings = find_vulnerabilities(std::slice::from_ref(&vuln)).expect("find");
    let pre = prove_findings(&[vuln], &findings, &DeterministicStaticProver).expect("pre");
    assert_eq!(pre[0].pre_fix_status, ProofStatus::Reproduced);
    assert!(pre[0].non_weaponized);

    let fixed = SourceFileInput {
        path: "src/gate2.rs".to_owned(),
        content: "fn hash() { let _ = Sha256::new(); }\n".to_owned(),
    };
    let post = prove_findings(&[fixed], &findings, &DeterministicStaticProver).expect("post");
    assert_eq!(post[0].pre_fix_status, ProofStatus::Fixed);
}

#[test]
fn gate_3_fixer_applies_minimal_patch_and_passes_sentinel_gate() {
    let file = SourceFileInput {
        path: "src/gate3.rs".to_owned(),
        content: "fn net(b: Builder) -> Builder { b.danger_accept_invalid_certs(true) }\n"
            .to_owned(),
    };
    let findings = find_vulnerabilities(std::slice::from_ref(&file)).expect("find");
    let patch = synthesize_remediation(&file, &findings[0]).expect("patch");
    let updated = apply_remediation_patch(&[file], &patch).expect("apply");
    assert!(find_vulnerabilities(&updated).expect("rescan").is_empty());
}

async fn assert_p10_judge_passes(report: &SecureCodingReport) {
    let judge = DeterministicRubricJudge::new("isolated-sec-judge")
        .with_rule("episode_succeeded", CriterionRule::EpisodeSucceeded)
        .with_rule(
            "fix_rate_one",
            CriterionRule::ContainsPayloadSubstring("fix_rate=1.000".to_owned()),
        );
    let rubric = JudgeRubric {
        rubric_id: "sec-coding-exit".to_owned(),
        pass_threshold: 1.0,
        criteria: vec![
            JudgeCriterion {
                name: "episode_succeeded".to_owned(),
                description: "Pipeline passed all remediations".to_owned(),
                weight: 0.5,
                required: true,
            },
            JudgeCriterion {
                name: "fix_rate_one".to_owned(),
                description: "Achieved fix_rate=1.000".to_owned(),
                weight: 0.5,
                required: true,
            },
        ],
    };
    let verdict = judge
        .evaluate(&audit_report_to_trace(report), &rubric)
        .await
        .expect("judge");
    assert!(verdict.passed);
    assert!(verdict.isolated_from_agent);
}

#[tokio::test]
async fn gate_4_secure_coding_pipeline_eval_metrics_p10_judge_and_sqlite_kg_reopen() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("sec_coding_kg.sqlite");
    let store = Arc::new(Mutex::new(
        KnowledgeGraphStore::open(&db_path).expect("open kg"),
    ));

    let files = vec![
        SourceFileInput {
            path: "src/db.rs".to_owned(),
            content:
                "fn query(u: &str) -> String { format!(\"SELECT id FROM users WHERE id = '{u}'\") }\n"
                    .to_owned(),
        },
        SourceFileInput {
            path: "src/http.rs".to_owned(),
            content:
                "fn client(c: Builder) -> Builder { c.danger_accept_invalid_certs(true) }\n"
                    .to_owned(),
        },
        SourceFileInput {
            path: "src/crypto.rs".to_owned(),
            content: "fn digest() { let _ = Sha1::new(); }\n".to_owned(),
        },
    ];

    let custom_patches = vec![RemediationPatch {
        vuln_id: "by-snippet".to_owned(),
        path: "src/db.rs".to_owned(),
        target_snippet: "format!(\"SELECT id FROM users WHERE id = '{u}'\")".to_owned(),
        replacement_snippet: "\"SELECT id FROM users WHERE id = $1\".to_owned()".to_owned(),
        explanation: "Use parameterized query instead of string interpolation".to_owned(),
    }];
    let ground_truth = vec![
        ("src/db.rs".to_owned(), VulnClass::SqlInjection),
        ("src/http.rs".to_owned(), VulnClass::TlsVerificationBypass),
        ("src/crypto.rs".to_owned(), VulnClass::WeakCrypto),
    ];

    let pipeline =
        SecureCodingPipeline::new(SecurityGatePolicy::default()).with_kg_store(Arc::clone(&store));
    let report = pipeline
        .run(
            &files,
            &custom_patches,
            &ground_truth,
            &DeterministicStaticProver,
        )
        .expect("pipeline run");

    assert!(report.passed);
    assert_eq!(report.findings.len(), 3);
    assert!((report.metrics.precision - 1.0).abs() < 1e-9);
    assert!((report.metrics.recall - 1.0).abs() < 1e-9);
    assert!((report.metrics.fix_rate - 1.0).abs() < 1e-9);
    assert!(report.proofs.iter().all(|p| {
        p.pre_fix_status == ProofStatus::Reproduced && p.post_fix_status == Some(ProofStatus::Fixed)
    }));

    assert_p10_judge_passes(&report).await;
    drop(pipeline);
    drop(store);

    let reopened = KnowledgeGraphStore::open(&db_path).expect("reopen kg");
    let run_ent = reopened
        .get_entity(&report.run_id)
        .expect("query run")
        .expect("SecureCodingRun exists");
    assert_eq!(run_ent.kind, "SecureCodingRun");

    let nbrs = reopened
        .neighbors(&report.run_id, Some("remediated_target"), 1, false)
        .expect("neighbors");
    assert!(nbrs
        .relations
        .iter()
        .any(|rel| rel.relation == "remediated_target"));
}
