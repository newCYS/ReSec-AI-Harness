#![forbid(unsafe_code)]

use std::future::Future;
use std::sync::{Arc, Mutex};

use resec_store::kg::KnowledgeGraphStore;
use resec_types::sentinel::{
    HandoffArtifact, SecurityGatePolicy, SentinelRole, SentinelStageStatus, SentinelWorkflowReport,
};

use resec_core::kg::SharedKgStore;
use resec_core::sentinel::{
    verify_handoff_chain, ArtifactChange, SentinelTeamCoordinator, SpecialistExecutor,
    SpecialistOutput,
};

struct ScriptedSentinelExecutor {
    insecure_mode: bool,
}

impl SpecialistExecutor for ScriptedSentinelExecutor {
    fn execute(
        &mut self,
        role: SentinelRole,
        _goal: &str,
        _handoffs: &[HandoffArtifact],
    ) -> impl Future<Output = anyhow::Result<SpecialistOutput>> + Send {
        let out = match role {
            SentinelRole::Coding => {
                let content = if self.insecure_mode {
                    let key = format!("{}{}", "sk-ant-", "testworkflow0000000000000");
                    format!("let _k = \"{key}\";\nlet _ = std::process::Command::new(\"echo\");\n")
                } else {
                    "pub fn safe_runner() -> anyhow::Result<()> { Ok(()) }\n".to_owned()
                };
                SpecialistOutput {
                    summary: "Updated runtime helper".to_owned(),
                    artifacts: vec![ArtifactChange {
                        path: "crates/resec-core/src/helper.rs".to_owned(),
                        content,
                        is_test: false,
                    }],
                    verification_commands: vec!["cargo test -p resec-core".to_owned()],
                    extra_findings: Vec::new(),
                }
            }
            SentinelRole::DevOps => SpecialistOutput {
                summary: "Updated CI workflow".to_owned(),
                artifacts: vec![ArtifactChange {
                    path: ".github/workflows/ci.yml".to_owned(),
                    content: "on: [push]\n".to_owned(),
                    is_test: false,
                }],
                verification_commands: vec!["actionlint".to_owned()],
                extra_findings: Vec::new(),
            },
            SentinelRole::SecurityTesting => SpecialistOutput {
                summary: "Completed read-only security gate review".to_owned(),
                artifacts: Vec::new(),
                verification_commands: vec!["cargo xtask secrets".to_owned()],
                extra_findings: Vec::new(),
            },
            _ => SpecialistOutput {
                summary: format!("Executed {role:?}"),
                artifacts: Vec::new(),
                verification_commands: Vec::new(),
                extra_findings: Vec::new(),
            },
        };
        std::future::ready(Ok(out))
    }
}

#[tokio::test]
async fn coordinator_blocks_insecure_changes_approves_after_remediation_and_writes_kg() {
    let shared: SharedKgStore = Arc::new(Mutex::new(KnowledgeGraphStore::in_memory().expect("kg")));
    let policy = SecurityGatePolicy::default();
    let coordinator =
        SentinelTeamCoordinator::new(policy.clone()).with_kg_store(Arc::clone(&shared));
    let paths = vec![
        "crates/resec-core/src/helper.rs".to_owned(),
        ".github/workflows/ci.yml".to_owned(),
    ];

    let mut bad_exec = ScriptedSentinelExecutor {
        insecure_mode: true,
    };
    let blocked = coordinator
        .run_workflow("Implement CI and helper fix", &paths, &mut bad_exec)
        .await
        .expect("blocked run");
    assert_eq!(blocked.final_status, SentinelStageStatus::Blocked);
    let gate = blocked.gate_verdict.as_ref().expect("gate verdict");
    assert!(!gate.approved);
    assert!(gate.blocking_findings.len() >= 2);
    assert!(verify_handoff_chain(&blocked, &policy).is_ok());

    let mut clean_exec = ScriptedSentinelExecutor {
        insecure_mode: false,
    };
    let approved = coordinator
        .run_workflow("Implement CI and helper fix", &paths, &mut clean_exec)
        .await
        .expect("clean run");
    assert_eq!(approved.final_status, SentinelStageStatus::Completed);
    assert!(approved.gate_verdict.as_ref().expect("gate").approved);
    assert!(verify_handoff_chain(&approved, &policy).is_ok());

    let stats = shared.lock().expect("lock").stats().expect("stats");
    assert!(stats.entity_count >= 4);
    assert!(stats.relation_count >= 2);
}

#[test]
fn verify_handoff_chain_rejects_forged_completed_report_without_security_gate() {
    let policy = SecurityGatePolicy::default();
    let forged = SentinelWorkflowReport {
        workflow_id: "wf-forged".to_owned(),
        goal: "Ship bypass".to_owned(),
        delegations: Vec::new(),
        gate_verdict: None,
        final_status: SentinelStageStatus::Completed,
        audit_log: Vec::new(),
    };
    let err = verify_handoff_chain(&forged, &policy).expect_err("forged report must fail");
    assert!(err.contains("without a security gate verdict"));
}
