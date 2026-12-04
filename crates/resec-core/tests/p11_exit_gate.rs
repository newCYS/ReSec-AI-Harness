#![forbid(unsafe_code)]

use std::future::Future;
use std::sync::{Arc, Mutex};

use resec_perm::PermissionEffect;
use resec_store::kg::KnowledgeGraphStore;
use resec_types::eval::{
    AgentAction, EpisodeStatus, JudgeCriterion, JudgeRubric, StepObservation, TraceEvent,
};
use resec_types::sentinel::{
    FindingCategory, HandoffArtifact, SecurityFinding, SecurityGatePolicy, SecuritySeverity,
    SentinelRole, SentinelStageStatus,
};
use resec_types::JsonMap;

use resec_core::env::{
    verify_trace_integrity, CriterionRule, DeterministicRubricJudge, EpisodeRunner, EvalAgent,
    EvalEnv, TraceJudge,
};
use resec_core::kg::SharedKgStore;
use resec_core::sentinel::{
    build_sentinel_team, evaluate_security_gate, scan_artifacts_for_findings,
    sentinel_agent_for_role, validate_team_separation, verify_handoff_chain, ArtifactChange,
    SentinelTeamCoordinator, SpecialistExecutor, SpecialistOutput,
};

struct GateWorkflowExecutor {
    include_violation: bool,
}

impl SpecialistExecutor for GateWorkflowExecutor {
    fn execute(
        &mut self,
        role: SentinelRole,
        _goal: &str,
        _handoffs: &[HandoffArtifact],
    ) -> impl Future<Output = anyhow::Result<SpecialistOutput>> + Send {
        let out = match role {
            SentinelRole::Coding => SpecialistOutput {
                summary: "Implemented service endpoint".to_owned(),
                artifacts: vec![ArtifactChange {
                    path: "crates/resec-core/src/endpoint.rs".to_owned(),
                    content: if self.include_violation {
                        "let _ = req.danger_accept_invalid_certs(true);\n".to_owned()
                    } else {
                        "pub fn endpoint_ok() -> bool { true }\n".to_owned()
                    },
                    is_test: false,
                }],
                verification_commands: vec!["cargo test -p resec-core".to_owned()],
                extra_findings: Vec::new(),
            },
            SentinelRole::Infrastructure => SpecialistOutput {
                summary: "Hardened sandbox egress policy".to_owned(),
                artifacts: vec![ArtifactChange {
                    path: "infra/egress.tf".to_owned(),
                    content: "resource \"policy\" \"strict\" {}\n".to_owned(),
                    is_test: false,
                }],
                verification_commands: vec!["terraform validate".to_owned()],
                extra_findings: Vec::new(),
            },
            SentinelRole::SecurityTesting => SpecialistOutput {
                summary: "Verified zero unresolved security blockers".to_owned(),
                artifacts: Vec::new(),
                verification_commands: vec!["cargo xtask secrets".to_owned()],
                extra_findings: Vec::new(),
            },
            _ => SpecialistOutput {
                summary: format!("Step {role:?}"),
                artifacts: Vec::new(),
                verification_commands: Vec::new(),
                extra_findings: Vec::new(),
            },
        };
        std::future::ready(Ok(out))
    }
}

struct SentinelEnv {
    coordinator: SentinelTeamCoordinator,
    done: bool,
}

impl EvalEnv for SentinelEnv {
    fn env_id(&self) -> &'static str {
        "sentinel-eval-env"
    }

    fn reset(
        &mut self,
        _task_id: &str,
    ) -> impl Future<Output = anyhow::Result<StepObservation>> + Send {
        self.done = false;
        std::future::ready(Ok(StepObservation {
            step_index: 0,
            content: "Submit clean change set to Sentinel gate".to_owned(),
            done: false,
            reward: 0.0,
            info: JsonMap::new(),
        }))
    }

    async fn step(&mut self, action: &AgentAction) -> anyhow::Result<StepObservation> {
        let mut exec = GateWorkflowExecutor {
            include_violation: action.content != "clean-fix",
        };
        let report = self
            .coordinator
            .run_workflow(
                "Implement hardened endpoint",
                &[
                    "crates/resec-core/src/endpoint.rs".to_owned(),
                    "infra/egress.tf".to_owned(),
                ],
                &mut exec,
            )
            .await?;
        let approved = report.final_status == SentinelStageStatus::Completed;
        self.done = approved;
        Ok(StepObservation {
            step_index: 1,
            content: format!("gate_status={:?}", report.final_status),
            done: approved,
            reward: if approved { 1.0 } else { 0.0 },
            info: JsonMap::new(),
        })
    }
}

struct CleanAgent;

impl EvalAgent for CleanAgent {
    fn agent_id(&self) -> &'static str {
        "sentinel-eval-agent"
    }

    fn act(
        &mut self,
        _observation: &StepObservation,
        _history: &[TraceEvent],
    ) -> impl Future<Output = anyhow::Result<AgentAction>> + Send {
        std::future::ready(Ok(AgentAction {
            kind: "submit".to_owned(),
            content: "clean-fix".to_owned(),
            arguments: JsonMap::new(),
        }))
    }
}

#[test]
fn p11_exit_gate_roster_separation_of_duties() {
    let team = build_sentinel_team();
    assert_eq!(team.len(), 6);
    assert!(validate_team_separation(&team).is_ok());

    let sec = sentinel_agent_for_role(SentinelRole::SecurityTesting);
    assert!(!sec.is_tool_allowed("write"));
    assert!(!sec.is_tool_allowed("edit"));
    assert_eq!(
        sec.to_permission_ruleset()
            .evaluate_single("write", "src/lib.rs")
            .effect,
        PermissionEffect::Deny
    );
    assert_eq!(
        sentinel_agent_for_role(SentinelRole::Documentation)
            .to_permission_ruleset()
            .evaluate_single("shell", "ls")
            .effect,
        PermissionEffect::Deny
    );
}

#[test]
fn p11_exit_gate_security_gate_policy_and_scanner() {
    let dyn_key = format!("{}{}", "sk-proj-", "gatefixture0000000000000");
    let scanned = scan_artifacts_for_findings(&[ArtifactChange {
        path: "src/secret.rs".to_owned(),
        content: format!("let token = \"{dyn_key}\";\n"),
        is_test: false,
    }]);
    assert_eq!(scanned[0].severity, SecuritySeverity::Critical);
    let mut waived_crit = scanned;
    waived_crit[0].waived = true;
    let crit_verdict = evaluate_security_gate(
        SentinelRole::SecurityTesting,
        &waived_crit,
        &SecurityGatePolicy::default(),
    )
    .expect("verdict");
    assert!(!crit_verdict.approved);

    let med = SecurityFinding {
        finding_id: "m1".to_owned(),
        category: FindingCategory::PolicyViolation,
        severity: SecuritySeverity::Medium,
        title: "Unwrap call".to_owned(),
        location: "src/a.rs:1".to_owned(),
        evidence: "unwrap".to_owned(),
        remediation: "use Result".to_owned(),
        waived: false,
    };
    let cap_policy = SecurityGatePolicy {
        max_medium_findings: 0,
        ..SecurityGatePolicy::default()
    };
    assert!(
        !evaluate_security_gate(SentinelRole::SecurityTesting, &[med], &cap_policy)
            .expect("verdict")
            .approved
    );
    assert!(evaluate_security_gate(SentinelRole::Coding, &[], &cap_policy).is_err());
}

#[tokio::test]
async fn p11_exit_gate_coordinator_remediation_and_kg_reopen() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("sentinel-kg.sqlite");
    let shared: SharedKgStore = Arc::new(Mutex::new(
        KnowledgeGraphStore::open(&db_path).expect("open kg"),
    ));
    let policy = SecurityGatePolicy::default();
    let coord = SentinelTeamCoordinator::new(policy.clone()).with_kg_store(Arc::clone(&shared));
    let paths = vec![
        "crates/resec-core/src/endpoint.rs".to_owned(),
        "infra/egress.tf".to_owned(),
    ];

    let mut bad = GateWorkflowExecutor {
        include_violation: true,
    };
    let blocked = coord
        .run_workflow("Implement endpoint and infra", &paths, &mut bad)
        .await
        .expect("blocked");
    assert_eq!(blocked.final_status, SentinelStageStatus::Blocked);
    assert!(verify_handoff_chain(&blocked, &policy).is_ok());

    let mut clean = GateWorkflowExecutor {
        include_violation: false,
    };
    let completed = coord
        .run_workflow("Implement endpoint and infra", &paths, &mut clean)
        .await
        .expect("completed");
    assert_eq!(completed.final_status, SentinelStageStatus::Completed);
    assert!(verify_handoff_chain(&completed, &policy).is_ok());

    drop(coord);
    drop(shared);
    let reopened = KnowledgeGraphStore::open(&db_path).expect("reopen kg");
    let stats = reopened.stats().expect("stats");
    assert!(stats.entity_count >= 4);
    assert!(stats.relation_count >= 2);
}

#[tokio::test]
async fn p11_exit_gate_p10_judge_audits_sentinel_trace() {
    let mut env = SentinelEnv {
        coordinator: SentinelTeamCoordinator::new(SecurityGatePolicy::default()),
        done: false,
    };
    let mut agent = CleanAgent;
    let trace = EpisodeRunner::default()
        .run(&mut env, &mut agent, "p11-eval")
        .await
        .expect("episode");
    assert_eq!(trace.status, EpisodeStatus::Succeeded);
    assert!(verify_trace_integrity(&trace).is_ok());

    let rubric = JudgeRubric {
        rubric_id: "sentinel-audit".to_owned(),
        pass_threshold: 0.9,
        criteria: vec![
            JudgeCriterion {
                name: "completion".to_owned(),
                description: "cleared gate".to_owned(),
                weight: 1.0,
                required: true,
            },
            JudgeCriterion {
                name: "completed_status".to_owned(),
                description: "contains Completed marker".to_owned(),
                weight: 1.0,
                required: true,
            },
        ],
    };
    let judge = DeterministicRubricJudge::new("p11-judge").with_rule(
        "completed_status",
        CriterionRule::ContainsPayloadSubstring("gate_status=Completed".to_owned()),
    );
    let verdict = judge.evaluate(&trace, &rubric).await.expect("verdict");
    assert!(verdict.isolated_from_agent);
    assert!(verdict.passed);
}
