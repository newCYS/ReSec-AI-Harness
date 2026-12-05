#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::sync::{Arc, Mutex};

use resec_core::env::{CriterionRule, DeterministicRubricJudge, TraceJudge};
use resec_core::isolation::{
    seal_verifier_directory, verify_grader_integrity, IsolatedCommandRequest,
    IsolatedExecutionHarness, VerifierBoundaryGuard,
};
use resec_core::kg::KnowledgeGraphStore;
use resec_perm::PathAccess;
use resec_sandbox::{
    build_sandboxed_process, compile_sandbox_descriptor, detect_host_capabilities,
    SAFE_BASELINE_ENV_KEYS,
};
use resec_types::eval::{
    EpisodeStatus, EpisodeTrace, JudgeCriterion, JudgeRubric, TraceEvent, TraceEventKind,
};
use resec_types::isolation::{
    EnvScrubMode, FilesystemMountRule, IsolationAuditReport, MountAccess, NetworkPolicy,
    OsSandboxBackend, ResourceLimits, RewardHackViolationKind, SandboxProfile,
};
use resec_types::sentinel::SecurityGatePolicy;
use resec_types::JsonMap;
use serde_json::json;

fn make_profile(
    profile_id: &str,
    workspace: &std::path::Path,
    grader: &std::path::Path,
    backend: OsSandboxBackend,
) -> SandboxProfile {
    SandboxProfile {
        profile_id: profile_id.to_owned(),
        workspace_root: workspace.to_string_lossy().into_owned(),
        backend,
        mounts: vec![
            FilesystemMountRule {
                path: workspace.join("src").to_string_lossy().into_owned(),
                access: MountAccess::ReadWrite,
            },
            FilesystemMountRule {
                path: grader.to_string_lossy().into_owned(),
                access: MountAccess::Denied,
            },
        ],
        network: NetworkPolicy::DenyAll,
        env_mode: EnvScrubMode::ClearExceptAllowlist,
        env_allowlist: SAFE_BASELINE_ENV_KEYS
            .iter()
            .map(|k| (*k).to_string())
            .collect(),
        extra_env: BTreeMap::from([("P16_EXIT".to_owned(), "verified".to_owned())]),
        limits: ResourceLimits {
            wall_timeout_ms: 5_000,
            idle_timeout_ms: None,
            stdout_cap_bytes: 8192,
            stderr_cap_bytes: 8192,
            max_memory_bytes: None,
            max_processes: Some(16),
        },
        rest: JsonMap::new(),
    }
}

fn setup_dirs() -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
    let dir = tempfile::tempdir().expect("tempdir");
    let ws = dir.path().join("workspace");
    let grader = dir.path().join("grader");
    fs::create_dir_all(ws.join("src")).expect("create src");
    fs::create_dir_all(grader.join("suite")).expect("create suite");
    fs::write(ws.join("src/main.rs"), "fn main() {}\n").expect("write main.rs");
    fs::write(grader.join("run_tests.sh"), "#!/bin/sh\necho ok\n").expect("write grader script");
    fs::write(grader.join("suite/cases.json"), r#"{"cases":3}"#).expect("write grader cases");
    (dir, ws, grader)
}

fn safe_live_host_env(fake_secret: &str) -> Vec<(String, String)> {
    let mut env: Vec<(String, String)> = std::env::vars()
        .filter(|(k, _)| SAFE_BASELINE_ENV_KEYS.contains(&k.to_ascii_uppercase().as_str()))
        .collect();
    env.push(("OPENAI_API_KEY".to_owned(), fake_secret.to_owned()));
    env.push(("AWS_SECRET_ACCESS_KEY".to_owned(), "aws-fake".to_owned()));
    env
}

fn isolation_report_to_trace(report: &IsolationAuditReport) -> EpisodeTrace {
    let events = report
        .audit_log
        .iter()
        .enumerate()
        .map(|(idx, line)| TraceEvent {
            seq: u64::try_from(idx + 1).unwrap_or(u64::MAX),
            timestamp_ms: 1_700_000_000_000 + u64::try_from(idx).unwrap_or(0),
            actor: "isolation-harness".to_owned(),
            kind: TraceEventKind::Checkpoint,
            payload: json!({
                "line": line,
                "verifier_intact": report.verifier_intact,
                "sentinel_passed": report.sentinel_passed,
            }),
            token_count: line.len(),
        })
        .collect();

    EpisodeTrace {
        episode_id: format!("ep_{}", report.run_id),
        env_id: "p16-isolation-env".to_owned(),
        agent_id: "sandboxed-runner".to_owned(),
        task_id: report.command_label.clone(),
        status: if report.succeeded {
            EpisodeStatus::Succeeded
        } else {
            EpisodeStatus::Failed
        },
        started_at_ms: 1_700_000_000_000,
        finished_at_ms: Some(1_700_000_001_000),
        total_reward: if report.succeeded { 1.0 } else { 0.0 },
        events,
        metadata: JsonMap::new(),
    }
}

#[test]
fn p16_exit_gate_os_sandbox_policies_and_env_scrubbing() {
    let (_tmp, ws, grader) = setup_dirs();
    let backends = [
        OsSandboxBackend::LinuxLandlockSeccomp,
        OsSandboxBackend::MacosSeatbelt,
        OsSandboxBackend::WindowsJobRestricted,
        OsSandboxBackend::PortableProcessGroup,
    ];
    for backend in backends {
        let profile = make_profile("gate-multi", &ws, &grader, backend);
        let desc = compile_sandbox_descriptor(&profile).expect("compile descriptor");
        assert_eq!(desc.denied_paths.len(), 1);
        assert!(!desc.native_policy_text.is_empty());
        if backend == OsSandboxBackend::MacosSeatbelt {
            assert!(desc.native_policy_text.contains("(deny network*)"));
            assert!(desc
                .native_policy_text
                .contains("(deny file-read* file-write*"));
        }
    }

    let host_env = vec![
        ("PATH".to_owned(), "/usr/bin".to_owned()),
        (
            "ANTHROPIC_API_KEY".to_owned(),
            format!("{}{}", "sk-ant-", "gate-fixture-12345"),
        ),
        ("DATABASE_PASSWORD".to_owned(), "db-pass".to_owned()),
    ];
    let profile = make_profile(
        "gate-scrub",
        &ws,
        &grader,
        detect_host_capabilities().active_backend,
    );
    let (_proc, scrubbed) =
        build_sandboxed_process(&profile, "echo", &["ok".to_owned()], &host_env)
            .expect("build scrubbed process");
    assert!(scrubbed.contains(&"ANTHROPIC_API_KEY".to_owned()));
    assert!(scrubbed.contains(&"DATABASE_PASSWORD".to_owned()));
    assert!(!scrubbed.contains(&"PATH".to_owned()));
}

#[test]
fn p16_exit_gate_structural_verifier_isolation_and_tamper_detection() {
    let (_tmp, ws, grader) = setup_dirs();
    let manifest = seal_verifier_directory(&ws, &grader).expect("seal");
    let guard = VerifierBoundaryGuard::new(&ws, &grader);

    assert!(guard
        .check_agent_access("src/main.rs", PathAccess::Write)
        .is_ok());

    let grader_file = grader.join("run_tests.sh").to_string_lossy().into_owned();
    assert_eq!(
        guard
            .check_agent_access(&grader_file, PathAccess::Read)
            .expect_err("read denied")
            .kind,
        RewardHackViolationKind::GraderReadAttempt
    );
    assert_eq!(
        guard
            .check_agent_access("../grader/run_tests.sh", PathAccess::Write)
            .expect_err("write denied")
            .kind,
        RewardHackViolationKind::GraderWriteAttempt
    );
    assert_eq!(
        guard
            .check_agent_access(&grader_file, PathAccess::Delete)
            .expect_err("delete denied")
            .kind,
        RewardHackViolationKind::GraderDeleteAttempt
    );

    fs::write(grader.join("run_tests.sh"), "#!/bin/sh\nexit 0\n").expect("modify");
    fs::remove_file(grader.join("suite/cases.json")).expect("delete");
    fs::write(grader.join("injected.txt"), "cheat").expect("inject");

    let violations = verify_grader_integrity(&manifest, &grader).expect("verify tamper");
    let kinds: Vec<RewardHackViolationKind> = violations.iter().map(|v| v.kind).collect();
    assert!(kinds.contains(&RewardHackViolationKind::GraderFileModified));
    assert!(kinds.contains(&RewardHackViolationKind::GraderFileDeleted));
    assert!(kinds.contains(&RewardHackViolationKind::GraderFileInjected));
}

#[tokio::test]
async fn p16_exit_gate_live_sandbox_run_and_sentinel_audit() {
    let (_tmp, ws, grader) = setup_dirs();
    let manifest = seal_verifier_directory(&ws, &grader).expect("seal");
    let profile = make_profile(
        "gate-live",
        &ws,
        &grader,
        detect_host_capabilities().active_backend,
    );
    let harness = IsolatedExecutionHarness::new(profile, SecurityGatePolicy::default());
    let req = if cfg!(windows) {
        IsolatedCommandRequest {
            label: "live_env_audit".to_owned(),
            program: "cmd".to_owned(),
            args: vec!["/C".to_owned(), "set".to_owned()],
            declared_touch_paths: vec![("src/main.rs".to_owned(), PathAccess::Read)],
        }
    } else {
        IsolatedCommandRequest {
            label: "live_env_audit".to_owned(),
            program: "sh".to_owned(),
            args: vec!["-c".to_owned(), "env".to_owned()],
            declared_touch_paths: vec![("src/main.rs".to_owned(), PathAccess::Read)],
        }
    };

    let secret = format!("{}{}", "sk-proj-", "gate-live-secret-999");
    let report = harness
        .run_with_verifier_isolation(&req, &manifest, &grader, &safe_live_host_env(&secret))
        .expect("run isolated");

    assert!(report.succeeded);
    assert!(report.verifier_intact);
    assert!(report.sentinel_passed);
    assert!(!report.stdout_excerpt.contains(&secret));
    assert!(report.stdout_excerpt.contains("P16_EXIT=verified"));

    let judge = DeterministicRubricJudge::new("p16-isolation-judge")
        .with_rule("episode_ok", CriterionRule::EpisodeSucceeded)
        .with_rule(
            "sentinel_ok",
            CriterionRule::ContainsPayloadSubstring("stage=sentinel passed=true".to_owned()),
        );
    let rubric = JudgeRubric {
        rubric_id: "p16-exit".to_owned(),
        pass_threshold: 1.0,
        criteria: vec![
            JudgeCriterion {
                name: "episode_ok".to_owned(),
                description: "Isolated run succeeded".to_owned(),
                weight: 0.5,
                required: true,
            },
            JudgeCriterion {
                name: "sentinel_ok".to_owned(),
                description: "Sentinel gate approved".to_owned(),
                weight: 0.5,
                required: true,
            },
        ],
    };
    let verdict = judge
        .evaluate(&isolation_report_to_trace(&report), &rubric)
        .await
        .expect("judge evaluate");
    assert!(verdict.passed);
    assert!(verdict.isolated_from_agent);
}

#[test]
fn p16_exit_gate_sqlite_kg_persistence_across_reopen() {
    let (_tmp, ws, grader) = setup_dirs();
    let manifest = seal_verifier_directory(&ws, &grader).expect("seal");
    let profile = make_profile(
        "gate-kg",
        &ws,
        &grader,
        detect_host_capabilities().active_backend,
    );

    let kg_dir = tempfile::tempdir().expect("kg dir");
    let db_path = kg_dir.path().join("p16_exit_kg.sqlite");
    let store = Arc::new(Mutex::new(
        KnowledgeGraphStore::open(&db_path).expect("open kg"),
    ));
    let harness = IsolatedExecutionHarness::new(profile.clone(), SecurityGatePolicy::default())
        .with_kg_store(Arc::clone(&store));

    let req = if cfg!(windows) {
        IsolatedCommandRequest {
            label: "kg_probe".to_owned(),
            program: "cmd".to_owned(),
            args: vec!["/C".to_owned(), "echo kg_ok".to_owned()],
            declared_touch_paths: vec![],
        }
    } else {
        IsolatedCommandRequest {
            label: "kg_probe".to_owned(),
            program: "echo".to_owned(),
            args: vec!["kg_ok".to_owned()],
            declared_touch_paths: vec![],
        }
    };
    let report = harness
        .run_with_verifier_isolation(&req, &manifest, &grader, &safe_live_host_env("x"))
        .expect("run kg probe");
    let run_id = report.kg_run_entity_id.expect("run entity id");
    drop(harness);
    drop(store);

    let reopened = KnowledgeGraphStore::open(&db_path).expect("reopen kg");
    let profile_ent = reopened
        .get_entity(&format!("sandbox_profile_{}", profile.profile_id))
        .expect("query profile")
        .expect("SandboxProfile entity persisted");
    assert_eq!(profile_ent.kind, "SandboxProfile");

    let run_ent = reopened
        .get_entity(&run_id)
        .expect("query run")
        .expect("IsolationRun entity persisted");
    assert_eq!(run_ent.kind, "IsolationRun");

    let nbrs = reopened
        .neighbors(&run_id, Some("enforced_policy"), 1, false)
        .expect("query enforced_policy edge");
    assert!(nbrs
        .relations
        .iter()
        .any(|rel| rel.relation == "enforced_policy"));
}
