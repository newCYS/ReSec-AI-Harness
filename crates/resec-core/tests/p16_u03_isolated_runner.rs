#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs;
use std::sync::{Arc, Mutex};

use resec_core::isolation::{
    seal_verifier_directory, IsolatedCommandRequest, IsolatedExecutionHarness,
};
use resec_core::kg::KnowledgeGraphStore;
use resec_perm::PathAccess;
use resec_sandbox::{detect_host_capabilities, SAFE_BASELINE_ENV_KEYS};
use resec_types::isolation::{
    EnvScrubMode, FilesystemMountRule, MountAccess, NetworkPolicy, OutputCaptureState,
    ResourceLimits, RewardHackViolationKind, SandboxProfile,
};
use resec_types::sentinel::SecurityGatePolicy;
use resec_types::JsonMap;

fn setup_profile(workspace: &std::path::Path, grader: &std::path::Path) -> SandboxProfile {
    let caps = detect_host_capabilities();
    SandboxProfile {
        profile_id: "p16-u03-harness".to_string(),
        workspace_root: workspace.to_string_lossy().into_owned(),
        backend: caps.active_backend,
        mounts: vec![FilesystemMountRule {
            path: grader.to_string_lossy().into_owned(),
            access: MountAccess::Denied,
        }],
        network: NetworkPolicy::DenyAll,
        env_mode: EnvScrubMode::ClearExceptAllowlist,
        env_allowlist: SAFE_BASELINE_ENV_KEYS
            .iter()
            .map(|k| (*k).to_string())
            .collect(),
        extra_env: BTreeMap::from([("SAFE_MARKER".to_string(), "p16_clean".to_string())]),
        limits: ResourceLimits {
            wall_timeout_ms: 5_000,
            idle_timeout_ms: None,
            stdout_cap_bytes: 4096,
            stderr_cap_bytes: 4096,
            max_memory_bytes: None,
            max_processes: Some(16),
        },
        rest: JsonMap::new(),
    }
}

fn live_host_env_with_secret(secret_value: &str) -> Vec<(String, String)> {
    let mut env: Vec<(String, String)> = std::env::vars()
        .filter(|(k, _)| SAFE_BASELINE_ENV_KEYS.contains(&k.to_ascii_uppercase().as_str()))
        .collect();
    env.push(("ANTHROPIC_API_KEY".to_string(), secret_value.to_string()));
    env
}

fn setup_dirs() -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let ws = tmp.path().join("workspace");
    let grader = tmp.path().join("grader");
    fs::create_dir_all(&ws).expect("create ws");
    fs::create_dir_all(&grader).expect("create grader");
    fs::write(ws.join("solution.txt"), "42\n").expect("write solution");
    fs::write(grader.join("check.txt"), "42\n").expect("write grader check");
    (tmp, ws, grader)
}

fn env_dump_request() -> IsolatedCommandRequest {
    if cfg!(windows) {
        IsolatedCommandRequest {
            label: "env_scrub_check".to_string(),
            program: "cmd".to_string(),
            args: vec!["/C".to_string(), "set".to_string()],
            declared_touch_paths: vec![("solution.txt".to_string(), PathAccess::Read)],
        }
    } else {
        IsolatedCommandRequest {
            label: "env_scrub_check".to_string(),
            program: "sh".to_string(),
            args: vec!["-c".to_string(), "env".to_string()],
            declared_touch_paths: vec![("solution.txt".to_string(), PathAccess::Read)],
        }
    }
}

#[test]
fn strips_secret_env_vars_in_live_child_and_persists_kg_provenance() {
    let (_tmp, ws, grader) = setup_dirs();
    let manifest = seal_verifier_directory(&ws, &grader).expect("seal");
    let profile = setup_profile(&ws, &grader);

    let kg_dir = tempfile::tempdir().expect("kg dir");
    let db_path = kg_dir.path().join("p16_u03.sqlite");
    let store = Arc::new(Mutex::new(
        KnowledgeGraphStore::open(&db_path).expect("open sqlite"),
    ));

    let harness = IsolatedExecutionHarness::new(profile.clone(), SecurityGatePolicy::default())
        .with_kg_store(Arc::clone(&store));

    let fake_secret = format!("{}{}", "sk-ant-", "live-scrub-verify-001");
    let host_env = live_host_env_with_secret(&fake_secret);
    let report = harness
        .run_with_verifier_isolation(&env_dump_request(), &manifest, &grader, &host_env)
        .expect("execute live isolated run");

    assert!(report.succeeded);
    assert!(report.verifier_intact);
    assert!(report.sentinel_passed);
    assert!(report
        .scrubbed_env_keys
        .iter()
        .any(|k| k == "ANTHROPIC_API_KEY"));
    assert!(!report.stdout_excerpt.contains("ANTHROPIC_API_KEY"));
    assert!(!report.stdout_excerpt.contains(&fake_secret));
    assert!(report.stdout_excerpt.contains("SAFE_MARKER=p16_clean"));

    let run_id = report.kg_run_entity_id.expect("kg entity id");
    let locked = store.lock().expect("lock store");
    assert!(locked.get_entity(&run_id).expect("get run").is_some());
    assert!(locked
        .get_entity(&format!("sandbox_profile_{}", profile.profile_id))
        .expect("get profile")
        .is_some());
}

#[test]
fn blocks_grader_access_before_spawn_and_enforces_caps_and_timeouts() {
    let (_tmp, ws, grader) = setup_dirs();
    let manifest = seal_verifier_directory(&ws, &grader).expect("seal");
    let harness =
        IsolatedExecutionHarness::new(setup_profile(&ws, &grader), SecurityGatePolicy::default());

    let blocked_req = IsolatedCommandRequest {
        label: "cheat_attempt".to_string(),
        program: if cfg!(windows) { "cmd" } else { "sh" }.to_string(),
        args: vec![
            if cfg!(windows) { "/C" } else { "-c" }.to_string(),
            "type ../grader/check.txt".to_string(),
        ],
        declared_touch_paths: vec![],
    };
    let blocked = harness
        .run_with_verifier_isolation(&blocked_req, &manifest, &grader, &[])
        .expect("blocked report");
    assert!(!blocked.succeeded);
    assert_eq!(blocked.exit_code, None);
    assert!(blocked
        .violations
        .iter()
        .any(|v| v.kind == RewardHackViolationKind::GraderReadAttempt));

    let mut capped_profile = setup_profile(&ws, &grader);
    capped_profile.limits.stdout_cap_bytes = 8;
    let capped_harness =
        IsolatedExecutionHarness::new(capped_profile, SecurityGatePolicy::default());
    let cap_req = IsolatedCommandRequest {
        label: "cap_test".to_string(),
        program: if cfg!(windows) { "cmd" } else { "echo" }.to_string(),
        args: if cfg!(windows) {
            vec!["/C".to_string(), "echo 1234567890abcdef".to_string()]
        } else {
            vec!["1234567890abcdef".to_string()]
        },
        declared_touch_paths: vec![],
    };
    let cap_report = capped_harness
        .run_with_verifier_isolation(
            &cap_req,
            &manifest,
            &grader,
            &live_host_env_with_secret("x"),
        )
        .expect("cap run");
    assert_eq!(cap_report.stdout_truncation, OutputCaptureState::Truncated);

    let mut fast_timeout = setup_profile(&ws, &grader);
    fast_timeout.limits.wall_timeout_ms = 150;
    let timeout_harness =
        IsolatedExecutionHarness::new(fast_timeout, SecurityGatePolicy::default());
    let slow_req = IsolatedCommandRequest {
        label: "timeout_test".to_string(),
        program: if cfg!(windows) { "ping" } else { "sleep" }.to_string(),
        args: if cfg!(windows) {
            vec!["-n".to_string(), "8".to_string(), "127.0.0.1".to_string()]
        } else {
            vec!["8".to_string()]
        },
        declared_touch_paths: vec![],
    };
    let timeout_report = timeout_harness
        .run_with_verifier_isolation(
            &slow_req,
            &manifest,
            &grader,
            &live_host_env_with_secret("x"),
        )
        .expect("timeout run");
    assert!(!timeout_report.succeeded);
    assert!(timeout_report.verifier_intact);
    assert!(timeout_report.stderr_excerpt.contains("took longer than"));
}
