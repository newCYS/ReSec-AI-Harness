#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use resec_sandbox::{
    build_sandboxed_process, compile_sandbox_descriptor, detect_host_capabilities,
    validate_sandbox_profile, SandboxPolicyError, SAFE_BASELINE_ENV_KEYS,
};
use resec_types::isolation::{
    EnvScrubMode, FilesystemMountRule, MountAccess, NetworkPolicy, OsSandboxBackend,
    ResourceLimits, SandboxProfile,
};
use resec_types::JsonMap;

fn base_profile(workspace: &str, backend: OsSandboxBackend) -> SandboxProfile {
    SandboxProfile {
        profile_id: "p16-sandbox-test".to_string(),
        workspace_root: workspace.to_string(),
        backend,
        mounts: vec![
            FilesystemMountRule {
                path: format!("{workspace}/src"),
                access: MountAccess::ReadWrite,
            },
            FilesystemMountRule {
                path: format!("{workspace}/grader"),
                access: MountAccess::Denied,
            },
        ],
        network: NetworkPolicy::DenyAll,
        env_mode: EnvScrubMode::ClearExceptAllowlist,
        env_allowlist: SAFE_BASELINE_ENV_KEYS
            .iter()
            .map(|k| (*k).to_string())
            .collect(),
        extra_env: BTreeMap::from([("RESEC_ISOLATED".to_string(), "1".to_string())]),
        limits: ResourceLimits::default(),
        rest: JsonMap::new(),
    }
}

#[test]
fn detects_host_capabilities_and_roundtrips_profile_json() {
    let caps = detect_host_capabilities();
    assert!(!caps.host_os.is_empty());
    assert!(caps.supports_process_group_kill);
    assert!(caps.supports_env_scrubbing);
    assert!(caps
        .enforced_controls
        .iter()
        .any(|c| c == "structural_verifier_isolation"));

    let mut profile = base_profile("/tmp/ws", caps.active_backend);
    profile
        .rest
        .insert("custom_tag".to_string(), serde_json::json!("preserved"));

    let json = serde_json::to_string(&profile).expect("serialize profile");
    let decoded: SandboxProfile = serde_json::from_str(&json).expect("deserialize profile");
    assert_eq!(decoded, profile);
}

#[test]
fn rejects_invalid_profiles_and_secret_allowlist_keys() {
    let mut bad_mount = base_profile("/tmp/ws", OsSandboxBackend::PortableProcessGroup);
    bad_mount.mounts.push(FilesystemMountRule {
        path: "/tmp/ws/../secret".to_string(),
        access: MountAccess::ReadOnly,
    });
    assert!(matches!(
        validate_sandbox_profile(&bad_mount),
        Err(SandboxPolicyError::InvalidMountPath { .. })
    ));

    let mut conflict = base_profile("/tmp/ws", OsSandboxBackend::PortableProcessGroup);
    conflict.mounts.push(FilesystemMountRule {
        path: "/tmp/ws/grader".to_string(),
        access: MountAccess::ReadWrite,
    });
    assert!(matches!(
        validate_sandbox_profile(&conflict),
        Err(SandboxPolicyError::ConflictingMount { .. })
    ));

    let mut secret_allow = base_profile("/tmp/ws", OsSandboxBackend::PortableProcessGroup);
    secret_allow
        .env_allowlist
        .push("ANTHROPIC_API_KEY".to_string());
    assert!(matches!(
        validate_sandbox_profile(&secret_allow),
        Err(SandboxPolicyError::ForbiddenEnvAllowlistKey { .. })
    ));

    let mut zero_timeout = base_profile("/tmp/ws", OsSandboxBackend::PortableProcessGroup);
    zero_timeout.limits.wall_timeout_ms = 0;
    assert_eq!(
        validate_sandbox_profile(&zero_timeout),
        Err(SandboxPolicyError::ZeroTimeout)
    );
}

#[test]
fn compiles_all_four_os_backend_descriptors_deterministically() {
    let seatbelt =
        compile_sandbox_descriptor(&base_profile("/tmp/ws", OsSandboxBackend::MacosSeatbelt))
            .expect("compile seatbelt");
    assert!(seatbelt.native_policy_text.contains("(deny default)"));
    assert!(seatbelt.native_policy_text.contains("(deny network*)"));
    assert!(seatbelt
        .native_policy_text
        .contains("(deny file-read* file-write* (subpath \"/tmp/ws/grader\"))"));

    let linux = compile_sandbox_descriptor(&base_profile(
        "/tmp/ws",
        OsSandboxBackend::LinuxLandlockSeccomp,
    ))
    .expect("compile linux");
    assert!(linux.native_policy_text.contains("\"landlock_abi\": 3"));

    let windows = compile_sandbox_descriptor(&base_profile(
        r"D:\ws",
        OsSandboxBackend::WindowsJobRestricted,
    ))
    .expect("compile windows");
    assert!(windows
        .native_policy_text
        .contains("JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE"));
    assert_eq!(windows.denied_paths, vec!["D:/ws/grader".to_string()]);

    let portable = compile_sandbox_descriptor(&base_profile(
        "/tmp/ws",
        OsSandboxBackend::PortableProcessGroup,
    ))
    .expect("compile portable");
    assert!(portable
        .native_policy_text
        .contains("\"portable_process_group\""));
}

#[test]
fn scrubs_sensitive_env_vars_while_preserving_safe_baseline() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ws = dir.path().to_string_lossy().into_owned();
    let profile = base_profile(&ws, OsSandboxBackend::PortableProcessGroup);

    let fake_key = format!("{}{}", "sk-ant-", "synthetic-test-0001");
    let host_env = vec![
        ("PATH".to_string(), "/usr/bin".to_string()),
        ("SYSTEMROOT".to_string(), r"C:\Windows".to_string()),
        ("ANTHROPIC_API_KEY".to_string(), fake_key),
        ("AWS_SECRET_ACCESS_KEY".to_string(), "aws-fake".to_string()),
        ("UNLISTED_VAR".to_string(), "dropped".to_string()),
    ];

    let (_proc, scrubbed) =
        build_sandboxed_process(&profile, "echo", &["ok".to_string()], &host_env)
            .expect("build process");

    assert!(scrubbed.contains(&"ANTHROPIC_API_KEY".to_string()));
    assert!(scrubbed.contains(&"AWS_SECRET_ACCESS_KEY".to_string()));
    assert!(scrubbed.contains(&"UNLISTED_VAR".to_string()));
    assert!(!scrubbed.contains(&"PATH".to_string()));
    assert!(!scrubbed.contains(&"SYSTEMROOT".to_string()));
}
