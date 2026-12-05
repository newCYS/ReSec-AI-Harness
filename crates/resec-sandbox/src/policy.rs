#![forbid(unsafe_code)]

//! Multi-platform OS sandbox policy validation, native descriptor compilation,
//! and environment-scrubbed [`Process`] construction.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::time::Duration;

use resec_types::isolation::{
    CompiledSandboxDescriptor, EnvScrubMode, MountAccess, NetworkPolicy, OsSandboxBackend,
    OsSandboxCapabilityReport, SandboxProfile,
};

use crate::process::Process;

/// Case-insensitive substrings identifying sensitive host environment keys
/// that must never leak into an untrusted child process.
pub const SENSITIVE_ENV_PATTERNS: &[&str] = &[
    "KEY",
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "CREDENTIAL",
    "AUTH",
    "COOKIE",
    "SESSION",
];

/// Baseline non-secret OS environment keys commonly required for child execution.
pub const SAFE_BASELINE_ENV_KEYS: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "LANG",
    "LC_ALL",
    "TZ",
    "TERM",
    "TMP",
    "TEMP",
    "TMPDIR",
    "SYSTEMROOT",
    "COMSPEC",
    "PATHEXT",
    "WINDIR",
];

const EXTRA_SENSITIVE_PREFIXES: &[&str] = &[
    "RESEC_",
    "ANTHROPIC_",
    "OPENAI_",
    "GEMINI_",
    "AWS_",
    "AZURE_",
];

/// Errors returned during sandbox policy validation or compilation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SandboxPolicyError {
    /// `profile.workspace_root` was empty or whitespace-only.
    #[error("sandbox profile `{0}` cannot have an empty workspace_root")]
    EmptyWorkspaceRoot(String),
    /// `profile.profile_id` was empty or whitespace-only.
    #[error("sandbox profile_id cannot be empty")]
    EmptyProfileId,
    /// `wall_timeout_ms` was zero.
    #[error("sandbox profile must specify wall_timeout_ms > 0")]
    ZeroTimeout,
    /// `stdout_cap_bytes` or `stderr_cap_bytes` was zero.
    #[error("sandbox profile must specify non-zero stdout_cap_bytes and stderr_cap_bytes")]
    ZeroOutputCap,
    /// Mount rule contained an empty path, `NUL` byte, or `..` traversal segment.
    #[error("invalid mount path `{path}`: {reason}")]
    InvalidMountPath {
        /// Offending path string.
        path: String,
        /// Validation failure description.
        reason: String,
    },
    /// Same normalized path appeared with conflicting mount access modes.
    #[error("conflicting duplicate mount rules for path `{path}`")]
    ConflictingMount {
        /// Normalized duplicate path.
        path: String,
    },
    /// A sensitive credential environment variable key was placed on `env_allowlist`.
    #[error("forbidden sensitive key `{key}` in sandbox env_allowlist")]
    ForbiddenEnvAllowlistKey {
        /// Disallowed environment variable name.
        key: String,
    },
    /// Target program or arguments violated pre-spawn safety checks.
    #[error("sandboxed program `{program}` blocked: {reason}")]
    ProgramBlocked {
        /// Requested executable name.
        program: String,
        /// Reason execution was refused.
        reason: String,
    },
}

/// Detect the active host OS sandbox capabilities and enforceable controls.
#[must_use]
pub fn detect_host_capabilities() -> OsSandboxCapabilityReport {
    let active_backend = host_native_backend();
    let enforced_controls = vec![
        "closed_stdin".to_string(),
        "wall_timeout".to_string(),
        "idle_timeout".to_string(),
        "stdout_stderr_caps".to_string(),
        "process_group_or_job_kill".to_string(),
        "env_scrubbing".to_string(),
        "structural_verifier_isolation".to_string(),
    ];
    let advisory_controls = vec![
        "linux_landlock_seccomp_descriptor".to_string(),
        "macos_seatbelt_sbpl_descriptor".to_string(),
        "windows_job_restricted_descriptor".to_string(),
    ];
    OsSandboxCapabilityReport {
        host_os: std::env::consts::OS.to_string(),
        active_backend,
        enforced_controls,
        advisory_controls,
        supports_process_group_kill: true,
        supports_env_scrubbing: true,
    }
}

/// Validate a declarative [`SandboxProfile`] before descriptor compilation or spawn.
///
/// # Errors
///
/// Returns [`SandboxPolicyError`] when IDs, workspace root, deadlines, caps,
/// mount rules, or environment allowlists violate fail-closed safety invariants.
pub fn validate_sandbox_profile(profile: &SandboxProfile) -> Result<(), SandboxPolicyError> {
    if profile.profile_id.trim().is_empty() {
        return Err(SandboxPolicyError::EmptyProfileId);
    }
    if profile.workspace_root.trim().is_empty() {
        return Err(SandboxPolicyError::EmptyWorkspaceRoot(
            profile.profile_id.clone(),
        ));
    }
    validate_path_string(&profile.workspace_root)?;
    if profile.limits.wall_timeout_ms == 0 {
        return Err(SandboxPolicyError::ZeroTimeout);
    }
    if profile.limits.stdout_cap_bytes == 0 || profile.limits.stderr_cap_bytes == 0 {
        return Err(SandboxPolicyError::ZeroOutputCap);
    }

    let mut seen_mounts: BTreeMap<String, MountAccess> = BTreeMap::new();
    for rule in &profile.mounts {
        let normalized = validate_path_string(&rule.path)?;
        if let Some(prev) = seen_mounts.get(&normalized) {
            if *prev != rule.access {
                return Err(SandboxPolicyError::ConflictingMount { path: normalized });
            }
        } else {
            seen_mounts.insert(normalized, rule.access);
        }
    }

    for key in &profile.env_allowlist {
        let trimmed = key.trim();
        if !trimmed.is_empty() && is_sensitive_env_key(trimmed) {
            return Err(SandboxPolicyError::ForbiddenEnvAllowlistKey {
                key: trimmed.to_string(),
            });
        }
    }
    Ok(())
}

/// Compile a validated [`SandboxProfile`] into an OS-specific [`CompiledSandboxDescriptor`].
///
/// # Errors
///
/// Returns [`SandboxPolicyError`] if `profile` fails [`validate_sandbox_profile`].
pub fn compile_sandbox_descriptor(
    profile: &SandboxProfile,
) -> Result<CompiledSandboxDescriptor, SandboxPolicyError> {
    validate_sandbox_profile(profile)?;

    let mut denied_paths = Vec::new();
    let mut writable_paths = Vec::new();
    let mut readonly_paths = Vec::new();

    for rule in &profile.mounts {
        let normalized = normalize_slashes(&rule.path);
        match rule.access {
            MountAccess::Denied => denied_paths.push(normalized),
            MountAccess::ReadWrite => writable_paths.push(normalized),
            MountAccess::ReadOnly => readonly_paths.push(normalized),
        }
    }
    denied_paths.sort();
    denied_paths.dedup();
    writable_paths.sort();
    writable_paths.dedup();
    readonly_paths.sort();
    readonly_paths.dedup();

    let effective_env_allowlist = normalize_allowlist(&profile.env_allowlist);
    let native_policy_text = match profile.backend {
        OsSandboxBackend::MacosSeatbelt => {
            render_seatbelt_profile(profile, &denied_paths, &writable_paths, &readonly_paths)
        }
        OsSandboxBackend::LinuxLandlockSeccomp => {
            render_linux_descriptor(profile, &denied_paths, &writable_paths, &readonly_paths)
        }
        OsSandboxBackend::WindowsJobRestricted => {
            render_windows_descriptor(profile, &denied_paths, &writable_paths, &readonly_paths)
        }
        OsSandboxBackend::PortableProcessGroup => {
            render_portable_descriptor(profile, &denied_paths, &writable_paths, &readonly_paths)
        }
    };

    Ok(CompiledSandboxDescriptor {
        profile_id: profile.profile_id.clone(),
        backend: profile.backend,
        native_policy_text,
        effective_env_allowlist,
        denied_paths,
        writable_paths,
        readonly_paths,
    })
}

/// Construct a resource-limited, environment-scrubbed [`Process`] from `profile`.
///
/// Returns the configured [`Process`] together with the sorted list of host
/// environment variable names removed during scrubbing.
///
/// # Errors
///
/// Returns [`SandboxPolicyError`] if `profile` is invalid or `program` is blank / contains `NUL`.
pub fn build_sandboxed_process(
    profile: &SandboxProfile,
    program: &str,
    args: &[String],
    host_env: &[(String, String)],
) -> Result<(Process, Vec<String>), SandboxPolicyError> {
    validate_sandbox_profile(profile)?;
    if program.trim().is_empty() || program.contains('\0') {
        return Err(SandboxPolicyError::ProgramBlocked {
            program: program.to_string(),
            reason: "program name must be non-empty and contain no NUL bytes".to_string(),
        });
    }
    if args.iter().any(|arg| arg.contains('\0')) {
        return Err(SandboxPolicyError::ProgramBlocked {
            program: program.to_string(),
            reason: "arguments must not contain NUL bytes".to_string(),
        });
    }

    let allowset: BTreeSet<String> = profile
        .env_allowlist
        .iter()
        .map(|k| canonical_env_key(k))
        .collect();

    let mut kept_env: BTreeMap<String, String> = BTreeMap::new();
    let mut scrubbed_keys = BTreeSet::new();

    for (raw_key, value) in host_env {
        let trimmed = raw_key.trim();
        if trimmed.is_empty() {
            continue;
        }
        let sensitive = is_sensitive_env_key(trimmed);
        let permitted = match profile.env_mode {
            EnvScrubMode::ClearExceptAllowlist => {
                !sensitive && allowset.contains(&canonical_env_key(trimmed))
            }
            EnvScrubMode::StripSensitiveOnly => !sensitive && !has_sensitive_prefix(trimmed),
        };
        if permitted {
            kept_env.insert(raw_key.clone(), value.clone());
        } else {
            scrubbed_keys.insert(raw_key.clone());
        }
    }

    for (extra_k, extra_v) in &profile.extra_env {
        kept_env.insert(extra_k.clone(), extra_v.clone());
    }

    let mut proc_builder = Process::new(program)
        .args(args)
        .cwd(&profile.workspace_root)
        .env_clear()
        .timeout(Duration::from_millis(profile.limits.wall_timeout_ms))
        .stdout_cap(profile.limits.stdout_cap_bytes)
        .stderr_cap(profile.limits.stderr_cap_bytes)
        .label(profile.profile_id.clone());

    if let Some(idle_ms) = profile.limits.idle_timeout_ms {
        proc_builder = proc_builder.idle_timeout(Duration::from_millis(idle_ms.max(1)));
    }
    for (k, v) in kept_env {
        proc_builder = proc_builder.env(k, v);
    }

    Ok((proc_builder, scrubbed_keys.into_iter().collect()))
}

/// Return true if `key` matches known sensitive credential substrings and is not
/// an explicitly permitted OS baseline key.
#[must_use]
pub fn is_sensitive_env_key(key: &str) -> bool {
    let upper = key.trim().to_ascii_uppercase();
    if SAFE_BASELINE_ENV_KEYS.contains(&upper.as_str()) {
        return false;
    }
    SENSITIVE_ENV_PATTERNS
        .iter()
        .any(|pattern| upper.contains(pattern))
}

const fn host_native_backend() -> OsSandboxBackend {
    if cfg!(target_os = "linux") {
        OsSandboxBackend::LinuxLandlockSeccomp
    } else if cfg!(target_os = "macos") {
        OsSandboxBackend::MacosSeatbelt
    } else if cfg!(target_os = "windows") {
        OsSandboxBackend::WindowsJobRestricted
    } else {
        OsSandboxBackend::PortableProcessGroup
    }
}

fn has_sensitive_prefix(key: &str) -> bool {
    let upper = key.trim().to_ascii_uppercase();
    EXTRA_SENSITIVE_PREFIXES
        .iter()
        .any(|prefix| upper.starts_with(prefix))
}

fn canonical_env_key(key: &str) -> String {
    if cfg!(windows) {
        key.trim().to_ascii_uppercase()
    } else {
        key.trim().to_string()
    }
}

fn validate_path_string(raw: &str) -> Result<String, SandboxPolicyError> {
    if raw.trim().is_empty() {
        return Err(SandboxPolicyError::InvalidMountPath {
            path: raw.to_string(),
            reason: "path cannot be empty".to_string(),
        });
    }
    if raw.contains('\0') {
        return Err(SandboxPolicyError::InvalidMountPath {
            path: raw.to_string(),
            reason: "path contains NUL byte".to_string(),
        });
    }
    let normalized = normalize_slashes(raw);
    if normalized.split('/').any(|segment| segment == "..") {
        return Err(SandboxPolicyError::InvalidMountPath {
            path: raw.to_string(),
            reason: "parent traversal (`..`) is forbidden in sandbox mount paths".to_string(),
        });
    }
    Ok(normalized)
}

fn normalize_slashes(path: &str) -> String {
    let replaced = path.trim().replace('\\', "/");
    let trimmed = replaced.trim_end_matches('/');
    if trimmed.is_empty() && replaced.starts_with('/') {
        "/".to_string()
    } else {
        trimmed.to_string()
    }
}

fn normalize_allowlist(keys: &[String]) -> Vec<String> {
    let mut set = BTreeSet::new();
    for key in keys {
        let trimmed = key.trim();
        if !trimmed.is_empty() {
            set.insert(trimmed.to_string());
        }
    }
    set.into_iter().collect()
}

fn escape_seatbelt_str(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

fn render_seatbelt_profile(
    profile: &SandboxProfile,
    denied: &[String],
    writable: &[String],
    readonly: &[String],
) -> String {
    let mut out =
        String::from("(version 1)\n(deny default)\n(allow process-exec)\n(allow process-fork)\n");
    let _ = writeln!(
        out,
        "(allow file-read* file-write* (subpath \"{}\"))",
        escape_seatbelt_str(&normalize_slashes(&profile.workspace_root))
    );
    for ro in readonly {
        let _ = writeln!(
            out,
            "(allow file-read* (subpath \"{}\"))",
            escape_seatbelt_str(ro)
        );
    }
    for rw in writable {
        let _ = writeln!(
            out,
            "(allow file-read* file-write* (subpath \"{}\"))",
            escape_seatbelt_str(rw)
        );
    }
    for den in denied {
        let _ = writeln!(
            out,
            "(deny file-read* file-write* (subpath \"{}\"))",
            escape_seatbelt_str(den)
        );
    }
    match &profile.network {
        NetworkPolicy::DenyAll => out.push_str("(deny network*)\n"),
        NetworkPolicy::LoopbackOnly => {
            out.push_str("(deny network*)\n(allow network* (local ip \"localhost:*\"))\n");
        }
        NetworkPolicy::AllowHosts(hosts) => {
            let _ = writeln!(
                out,
                "(deny network*)\n;; allowlisted hosts: {}",
                hosts.join(",")
            );
        }
    }
    out
}

fn render_linux_descriptor(
    profile: &SandboxProfile,
    denied: &[String],
    writable: &[String],
    readonly: &[String],
) -> String {
    let value = serde_json::json!({
        "backend": "linux_landlock_seccomp",
        "landlock_abi": 3,
        "workspace_root": normalize_slashes(&profile.workspace_root),
        "readonly_paths": readonly,
        "writable_paths": writable,
        "denied_paths": denied,
        "seccomp_network": profile.network,
        "limits": {
            "wall_timeout_ms": profile.limits.wall_timeout_ms,
            "max_memory_bytes": profile.limits.max_memory_bytes,
            "max_processes": profile.limits.max_processes,
        }
    });
    serde_json::to_string_pretty(&value).unwrap_or_else(|_| "{}".to_string())
}

fn render_windows_descriptor(
    profile: &SandboxProfile,
    denied: &[String],
    writable: &[String],
    readonly: &[String],
) -> String {
    let value = serde_json::json!({
        "backend": "windows_job_restricted",
        "job_flags": ["JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE", "CREATE_NO_WINDOW"],
        "workspace_root": normalize_slashes(&profile.workspace_root),
        "readonly_paths": readonly,
        "writable_paths": writable,
        "denied_paths": denied,
        "network_policy": profile.network,
        "env_mode": profile.env_mode,
        "limits": {
            "wall_timeout_ms": profile.limits.wall_timeout_ms,
            "max_memory_bytes": profile.limits.max_memory_bytes,
            "max_processes": profile.limits.max_processes,
        }
    });
    serde_json::to_string_pretty(&value).unwrap_or_else(|_| "{}".to_string())
}

fn render_portable_descriptor(
    profile: &SandboxProfile,
    denied: &[String],
    writable: &[String],
    readonly: &[String],
) -> String {
    let value = serde_json::json!({
        "backend": "portable_process_group",
        "workspace_root": normalize_slashes(&profile.workspace_root),
        "readonly_paths": readonly,
        "writable_paths": writable,
        "denied_paths": denied,
        "network_policy": profile.network,
        "env_mode": profile.env_mode,
        "limits": {
            "wall_timeout_ms": profile.limits.wall_timeout_ms,
            "stdout_cap_bytes": profile.limits.stdout_cap_bytes,
            "stderr_cap_bytes": profile.limits.stderr_cap_bytes,
        }
    });
    serde_json::to_string_pretty(&value).unwrap_or_else(|_| "{}".to_string())
}
