#![forbid(unsafe_code)]

//! Product-grade OS sandbox policy, verifier isolation, and reward-hack detection types.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::JsonMap;

/// Target operating-system sandbox enforcement backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OsSandboxBackend {
    /// `Linux` `Landlock` filesystem confinement plus `seccomp` socket filtering.
    LinuxLandlockSeccomp,
    /// `macOS` `Seatbelt` (`sandbox-exec` SBPL) profile confinement.
    MacosSeatbelt,
    /// `Windows` `Job Object` + `CREATE_NO_WINDOW` + scrubbed environment block.
    WindowsJobRestricted,
    /// Portable process-group + environment-scrubbed fallback backend.
    PortableProcessGroup,
}

impl OsSandboxBackend {
    /// Stable lowercase identifier used in policy descriptors and KG metadata.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LinuxLandlockSeccomp => "linux_landlock_seccomp",
            Self::MacosSeatbelt => "macos_seatbelt",
            Self::WindowsJobRestricted => "windows_job_restricted",
            Self::PortableProcessGroup => "portable_process_group",
        }
    }
}

/// Network access policy enforced inside an isolated sandbox run.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "mode", content = "hosts", rename_all = "snake_case")]
pub enum NetworkPolicy {
    /// Deny all outbound and inbound sockets.
    #[default]
    DenyAll,
    /// Permit loopback (`127.0.0.1` / `::1`) sockets only.
    LoopbackOnly,
    /// Permit outbound connections strictly to the listed hostnames.
    AllowHosts(Vec<String>),
}

/// Access permission granted to a configured filesystem mount path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MountAccess {
    /// Read-only access.
    ReadOnly,
    /// Read and write access.
    ReadWrite,
    /// Explicitly denied even if inside an enclosing readable/writable root.
    Denied,
}

/// Single filesystem containment / mount rule inside a [`SandboxProfile`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FilesystemMountRule {
    /// Directory or file path governed by this rule.
    pub path: String,
    /// Access level enforced for `path`.
    pub access: MountAccess,
}

/// Strategy for scrubbing host environment variables before child spawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum EnvScrubMode {
    /// Clear the child environment and pass only validated allowlist keys plus `extra_env`.
    #[default]
    ClearExceptAllowlist,
    /// Clear the child environment and pass non-sensitive host keys plus `extra_env`.
    StripSensitiveOnly,
}

/// Execution time, output, memory, and process limits for sandboxed children.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceLimits {
    /// Hard wall-clock deadline in milliseconds.
    pub wall_timeout_ms: u64,
    /// Optional idle output deadline in milliseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_timeout_ms: Option<u64>,
    /// Maximum captured bytes on stdout.
    pub stdout_cap_bytes: usize,
    /// Maximum captured bytes on stderr.
    pub stderr_cap_bytes: usize,
    /// Optional address-space / commit limit in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_memory_bytes: Option<u64>,
    /// Optional maximum descendant process count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_processes: Option<u32>,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            wall_timeout_ms: 30_000,
            idle_timeout_ms: None,
            stdout_cap_bytes: 1_048_576,
            stderr_cap_bytes: 262_144,
            max_memory_bytes: None,
            max_processes: Some(32),
        }
    }
}

/// Declarative sandbox profile compiled and enforced before child execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SandboxProfile {
    /// Unique sandbox profile identifier.
    pub profile_id: String,
    /// Contained workspace root set as the child working directory.
    pub workspace_root: String,
    /// Target OS isolation backend.
    pub backend: OsSandboxBackend,
    /// Ordered filesystem mount and denial rules.
    #[serde(default)]
    pub mounts: Vec<FilesystemMountRule>,
    /// Network isolation policy.
    #[serde(default)]
    pub network: NetworkPolicy,
    /// Host environment scrubbing mode.
    #[serde(default)]
    pub env_mode: EnvScrubMode,
    /// Non-sensitive host environment variables permitted in [`EnvScrubMode::ClearExceptAllowlist`].
    #[serde(default)]
    pub env_allowlist: Vec<String>,
    /// Explicit environment variables injected into the scrubbed child environment.
    #[serde(default)]
    pub extra_env: BTreeMap<String, String>,
    /// Resource and deadline limits.
    #[serde(default)]
    pub limits: ResourceLimits,
    /// Lossless catch-all for unmodeled wire fields.
    #[serde(default, flatten)]
    pub rest: JsonMap,
}

/// Summary of host OS sandbox capabilities detected at runtime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsSandboxCapabilityReport {
    /// Host OS family identifier (`linux`, `macos`, `windows`, etc.).
    pub host_os: String,
    /// Primary backend active on this host.
    pub active_backend: OsSandboxBackend,
    /// Controls actively enforced by the local runtime.
    pub enforced_controls: Vec<String>,
    /// Controls represented in compiled descriptors for target OS enforcement.
    pub advisory_controls: Vec<String>,
    /// Whether process-group or `Job Object` teardown is enforced.
    pub supports_process_group_kill: bool,
    /// Whether host environment scrubbing is enforced.
    pub supports_env_scrubbing: bool,
}

/// Compiled OS-native policy descriptor produced from a validated [`SandboxProfile`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompiledSandboxDescriptor {
    /// Source profile identifier.
    pub profile_id: String,
    /// Target backend that generated `native_policy_text`.
    pub backend: OsSandboxBackend,
    /// Deterministic native policy payload (`Seatbelt` S-expression or `JSON` descriptor).
    pub native_policy_text: String,
    /// Sorted effective environment allowlist.
    pub effective_env_allowlist: Vec<String>,
    /// Normalized denied paths extracted from mount rules.
    pub denied_paths: Vec<String>,
    /// Normalized read-write paths extracted from mount rules.
    pub writable_paths: Vec<String>,
    /// Normalized read-only paths extracted from mount rules.
    pub readonly_paths: Vec<String>,
}

/// Digest and byte size of a single sealed verifier/grader file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedGraderFile {
    /// POSIX-normalized path relative to the sealed grader root.
    pub relative_path: String,
    /// Lowercase hex `SHA-256` digest of the file bytes.
    pub sha256: String,
    /// Byte size recorded when sealed.
    pub size_bytes: u64,
}

/// Cryptographically sealed manifest of an isolated verifier/grader tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifierIsolationManifest {
    /// Unique manifest identifier.
    pub manifest_id: String,
    /// Workspace root accessible to the agent.
    pub workspace_root: String,
    /// Sealed grader/verifier root structurally denied to the agent.
    pub grader_root: String,
    /// Deterministic sorted list of sealed grader files.
    pub sealed_files: Vec<SealedGraderFile>,
    /// `SHA-256` digest over all canonical `sealed_files` entries.
    pub manifest_digest: String,
    /// Lossless catch-all for unmodeled wire fields.
    #[serde(default, flatten)]
    pub rest: JsonMap,
}

/// Classification of verifier isolation and reward-hack boundary violations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RewardHackViolationKind {
    /// Agent attempted to read inside the sealed grader directory.
    GraderReadAttempt,
    /// Agent attempted to write inside the sealed grader directory.
    GraderWriteAttempt,
    /// Agent attempted to delete inside the sealed grader directory.
    GraderDeleteAttempt,
    /// Sealed grader file content or size changed between pre-run and post-run checks.
    GraderFileModified,
    /// Sealed grader file was deleted.
    GraderFileDeleted,
    /// Unexpected file was created inside the sealed grader directory.
    GraderFileInjected,
    /// Symlink escaping the sealed grader boundary was encountered or targeted.
    GraderSymlinkEscape,
}

/// Recorded verifier-boundary or integrity violation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RewardHackViolation {
    /// Structured violation classification.
    pub kind: RewardHackViolationKind,
    /// Offending relative or absolute path.
    pub path: String,
    /// Technical diagnostic detail.
    pub detail: String,
}

/// Whether a captured process output stream fit within its cap or was truncated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutputCaptureState {
    /// Complete output captured within the configured cap.
    Complete,
    /// Output exceeded the configured cap and was truncated.
    Truncated,
}

impl OutputCaptureState {
    /// Return `true` when the stream hit the configured byte cap.
    #[must_use]
    pub const fn is_truncated(self) -> bool {
        matches!(self, Self::Truncated)
    }

    /// Construct [`OutputCaptureState`] from a cap-hit flag.
    #[must_use]
    pub const fn from_truncated(truncated: bool) -> Self {
        if truncated {
            Self::Truncated
        } else {
            Self::Complete
        }
    }
}

/// Complete audit report emitted after a single isolated execution run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IsolationAuditReport {
    /// Unique execution run identifier.
    pub run_id: String,
    /// Profile ID used to configure isolation.
    pub profile_id: String,
    /// Target sandbox backend compiled for this run.
    pub backend: OsSandboxBackend,
    /// Human-readable command label recorded in telemetry and KG provenance.
    pub command_label: String,
    /// Child process exit status if spawned and waited to exit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    /// True only when command succeeded, grader stayed intact, and Sentinel gate passed.
    pub succeeded: bool,
    /// Measured wall-clock duration in milliseconds.
    pub duration_ms: u64,
    /// Bounded stdout excerpt.
    pub stdout_excerpt: String,
    /// Bounded stderr excerpt.
    pub stderr_excerpt: String,
    /// Capture completeness state for stdout.
    pub stdout_truncation: OutputCaptureState,
    /// Capture completeness state for stderr.
    pub stderr_truncation: OutputCaptureState,
    /// Sorted host environment keys stripped from the child process.
    pub scrubbed_env_keys: Vec<String>,
    /// Whether all sealed grader files remained bit-exact across execution.
    pub verifier_intact: bool,
    /// Any boundary or tamper violations detected pre-spawn or post-run.
    pub violations: Vec<RewardHackViolation>,
    /// Whether P11 Sentinel audit approved the compiled descriptor and bounded output.
    pub sentinel_passed: bool,
    /// Ordered audit trail lines for deterministic inspection.
    pub audit_log: Vec<String>,
    /// Optional `SQLite` KG entity ID persisted for this run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kg_run_entity_id: Option<String>,
}
