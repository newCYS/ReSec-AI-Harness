#![forbid(unsafe_code)]

//! Secure-coding vulnerability finding, non-weaponized proof verification, minimal remediation
//! patching, and precision/recall/fix-rate evaluation types.

use serde::{Deserialize, Serialize};

/// CWE-backed vulnerability category analyzed by the secure-coding pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VulnClass {
    /// Dynamic SQL string interpolation or unparameterized query formatting (`CWE-89`).
    SqlInjection,
    /// Unsanitized shell interpolation or shell command execution (`CWE-78`).
    CommandInjection,
    /// Unvalidated path joining or directory traversal (`CWE-22`).
    PathTraversal,
    /// Embedded credential, token, or private key literal (`CWE-798`).
    HardcodedSecret,
    /// Unsafe memory block or raw pointer/FFI escape hatch (`CWE-119`).
    UnsafeMemory,
    /// Broken or weak cryptographic digest/cipher usage (`CWE-327`).
    WeakCrypto,
    /// Disabled TLS certificate or hostname verification (`CWE-295`).
    TlsVerificationBypass,
}

/// Ordered severity classification for detected vulnerabilities.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VulnSeverity {
    /// Low-impact weakness.
    Low,
    /// Moderate-impact weakness.
    Medium,
    /// High-impact weakness.
    High,
    /// Critical vulnerability requiring immediate remediation.
    Critical,
}

/// Source artifact submitted to the secure-coding analyzer and remediation loop.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceFileInput {
    /// Workspace-relative file path.
    pub path: String,
    /// Complete source file text.
    pub content: String,
}

/// Candidate vulnerability emitted by the deterministic secure-coding finder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VulnCandidate {
    /// Deterministic content-addressed candidate identifier.
    pub vuln_id: String,
    /// Vulnerability class (`SqlInjection`, `CommandInjection`, etc.).
    pub class: VulnClass,
    /// Ordered severity.
    pub severity: VulnSeverity,
    /// Affected file path.
    pub path: String,
    /// 1-based line number in [`SourceFileInput::content`].
    pub line: usize,
    /// Redacted or offending line excerpt.
    pub snippet: String,
    /// CWE identifier (e.g., `CWE-89`).
    pub cwe_id: String,
    /// Technical rationale explaining the hazard.
    pub rationale: String,
}

/// Verification state of a non-weaponized vulnerability proof check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProofStatus {
    /// Vulnerability signature / precondition reproduced cleanly.
    Reproduced,
    /// Vulnerability precondition did not reproduce.
    NotReproduced,
    /// Vulnerability eliminated after remediation.
    Fixed,
}

/// Non-weaponized reproduction/fix proof record for a [`VulnCandidate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VulnProofArtifact {
    /// Matching candidate identifier.
    pub vuln_id: String,
    /// Name of the verification check.
    pub check_name: String,
    /// Status observed prior to remediation.
    pub pre_fix_status: ProofStatus,
    /// Status observed after remediation, if verified post-fix.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_fix_status: Option<ProofStatus>,
    /// Benign diagnostic witness summary.
    pub witness_summary: String,
    /// Must always remain `true` (enforces non-weaponized proof policy).
    pub non_weaponized: bool,
}

/// Minimal surgical source remediation patch targeting a single [`VulnCandidate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemediationPatch {
    /// Candidate identifier targeted by this patch (may match `(path, class)` when generic).
    pub vuln_id: String,
    /// Target file path inside the analyzed file set.
    pub path: String,
    /// Exact single-occurrence vulnerable snippet to replace.
    pub target_snippet: String,
    /// Safe replacement code snippet.
    pub replacement_snippet: String,
    /// Concise remediation explanation.
    pub explanation: String,
}

/// Post-remediation verification outcome for one vulnerability candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemediationOutcome {
    /// Target candidate identifier.
    pub vuln_id: String,
    /// `true` if a remediation patch was applied cleanly.
    pub patch_applied: bool,
    /// `true` if post-fix proof confirmed elimination (`ProofStatus::Fixed`).
    pub proof_cleared: bool,
    /// `true` if P11 Sentinel approved the remediated source.
    pub sentinel_approved: bool,
    /// Count of newly introduced vulnerabilities detected post-fix.
    pub regressions_detected: usize,
}

/// Precision, recall, and remediation fix-rate metrics over an audit run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SecureCodingEvalMetrics {
    /// Findings matching labeled ground-truth `(path, VulnClass)` pairs.
    pub true_positives: usize,
    /// Findings absent from ground truth.
    pub false_positives: usize,
    /// Ground-truth items missed by the finder.
    pub false_negatives: usize,
    /// `true_positives / (true_positives + false_positives)` (`1.0` when empty).
    pub precision: f64,
    /// `true_positives / (true_positives + false_negatives)` (`1.0` when empty).
    pub recall: f64,
    /// Fraction of findings cleanly fixed, proof-cleared, and Sentinel-approved.
    pub fix_rate: f64,
}

/// Full end-to-end audit report emitted by `SecureCodingPipeline::run`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SecureCodingReport {
    /// Unique secure-coding audit identifier.
    pub run_id: String,
    /// Initial vulnerabilities discovered before patching.
    #[serde(default)]
    pub findings: Vec<VulnCandidate>,
    /// Pre- and post-fix non-weaponized proofs.
    #[serde(default)]
    pub proofs: Vec<VulnProofArtifact>,
    /// Per-finding remediation verification outcomes.
    #[serde(default)]
    pub outcomes: Vec<RemediationOutcome>,
    /// Computed precision/recall/fix-rate metrics.
    pub metrics: SecureCodingEvalMetrics,
    /// `true` when all detected findings are fixed with zero regressions and Sentinel approval.
    pub passed: bool,
    /// Chronological audit trail entries.
    #[serde(default)]
    pub audit_log: Vec<String>,
}
