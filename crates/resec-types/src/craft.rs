#![forbid(unsafe_code)]

//! Craft clean-room study, evidence ledger, rebuild verification, and refine-loop types.

use serde::{Deserialize, Serialize};

/// Isolation mode governing access to reference materials during Craft study and rebuilds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CraftMode {
    /// Strict clean-room isolation: reference sources cannot be read or inspected.
    #[default]
    CleanRoom,
    /// Explicit per-project logged opt-in permitting read-only reference inspection.
    Deep,
}

/// Logged authorization record required to enable [`CraftMode::Deep`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeepModeOptIn {
    /// Target project identifier scoped to this authorization.
    pub project_id: String,
    /// Operator or authority approving Deep inspection.
    pub authorized_by: String,
    /// Lawful interoperability/preservation/research justification.
    pub justification: String,
    /// Unix epoch timestamp in milliseconds when the opt-in was logged.
    pub recorded_at_ms: u64,
}

/// Classification of an observed fact recorded in an evidence ledger.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    /// Public binary/container/wire header structure.
    FormatHeader,
    /// Exported symbol or public API contract.
    PublicApi,
    /// Input/output black-box behavioral observation.
    BehaviorSample,
    /// Performance, memory, or protocol invariant constraint.
    Constraint,
    /// Explicit ABI/IPC/serialization contract specification.
    InterfaceContract,
    /// Reproducible differential test vector.
    TestVector,
    /// Disassembly observation permitted strictly under [`CraftMode::Deep`].
    DisassemblyNote,
}

/// Content-addressed evidence entry backing a [`StudySpec`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceRecord {
    /// Unique identifier within a study specification.
    pub evidence_id: String,
    /// Kind of observed evidence.
    pub kind: EvidenceKind,
    /// Origin reference (specification doc, black-box fixture, or Deep inspection target).
    pub source_ref: String,
    /// Concise summary of the observed behavior or interface.
    pub summary: String,
    /// Concrete behavioral facts extracted from the observation.
    #[serde(default)]
    pub observed_facts: Vec<String>,
    /// SHA-256 hex digest of the canonical evidence payload.
    pub hash_hex: String,
    /// Craft mode active when this evidence was collected.
    pub collected_in_mode: CraftMode,
}

/// Single specification requirement grounded in one or more [`EvidenceRecord`] entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpecRequirement {
    /// Unique requirement identifier.
    pub req_id: String,
    /// Imperative title.
    pub title: String,
    /// Behavioral specification description.
    pub description: String,
    /// Evidence IDs substantiating this requirement.
    #[serde(default)]
    pub supporting_evidence_ids: Vec<String>,
    /// Acceptance check expression or test expectation.
    pub acceptance_check: String,
}

/// Frozen specification studied prior to clean-room rebuild.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StudySpec {
    /// Unique study specification identifier.
    pub spec_id: String,
    /// Subject component or format name.
    pub subject_name: String,
    /// Governing isolation mode.
    pub mode: CraftMode,
    /// Mandatory logged opt-in when [`Self::mode`] is [`CraftMode::Deep`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deep_opt_in: Option<DeepModeOptIn>,
    /// Grounded functional requirements.
    #[serde(default)]
    pub requirements: Vec<SpecRequirement>,
    /// Supporting content-addressed evidence records.
    #[serde(default)]
    pub evidence: Vec<EvidenceRecord>,
}

/// Clean-room implementation artifact produced during rebuild.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RebuildArtifact {
    /// Workspace-relative file path.
    pub path: String,
    /// Newly authored source content.
    pub content: String,
    /// Requirement IDs implemented by this artifact.
    #[serde(default)]
    pub implemented_req_ids: Vec<String>,
    /// Builder attestation confirming clean-room authorship.
    pub clean_room_attested: bool,
}

/// Single differential or parity check outcome evaluated against a [`StudySpec`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParityCheckResult {
    /// Unique check identifier.
    pub check_id: String,
    /// Target requirement identifier.
    pub req_id: String,
    /// Whether observed behavior matched expected behavior.
    pub passed: bool,
    /// Expected output or behavior.
    pub expected: String,
    /// Actual observed output or behavior.
    pub actual: String,
    /// Diagnostic explanation on mismatch.
    pub diagnostic: String,
}

/// Lifecycle stage of a Craft clean-room study and rebuild loop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CraftStage {
    /// Evidence gathering and specification authoring.
    Study,
    /// Evidence-backed specification validated and frozen.
    SpecFrozen,
    /// Clean-room implementation synthesis in progress.
    CleanRoomRebuild,
    /// Differential parity and provenance checking.
    Check,
    /// Iterative refinement after parity mismatch.
    Refine,
    /// All parity, provenance, and security checks passed.
    Verified,
    /// Halted due to policy, provenance, security, or iteration exhaustion.
    Blocked,
}

/// Complete audit report produced by [`CraftStage`] loop execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CraftLoopReport {
    /// Unique loop execution identifier.
    pub run_id: String,
    /// Studied specification identifier.
    pub spec_id: String,
    /// Isolation mode active for this run.
    pub mode: CraftMode,
    /// Total build-check iterations executed.
    pub iterations: u32,
    /// Terminal lifecycle stage.
    pub final_stage: CraftStage,
    /// Parity check outcomes from the final evaluated iteration.
    #[serde(default)]
    pub parity_results: Vec<ParityCheckResult>,
    /// Artifacts generated in the final evaluated iteration.
    #[serde(default)]
    pub artifacts: Vec<RebuildArtifact>,
    /// Chronological audit trail.
    #[serde(default)]
    pub audit_log: Vec<String>,
}
