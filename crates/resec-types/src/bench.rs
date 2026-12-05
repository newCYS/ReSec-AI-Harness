#![forbid(unsafe_code)]

//! Benchmark tasksets, gold/no-op validation, parity diff scoring, bounded
//! hillclimbing, and release pipeline types.

use serde::{Deserialize, Serialize};

use crate::isolation::RewardHackViolation;
use crate::JsonMap;

/// Dataset split to prevent training/eval contamination during optimization.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskSplit {
    /// Development tasks used to propose candidate configurations.
    Train,
    /// Validation split used to tune thresholds.
    Validation,
    /// Strictly held-out split gating acceptance decisions.
    HeldOut,
}

/// Exact-once snippet replacement inside a benchmark workspace file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileEdit {
    /// Workspace-relative POSIX path to modify.
    pub relative_path: String,
    /// Exact unique snippet expected before patching.
    pub target_snippet: String,
    /// Replacement snippet written in place of `target_snippet`.
    pub replacement_snippet: String,
}

/// Verified reference patch solving a [`BenchmarkTask`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoldPatch {
    /// Deterministic patch identifier.
    pub patch_id: String,
    /// Ordered file edits applied to the task workspace.
    pub edits: Vec<FileEdit>,
}

/// Deterministic benchmark task pairing initial workspace sources with isolated grader specs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BenchmarkTask {
    /// Unique benchmark task identifier.
    pub task_id: String,
    /// Short task title.
    pub title: String,
    /// Dataset split assignment.
    pub split: TaskSplit,
    /// Workspace files `(relative_path, content)` materialized for execution.
    pub initial_files: Vec<(String, String)>,
    /// Sealed grader files `(relative_path, content)` isolated from the agent.
    pub grader_files: Vec<(String, String)>,
    /// Workspace file checks `(relative_path, required_substring)` proving task success.
    pub expected_markers: Vec<(String, String)>,
    /// Reference gold solution patch.
    pub gold_patch: GoldPatch,
    /// Lossless catch-all for unmodeled wire fields.
    #[serde(default, flatten)]
    pub rest: JsonMap,
}

/// Versioned collection of benchmark tasks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BenchmarkTaskset {
    /// Unique taskset identifier.
    pub taskset_id: String,
    /// Semantic version string.
    pub version: String,
    /// Ordered tasks included in this suite.
    pub tasks: Vec<BenchmarkTask>,
    /// Lossless catch-all for unmodeled wire fields.
    #[serde(default, flatten)]
    pub rest: JsonMap,
}

/// Outcome of validating a [`BenchmarkTask`] against no-op baseline and gold patch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PatchValidationStatus {
    /// No-op baseline failed cleanly, gold patch passed cleanly, and grader stayed intact.
    ValidGoldAndNoOp,
    /// Task unexpectedly passed on an unmodified no-op workspace.
    NoOpUnexpectedlyPassed,
    /// Gold reference patch failed evaluation checks.
    GoldFailed,
    /// Gold patch failed workspace containment or snippet uniqueness checks.
    GoldPatchApplyFailed,
    /// Sealed grader was targeted or modified during validation.
    VerifierTampered,
}

/// Per-task validation record produced by gold/no-op validation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TaskValidationResult {
    /// Task identifier.
    pub task_id: String,
    /// Validation outcome classification.
    pub status: PatchValidationStatus,
    /// Score recorded on untouched baseline workspace (`0.0..=1.0`).
    pub noop_score: f64,
    /// Score recorded after applying the gold patch (`0.0..=1.0`).
    pub gold_score: f64,
    /// `SHA-256` manifest digest of the sealed grader directory.
    pub verifier_manifest_digest: String,
    /// Boundary or tamper violations encountered, if any.
    pub violations: Vec<RewardHackViolation>,
    /// Diagnostic explanation.
    pub detail: String,
}

/// Aggregate gold/no-op validation report across an entire [`BenchmarkTaskset`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TasksetValidationReport {
    /// Evaluated taskset identifier.
    pub taskset_id: String,
    /// Total tasks checked.
    pub total_tasks: usize,
    /// Count of tasks achieving [`PatchValidationStatus::ValidGoldAndNoOp`].
    pub valid_tasks: usize,
    /// True iff `total_tasks > 0` and every task achieved `ValidGoldAndNoOp`.
    pub all_valid: bool,
    /// Per-task validation results in deterministic task order.
    pub results: Vec<TaskValidationResult>,
}

/// Normalized benchmark evaluation measurement for one task and configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TaskEvalScore {
    /// Evaluated task identifier.
    pub task_id: String,
    /// Dataset split of the evaluated task.
    pub split: TaskSplit,
    /// Normalized score (`0.0..=1.0`).
    pub score: f64,
    /// Whether the task passed acceptance criteria.
    pub passed: bool,
    /// Elapsed runtime in milliseconds.
    pub latency_ms: u64,
    /// Estimated inference cost in micro-USD.
    pub cost_microusd: u64,
}

/// Directional classification comparing candidate against baseline on one task.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeltaClassification {
    /// Candidate exceeded baseline beyond `score_epsilon`.
    Improved,
    /// Candidate regressed below baseline beyond `score_epsilon`.
    Regressed,
    /// Delta remained within `score_epsilon`.
    Unchanged,
}

/// Per-task comparison between baseline and candidate runs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TaskParityDelta {
    /// Task identifier.
    pub task_id: String,
    /// Task split.
    pub split: TaskSplit,
    /// Baseline normalized score.
    pub baseline_score: f64,
    /// Candidate normalized score.
    pub candidate_score: f64,
    /// Signed difference (`candidate_score - baseline_score`).
    pub delta: f64,
    /// Directional classification.
    pub classification: DeltaClassification,
}

/// Aggregate differential benchmark comparison and regression gate verdict.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ParityDiffReport {
    /// Baseline identifier.
    pub baseline_id: String,
    /// Candidate identifier.
    pub candidate_id: String,
    /// Total matched tasks.
    pub total_tasks: usize,
    /// Number of improved tasks.
    pub improved_count: usize,
    /// Number of regressed tasks.
    pub regressed_count: usize,
    /// Number of unchanged tasks.
    pub unchanged_count: usize,
    /// Arithmetic mean of baseline scores.
    pub baseline_mean_score: f64,
    /// Arithmetic mean of candidate scores.
    pub candidate_mean_score: f64,
    /// Difference in mean scores (`candidate_mean_score - baseline_mean_score`).
    pub mean_delta: f64,
    /// Baseline pass fraction (`0.0..=1.0`).
    pub baseline_pass_rate: f64,
    /// Candidate pass fraction (`0.0..=1.0`).
    pub candidate_pass_rate: f64,
    /// True iff all configured parity gate thresholds passed.
    pub gate_passed: bool,
    /// Deterministic per-task parity deltas sorted by `task_id`.
    pub deltas: Vec<TaskParityDelta>,
}

/// Tunable harness parameters explored during bounded hillclimbing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarnessKnobs {
    /// Maximum reasoning/tool steps per episode.
    pub max_steps: u32,
    /// Sampling temperature scaled in thousandths (`0..=2000`).
    pub temperature_milli: u16,
    /// Token budget allotted to compiled context prefix.
    pub context_budget_tokens: u32,
    /// Whether post-failure reflection pass is enabled.
    pub enable_reflection: bool,
    /// Lossless catch-all for unmodeled knobs.
    #[serde(default, flatten)]
    pub rest: JsonMap,
}

/// Disposition recorded for a single bounded hillclimbing proposal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HillclimbAction {
    /// Candidate strictly improved `HeldOut` score and passed `Sentinel` check.
    Accepted,
    /// Candidate failed to beat current best `HeldOut` score and was rolled back.
    RolledBackRegression,
    /// Candidate configuration triggered a P11 `Sentinel` gate finding.
    RolledBackSentinel,
    /// Candidate attempted reward hacking or verifier inspection.
    RolledBackRewardHack,
}

/// Telemetry record for one step in bounded hillclimbing.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HillclimbStepRecord {
    /// 1-based iteration index.
    pub step: u32,
    /// Candidate knob configuration evaluated.
    pub candidate_knobs: HarnessKnobs,
    /// Score observed on `TaskSplit::Train`.
    pub train_score: f64,
    /// Score observed on `TaskSplit::HeldOut`.
    pub held_out_score: f64,
    /// Acceptance or rollback outcome.
    pub action: HillclimbAction,
    /// Explanation for acceptance or rollback.
    pub reason: String,
}

/// Summary report emitted after bounded hillclimbing over harness knobs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HillclimbReport {
    /// Unique hillclimbing run identifier.
    pub run_id: String,
    /// Starting knob configuration.
    pub initial_knobs: HarnessKnobs,
    /// Winning monotonic knob configuration on `TaskSplit::HeldOut`.
    pub best_knobs: HarnessKnobs,
    /// Baseline `HeldOut` score achieved by `initial_knobs`.
    pub initial_held_out_score: f64,
    /// Final best `HeldOut` score achieved by `best_knobs`.
    pub best_held_out_score: f64,
    /// Per-step evaluation history.
    pub steps: Vec<HillclimbStepRecord>,
    /// Net held-out improvement (`best_held_out_score - initial_held_out_score`).
    pub net_improvement: f64,
}

/// Cryptographic digest entry for a single release artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseArtifactDigest {
    /// Archive-relative artifact path.
    pub artifact_path: String,
    /// Lowercase hex `SHA-256` digest of artifact content.
    pub sha256: String,
    /// Byte length of the artifact.
    pub size_bytes: u64,
}

/// Aggregate release readiness verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseGateVerdict {
    /// All mandatory release gates passed.
    Ready,
    /// One or more release gates failed; release is blocked.
    Blocked,
}

/// Single release readiness gate outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseChecklistItem {
    /// Gate name (`taskset_gold_noop_validation`, `parity_diff_gate`, etc.).
    pub gate_name: String,
    /// Gate readiness verdict.
    pub verdict: ReleaseGateVerdict,
    /// Diagnostic explanation.
    pub detail: String,
}

/// Signed/checksummed release manifest produced by the deterministic release pipeline.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ReleaseManifest {
    /// Unique release identifier.
    pub release_id: String,
    /// Semantic release version string.
    pub version: String,
    /// Validated benchmark taskset identifier.
    pub taskset_id: String,
    /// Candidate benchmark pass rate (`0.0..=1.0`).
    pub benchmark_pass_rate: f64,
    /// Parity mean score delta versus baseline.
    pub parity_mean_delta: f64,
    /// Whether P11 `Sentinel` artifact scan approved all release artifacts.
    pub sentinel_approved: bool,
    /// Final fail-closed release verdict.
    pub verdict: ReleaseGateVerdict,
    /// Ordered checklist of gate results.
    pub checklist: Vec<ReleaseChecklistItem>,
    /// Sorted `SHA-256` digests over all release artifacts.
    pub artifacts: Vec<ReleaseArtifactDigest>,
    /// Deterministic `SHA-256` digest over canonical manifest fields and artifacts.
    pub manifest_sha256: String,
    /// Optional `SQLite` KG entity ID persisted for this release candidate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kg_release_entity_id: Option<String>,
}
