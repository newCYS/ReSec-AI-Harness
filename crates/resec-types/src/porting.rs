#![forbid(unsafe_code)]

//! Binary porting pipeline types: multi-format triage, ABI models, clean-room shims,
//! relink/patch plans, differential verification cases, and audit reports.

use serde::{Deserialize, Serialize};

/// Container format identified during binary triage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BinaryFormat {
    /// 64-bit ELF executable or shared object.
    Elf64,
    /// 64-bit PE/COFF (PE32+) executable or DLL.
    Pe64,
    /// 64-bit Mach-O binary or dylib.
    MachO64,
    /// Unrecognized or incomplete binary container.
    #[default]
    Unknown,
}

/// Target processor architecture identified or targeted by porting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetArch {
    /// 64-bit x86 (`AMD64` / `x86_64`).
    X86_64,
    /// 64-bit ARM (`ARM64` / `AArch64`).
    Aarch64,
    /// Unrecognized or unsupported architecture.
    #[default]
    Unknown,
}

/// Platform ABI calling convention mapped across binary targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallingConvention {
    /// System V AMD64 ABI (`rdi`, `rsi`, `rdx`, `rcx`, `r8`, `r9`).
    SysVAmd64,
    /// Microsoft x64 calling convention (`rcx`, `rdx`, `r8`, `r9`).
    Win64,
    /// ARM64 Procedure Call Standard (`x0`..`x7`).
    Aapcs64,
    /// Unspecified or unsupported calling convention.
    #[default]
    Unknown,
}

/// Primitive or slice type used to model imported/shimmed ABI parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AbiType {
    /// Empty unit return type.
    Void,
    /// Signed 32-bit integer.
    I32,
    /// Unsigned 32-bit integer.
    U32,
    /// Signed 64-bit integer.
    I64,
    /// Unsigned 64-bit integer.
    U64,
    /// 32-bit IEEE float.
    F32,
    /// 64-bit IEEE float.
    F64,
    /// Opaque address / handle value.
    Ptr,
    /// Length-delimited byte slice (`&[u8]`).
    Buffer,
}

/// Declared external symbol required by a binary under porting analysis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportedSymbol {
    /// Source library, DLL, or namespace name.
    pub module: String,
    /// Imported symbol name.
    pub name: String,
    /// Source calling convention expected by callers.
    pub convention: CallingConvention,
    /// Ordered parameter ABI types.
    #[serde(default)]
    pub params: Vec<AbiType>,
    /// Return ABI type.
    pub return_type: AbiType,
    /// Whether this import must be satisfied before parity runs.
    pub required: bool,
}

/// Bounds-checked summary of a binary section parsed during triage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SectionSummary {
    /// Section name or deterministic index fallback.
    pub name: String,
    /// File offset in bytes.
    pub offset: u64,
    /// Raw section byte length.
    pub size: u64,
    /// Section carries executable permissions.
    pub executable: bool,
    /// Section carries writable permissions.
    pub writable: bool,
}

/// Deterministic structural triage summary for an analyzed binary artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BinaryTriageReport {
    /// Logical workspace-relative artifact path.
    pub artifact_path: String,
    /// Lowercase SHA-256 hex digest of the analyzed binary bytes.
    pub sha256_hex: String,
    /// Detected container format.
    pub format: BinaryFormat,
    /// Detected CPU architecture.
    pub arch: TargetArch,
    /// Entry-point offset or RVA reported by header (`0` if unavailable).
    pub entry_point: u64,
    /// Parsed sections within file bounds.
    #[serde(default)]
    pub sections: Vec<SectionSummary>,
    /// Validated imported symbol declarations.
    #[serde(default)]
    pub imports: Vec<ImportedSymbol>,
    /// Non-fatal header truncation or format diagnostics.
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// Clean-room safe Rust ABI shim synthesized from an [`ImportedSymbol`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShimBinding {
    /// Sanitized Rust symbol / function identifier.
    pub symbol_name: String,
    /// Original calling convention from triage.
    pub source_convention: CallingConvention,
    /// Target platform calling convention.
    pub target_convention: CallingConvention,
    /// Safe Rust wrapper function signature.
    pub rust_signature: String,
    /// Generated clean-room adapter body.
    pub adapter_body: String,
    /// Guarantees generated wrapper contains zero `unsafe` blocks or FFI externs.
    pub safe_wrapper_only: bool,
}

/// Single content-verified byte-range patch operation for relink/patch plans.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PatchOp {
    /// Unique operation identifier within the plan.
    pub patch_id: String,
    /// Byte offset inside the target image.
    pub offset: u64,
    /// Expected pre-image bytes at `offset`.
    pub expected_bytes: Vec<u8>,
    /// Replacement bytes of identical length.
    pub replacement_bytes: Vec<u8>,
    /// Lawful interoperability/porting rationale.
    pub rationale: String,
}

/// Atomic, SHA-256 verified binary patch plan supporting exact inverse rollback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelinkPatchPlan {
    /// Unique plan identifier.
    pub plan_id: String,
    /// Expected SHA-256 hex digest of the unmodified target image.
    pub target_sha256: String,
    /// Non-overlapping patch operations.
    #[serde(default)]
    pub patches: Vec<PatchOp>,
    /// Indicates whether an exact inverse plan can revert this plan.
    pub rollback_supported: bool,
}

/// Single deterministic differential test vector for porting verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DifferentialCase {
    /// Unique test case identifier.
    pub case_id: String,
    /// Hex-encoded input payload passed to both backends.
    pub input_hex: String,
    /// Expected hex-encoded output payload.
    pub expected_output_hex: String,
    /// Expected process/execution status code.
    pub expected_exit_code: i32,
}

/// Observed comparison result for one [`DifferentialCase`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DifferentialCaseResult {
    /// Identifier matching [`DifferentialCase::case_id`].
    pub case_id: String,
    /// `true` iff ported output and exit code match both reference execution and expectations.
    pub passed: bool,
    /// Lowercase hex-encoded output returned by the ported backend.
    pub actual_output_hex: String,
    /// Exit code returned by the ported backend.
    pub actual_exit_code: i32,
    /// Human-readable comparison summary.
    pub diagnostic: String,
}

/// Complete audit report emitted by `PortingPipeline::run`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortingPipelineReport {
    /// Unique pipeline execution identifier.
    pub run_id: String,
    /// Structural triage report for the analyzed artifact.
    pub triage: BinaryTriageReport,
    /// Synthesized clean-room ABI shims checked by P11 Sentinel.
    #[serde(default)]
    pub shims: Vec<ShimBinding>,
    /// Number of patch operations applied (`0` when no patch plan provided).
    pub patch_count: usize,
    /// Itemized differential test suite outcomes.
    #[serde(default)]
    pub differential_results: Vec<DifferentialCaseResult>,
    /// `true` when triage, shims, optional patching, and all differential cases passed.
    pub passed: bool,
    /// Chronological pipeline audit log.
    #[serde(default)]
    pub audit_log: Vec<String>,
}
