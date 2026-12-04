#![forbid(unsafe_code)]

//! Differential porting verification runner and end-to-end binary porting pipeline with optional
//! `SQLite` knowledge-graph audit persistence.

use std::collections::HashSet;
use std::fmt::Write as _;
use std::future::Future;

use anyhow::ensure;
use resec_types::kg::{KgEntityInput, KgRelationInput};
use resec_types::porting::{
    BinaryTriageReport, CallingConvention, DifferentialCase, DifferentialCaseResult,
    ImportedSymbol, PortingPipelineReport, RelinkPatchPlan,
};
use resec_types::sentinel::SecurityGatePolicy;
use resec_types::JsonMap;
use serde_json::json;
use uuid::Uuid;

use crate::kg::SharedKgStore;
use crate::porting::patch::apply_patch_plan;
use crate::porting::shim::generate_shims;
use crate::porting::triage::triage_binary_bytes;

/// Executable backend under differential porting comparison (reference vs ported implementation).
pub trait PortingBackend: Send + Sync {
    /// Executes `input` bytes and returns `(output_bytes, exit_code)`.
    fn execute(&self, input: &[u8]) -> impl Future<Output = anyhow::Result<(Vec<u8>, i32)>> + Send;
}

/// Encodes `bytes` as lowercase hexadecimal without separators.
#[must_use]
pub fn encode_hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Decodes a trimmed hexadecimal string (even number of ASCII hex digits) into raw bytes.
///
/// # Errors
///
/// Returns an error if `hex` has odd length or contains non-hexadecimal characters.
pub fn decode_hex_bytes(hex: &str) -> Result<Vec<u8>, String> {
    let trimmed = hex.trim();
    if !trimmed.len().is_multiple_of(2) {
        return Err(format!(
            "hex input must have even length, got {} chars",
            trimmed.len()
        ));
    }
    let mut out = Vec::with_capacity(trimmed.len() / 2);
    let raw = trimmed.as_bytes();
    for pair in raw.as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(ch: u8) -> Result<u8, String> {
    match ch {
        b'0'..=b'9' => Ok(ch - b'0'),
        b'a'..=b'f' => Ok(ch - b'a' + 10),
        b'A'..=b'F' => Ok(ch - b'A' + 10),
        other => Err(format!("invalid hex byte 0x{other:02x}")),
    }
}

/// Executes `cases` against both `reference` and `ported` backends, verifying exact output and
/// exit-code parity with both the reference backend and declared expectations.
///
/// # Errors
///
/// Returns an error if `cases` is empty, contains blank or duplicate `case_id`s, contains
/// malformed hex strings, or either backend returns an execution error.
pub async fn run_differential_suite<R: PortingBackend, P: PortingBackend>(
    cases: &[DifferentialCase],
    reference: &R,
    ported: &P,
) -> anyhow::Result<Vec<DifferentialCaseResult>> {
    ensure!(
        !cases.is_empty(),
        "differential suite requires at least one case"
    );
    let mut seen_ids = HashSet::with_capacity(cases.len());
    let mut results = Vec::with_capacity(cases.len());

    for case in cases {
        let case_id = case.case_id.trim();
        ensure!(
            !case_id.is_empty(),
            "differential case_id must not be empty"
        );
        ensure!(
            seen_ids.insert(case_id),
            "duplicate differential case_id '{case_id}'"
        );

        let input = decode_hex_bytes(&case.input_hex).map_err(|err| anyhow::anyhow!("{err}"))?;
        let expected_bytes =
            decode_hex_bytes(&case.expected_output_hex).map_err(|err| anyhow::anyhow!("{err}"))?;
        let expected_hex = encode_hex_bytes(&expected_bytes);

        let (ref_out, ref_code) = reference.execute(&input).await?;
        let (ported_out, ported_code) = ported.execute(&input).await?;
        let ref_hex = encode_hex_bytes(&ref_out);
        let ported_hex = encode_hex_bytes(&ported_out);

        let passed = ported_hex == ref_hex
            && ported_hex == expected_hex
            && ported_code == ref_code
            && ported_code == case.expected_exit_code;
        let diagnostic = if passed {
            format!("parity matched (exit={ported_code})")
        } else {
            format!(
                "mismatch: ref=({ref_hex}, exit={ref_code}), ported=({ported_hex}, exit={ported_code}), expected=({expected_hex}, exit={})",
                case.expected_exit_code
            )
        };

        results.push(DifferentialCaseResult {
            case_id: case_id.to_owned(),
            passed,
            actual_output_hex: ported_hex,
            actual_exit_code: ported_code,
            diagnostic,
        });
    }
    Ok(results)
}

/// Bundled inputs passed to [`PortingPipeline::run`].
#[derive(Debug, Clone)]
pub struct PortingRunRequest<'a> {
    /// Logical workspace-relative binary artifact path.
    pub artifact_path: &'a str,
    /// Raw container bytes under porting analysis.
    pub image: &'a [u8],
    /// Declared external ABI imports.
    pub imports: Vec<ImportedSymbol>,
    /// Target ABI calling convention for synthesized clean-room shims.
    pub target_convention: CallingConvention,
    /// Optional transactional relink/patch plan verified and applied to the image.
    pub patch_plan: Option<&'a RelinkPatchPlan>,
    /// Differential parity test vectors executed against reference and ported backends.
    pub cases: &'a [DifferentialCase],
}

/// Orchestrates triage -> clean-room Sentinel-gated shims -> optional patch -> differential parity
/// with optional `SQLite` KG audit logging.
#[derive(Clone)]
pub struct PortingPipeline {
    security_policy: SecurityGatePolicy,
    kg_store: Option<SharedKgStore>,
}

impl std::fmt::Debug for PortingPipeline {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PortingPipeline")
            .field("security_policy", &self.security_policy)
            .field("has_kg_store", &self.kg_store.is_some())
            .finish()
    }
}

impl PortingPipeline {
    /// Creates a porting pipeline enforcing `security_policy` without KG persistence.
    #[must_use]
    pub const fn new(security_policy: SecurityGatePolicy) -> Self {
        Self {
            security_policy,
            kg_store: None,
        }
    }

    /// Attaches a [`SharedKgStore`] to persist `PortingTarget`, `PortingRun`, and `ported_from`
    /// provenance edges.
    #[must_use]
    pub fn with_kg_store(mut self, store: SharedKgStore) -> Self {
        self.kg_store = Some(store);
        self
    }

    /// Runs the full porting pipeline for `req` against `reference` and `ported` backends.
    ///
    /// # Errors
    ///
    /// Returns an error if triage, shim synthesis / Sentinel gating, optional patch application,
    /// differential execution, or KG persistence fails.
    pub async fn run<R: PortingBackend, P: PortingBackend>(
        &self,
        req: PortingRunRequest<'_>,
        reference: &R,
        ported: &P,
    ) -> anyhow::Result<PortingPipelineReport> {
        let run_id = format!("port_{}", Uuid::new_v4());
        let triage = triage_binary_bytes(req.artifact_path, req.image, req.imports)
            .map_err(|err| anyhow::anyhow!("{err}"))?;
        let mut audit_log = vec![format!(
            "stage=triage format={:?} arch={:?} sha256={}",
            triage.format, triage.arch, triage.sha256_hex
        )];

        let shims = generate_shims(&triage, req.target_convention, &self.security_policy)
            .map_err(|err| anyhow::anyhow!("{err}"))?;
        audit_log.push(format!("stage=shims count={}", shims.len()));

        let patch_count = if let Some(plan) = req.patch_plan {
            let (patched, rollback) =
                apply_patch_plan(req.image, plan).map_err(|err| anyhow::anyhow!("{err}"))?;
            audit_log.push(format!(
                "stage=patch count={} patched_bytes={} rollback_plan={}",
                plan.patches.len(),
                patched.len(),
                rollback.plan_id
            ));
            plan.patches.len()
        } else {
            0
        };

        let differential_results = run_differential_suite(req.cases, reference, ported).await?;
        let passed = differential_results.iter().all(|item| item.passed);
        audit_log.push(format!(
            "stage=differential total={} passed={passed}",
            differential_results.len()
        ));

        let report = PortingPipelineReport {
            run_id,
            triage,
            shims,
            patch_count,
            differential_results,
            passed,
            audit_log,
        };
        self.persist_to_kg(&report)?;
        Ok(report)
    }

    fn persist_to_kg(&self, report: &PortingPipelineReport) -> anyhow::Result<()> {
        let Some(store_arc) = &self.kg_store else {
            return Ok(());
        };
        let mut store = store_arc
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let target_entity = upsert_target_entity(&mut store, &report.triage, &report.run_id)?;
        let run_entity = upsert_run_entity(&mut store, report)?;

        let mut rel_props = JsonMap::new();
        rel_props.insert("passed".to_owned(), json!(report.passed));
        rel_props.insert("patch_count".to_owned(), json!(report.patch_count));
        store.upsert_relation(&KgRelationInput {
            source_id: run_entity.id,
            relation: "ported_from".to_owned(),
            target_id: target_entity.id,
            properties: rel_props,
            confidence: Some(1.0),
            source_session_id: Some(report.run_id.clone()),
        })?;
        Ok(())
    }
}

fn upsert_target_entity(
    store: &mut resec_store::kg::KnowledgeGraphStore,
    triage: &BinaryTriageReport,
    run_id: &str,
) -> anyhow::Result<resec_types::kg::KgEntity> {
    let mut props = JsonMap::new();
    props.insert("artifact_path".to_owned(), json!(triage.artifact_path));
    props.insert("sha256_hex".to_owned(), json!(triage.sha256_hex));
    props.insert("format".to_owned(), json!(triage.format));
    props.insert("arch".to_owned(), json!(triage.arch));
    let (entity, _) = store.upsert_entity(&KgEntityInput {
        id: Some(format!("port_target_{}", triage.sha256_hex)),
        kind: "PortingTarget".to_owned(),
        name: triage.artifact_path.clone(),
        properties: props,
        confidence: Some(1.0),
        source_session_id: Some(run_id.to_owned()),
    })?;
    Ok(entity)
}

fn upsert_run_entity(
    store: &mut resec_store::kg::KnowledgeGraphStore,
    report: &PortingPipelineReport,
) -> anyhow::Result<resec_types::kg::KgEntity> {
    let mut props = JsonMap::new();
    props.insert("passed".to_owned(), json!(report.passed));
    props.insert("shim_count".to_owned(), json!(report.shims.len()));
    props.insert("patch_count".to_owned(), json!(report.patch_count));
    let (entity, _) = store.upsert_entity(&KgEntityInput {
        id: Some(report.run_id.clone()),
        kind: "PortingRun".to_owned(),
        name: report.run_id.clone(),
        properties: props,
        confidence: Some(1.0),
        source_session_id: Some(report.run_id.clone()),
    })?;
    Ok(entity)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_codec_round_trips_and_rejects_malformed_input() {
        let encoded = encode_hex_bytes(b"\x7fELF");
        assert_eq!(encoded, "7f454c46");
        assert_eq!(decode_hex_bytes("7F454c46").expect("valid"), b"\x7fELF");
        assert!(decode_hex_bytes("abc").is_err());
        assert!(decode_hex_bytes("zz").is_err());
    }
}
