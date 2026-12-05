#![forbid(unsafe_code)]

//! Deterministic release readiness verification, `SHA-256` artifact manifest
//! construction, `Sentinel` artifact scanning, and `SQLite` KG provenance.

use std::fmt::Write as _;
use std::sync::PoisonError;

use anyhow::{bail, ensure, Context};
use resec_types::bench::{
    HillclimbReport, ParityDiffReport, ReleaseArtifactDigest, ReleaseChecklistItem,
    ReleaseGateVerdict, ReleaseManifest, TasksetValidationReport,
};
use resec_types::kg::{KgEntity, KgEntityInput, KgRelationInput};
use resec_types::sentinel::{SecurityGatePolicy, SentinelRole};
use resec_types::JsonMap;
use serde_json::json;
use uuid::Uuid;

use crate::kg::{KnowledgeGraphStore, SharedKgStore};
use crate::porting::sha256_bytes_hex;
use crate::sentinel::{evaluate_security_gate, scan_artifacts_for_findings, ArtifactChange};

/// Inputs supplied to [`ReleasePipeline::build_release_manifest`].
#[derive(Debug, Clone)]
pub struct ReleasePipelineInput<'a> {
    /// Target semantic release version string (e.g. `0.10.0`).
    pub version: String,
    /// Validated benchmark taskset gold/no-op report.
    pub taskset_report: &'a TasksetValidationReport,
    /// Baseline-vs-candidate parity diff report.
    pub parity_report: &'a ParityDiffReport,
    /// Bounded hillclimbing report.
    pub hillclimb_report: &'a HillclimbReport,
    /// Release artifacts `(artifact_path, raw_bytes)` to digest and audit.
    pub artifact_payloads: Vec<(String, Vec<u8>)>,
}

/// Verifies release readiness across benchmark validation, parity diffs,
/// hillclimbing monotonicity, `Sentinel` artifact scan, and `SQLite` KG storage.
#[derive(Clone)]
pub struct ReleasePipeline {
    security_policy: SecurityGatePolicy,
    kg_store: Option<SharedKgStore>,
}

impl std::fmt::Debug for ReleasePipeline {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ReleasePipeline")
            .field("security_policy", &self.security_policy)
            .field("has_kg_store", &self.kg_store.is_some())
            .finish_non_exhaustive()
    }
}

impl ReleasePipeline {
    /// Construct a [`ReleasePipeline`] enforcing `security_policy` without KG storage.
    #[must_use]
    pub fn new(security_policy: SecurityGatePolicy) -> Self {
        Self {
            security_policy,
            kg_store: None,
        }
    }

    /// Attach a [`SharedKgStore`] to persist `BenchmarkSuite`, `ReleaseCandidate`,
    /// and `validated_release` provenance edges.
    #[must_use]
    pub fn with_kg_store(mut self, store: SharedKgStore) -> Self {
        self.kg_store = Some(store);
        self
    }

    /// Build a checksummed [`ReleaseManifest`] and persist release provenance if configured.
    ///
    /// # Errors
    ///
    /// Returns an error if `version` is empty, `artifact_payloads` is empty,
    /// `Sentinel` evaluation fails, or KG persistence fails.
    pub fn build_release_manifest(
        &self,
        input: &ReleasePipelineInput<'_>,
    ) -> anyhow::Result<ReleaseManifest> {
        ensure!(
            !input.version.trim().is_empty(),
            "release version cannot be empty"
        );
        ensure!(
            !input.artifact_payloads.is_empty(),
            "release manifest requires at least one artifact payload"
        );

        let release_id = format!("rel_{}", Uuid::new_v4());
        let (artifacts, sentinel_approved) =
            digest_and_audit_artifacts(&input.artifact_payloads, &self.security_policy)?;
        let checklist = build_release_checklist(input, sentinel_approved);
        let verdict = if checklist
            .iter()
            .all(|item| item.verdict == ReleaseGateVerdict::Ready)
        {
            ReleaseGateVerdict::Ready
        } else {
            ReleaseGateVerdict::Blocked
        };

        let manifest_sha256 = compute_manifest_hash(input, verdict, &artifacts);
        let mut manifest = ReleaseManifest {
            release_id,
            version: input.version.clone(),
            taskset_id: input.taskset_report.taskset_id.clone(),
            benchmark_pass_rate: input.parity_report.candidate_pass_rate,
            parity_mean_delta: input.parity_report.mean_delta,
            sentinel_approved,
            verdict,
            checklist,
            artifacts,
            manifest_sha256,
            kg_release_entity_id: None,
        };
        manifest.kg_release_entity_id = self.persist_release_kg(input, &manifest)?;
        Ok(manifest)
    }

    fn persist_release_kg(
        &self,
        input: &ReleasePipelineInput<'_>,
        manifest: &ReleaseManifest,
    ) -> anyhow::Result<Option<String>> {
        let Some(store_arc) = &self.kg_store else {
            return Ok(None);
        };
        let mut store = store_arc.lock().unwrap_or_else(PoisonError::into_inner);
        let suite_ent =
            upsert_benchmark_suite(&mut store, input.taskset_report, &manifest.release_id)?;
        let release_ent = upsert_release_candidate(&mut store, manifest)?;

        let mut rel_props = JsonMap::new();
        rel_props.insert("verdict".to_string(), json!(manifest.verdict));
        rel_props.insert(
            "manifest_sha256".to_string(),
            json!(manifest.manifest_sha256),
        );
        store
            .upsert_relation(&KgRelationInput {
                source_id: release_ent.id.clone(),
                relation: "validated_release".to_string(),
                target_id: suite_ent.id,
                properties: rel_props,
                confidence: Some(1.0),
                source_session_id: Some(manifest.release_id.clone()),
            })
            .context("failed to upsert validated_release KG relation")?;
        Ok(Some(release_ent.id))
    }
}

fn digest_and_audit_artifacts(
    payloads: &[(String, Vec<u8>)],
    security_policy: &SecurityGatePolicy,
) -> anyhow::Result<(Vec<ReleaseArtifactDigest>, bool)> {
    let mut sorted: Vec<&(String, Vec<u8>)> = payloads.iter().collect();
    sorted.sort_by(|a, b| a.0.cmp(&b.0));

    let mut digests = Vec::with_capacity(sorted.len());
    let mut changes = Vec::with_capacity(sorted.len());
    for (path, bytes) in sorted {
        if path.trim().is_empty() {
            bail!("release artifact path cannot be empty");
        }
        digests.push(ReleaseArtifactDigest {
            artifact_path: path.clone(),
            sha256: sha256_bytes_hex(bytes),
            size_bytes: bytes.len() as u64,
        });
        if let Ok(text) = std::str::from_utf8(bytes) {
            changes.push(ArtifactChange {
                path: path.clone(),
                content: text.to_string(),
                is_test: false,
            });
        }
    }

    let findings = scan_artifacts_for_findings(&changes);
    let verdict =
        evaluate_security_gate(SentinelRole::SecurityTesting, &findings, security_policy)?;
    Ok((digests, verdict.approved))
}

fn build_release_checklist(
    input: &ReleasePipelineInput<'_>,
    sentinel_approved: bool,
) -> Vec<ReleaseChecklistItem> {
    vec![
        ReleaseChecklistItem {
            gate_name: "taskset_gold_noop_validation".to_string(),
            verdict: verdict_from_flag(input.taskset_report.all_valid),
            detail: format!(
                "{}/{} tasks validated cleanly",
                input.taskset_report.valid_tasks, input.taskset_report.total_tasks
            ),
        },
        ReleaseChecklistItem {
            gate_name: "parity_diff_gate".to_string(),
            verdict: verdict_from_flag(input.parity_report.gate_passed),
            detail: format!(
                "regressions={} mean_delta={:.4}",
                input.parity_report.regressed_count, input.parity_report.mean_delta
            ),
        },
        ReleaseChecklistItem {
            gate_name: "hillclimb_monotonicity".to_string(),
            verdict: verdict_from_flag(input.hillclimb_report.net_improvement >= 0.0),
            detail: format!(
                "net_improvement={:.4}",
                input.hillclimb_report.net_improvement
            ),
        },
        ReleaseChecklistItem {
            gate_name: "sentinel_artifact_scan".to_string(),
            verdict: verdict_from_flag(sentinel_approved),
            detail: format!("sentinel_approved={sentinel_approved}"),
        },
    ]
}

const fn verdict_from_flag(ok: bool) -> ReleaseGateVerdict {
    if ok {
        ReleaseGateVerdict::Ready
    } else {
        ReleaseGateVerdict::Blocked
    }
}

fn compute_manifest_hash(
    input: &ReleasePipelineInput<'_>,
    verdict: ReleaseGateVerdict,
    artifacts: &[ReleaseArtifactDigest],
) -> String {
    let mut canonical = String::new();
    let _ = writeln!(
        canonical,
        "version={};taskset={};verdict={verdict:?}",
        input.version, input.taskset_report.taskset_id
    );
    for art in artifacts {
        let _ = writeln!(
            canonical,
            "{}:{}:{}",
            art.artifact_path, art.size_bytes, art.sha256
        );
    }
    sha256_bytes_hex(canonical.as_bytes())
}

fn upsert_benchmark_suite(
    store: &mut KnowledgeGraphStore,
    taskset: &TasksetValidationReport,
    release_id: &str,
) -> anyhow::Result<KgEntity> {
    let mut props = JsonMap::new();
    props.insert("total_tasks".to_string(), json!(taskset.total_tasks));
    props.insert("valid_tasks".to_string(), json!(taskset.valid_tasks));
    props.insert("all_valid".to_string(), json!(taskset.all_valid));
    let (ent, _) = store.upsert_entity(&KgEntityInput {
        id: Some(format!("bench_suite_{}", taskset.taskset_id)),
        kind: "BenchmarkSuite".to_string(),
        name: taskset.taskset_id.clone(),
        properties: props,
        confidence: Some(1.0),
        source_session_id: Some(release_id.to_string()),
    })?;
    Ok(ent)
}

fn upsert_release_candidate(
    store: &mut KnowledgeGraphStore,
    manifest: &ReleaseManifest,
) -> anyhow::Result<KgEntity> {
    let mut props = JsonMap::new();
    props.insert("version".to_string(), json!(manifest.version));
    props.insert("verdict".to_string(), json!(manifest.verdict));
    props.insert(
        "manifest_sha256".to_string(),
        json!(manifest.manifest_sha256),
    );
    props.insert("pass_rate".to_string(), json!(manifest.benchmark_pass_rate));
    let (ent, _) = store.upsert_entity(&KgEntityInput {
        id: Some(manifest.release_id.clone()),
        kind: "ReleaseCandidate".to_string(),
        name: format!("resec-{}", manifest.version),
        properties: props,
        confidence: Some(1.0),
        source_session_id: Some(manifest.release_id.clone()),
    })?;
    Ok(ent)
}
