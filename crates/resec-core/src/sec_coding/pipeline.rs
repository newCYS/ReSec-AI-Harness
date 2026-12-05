#![forbid(unsafe_code)]

//! End-to-end secure-coding audit, proof, remediation, regression check, evaluation metrics,
//! and `SQLite` knowledge-graph provenance pipeline.

use std::collections::HashSet;

use resec_types::kg::{KgEntity, KgEntityInput, KgRelationInput};
use resec_types::sec_coding::{
    ProofStatus, RemediationOutcome, RemediationPatch, SecureCodingReport, SourceFileInput,
    VulnCandidate, VulnClass, VulnProofArtifact,
};
use resec_types::sentinel::{SecurityGatePolicy, SentinelRole};
use resec_types::JsonMap;
use serde_json::json;
use uuid::Uuid;

use crate::kg::{KnowledgeGraphStore, SharedKgStore};
use crate::porting::sha256_bytes_hex;
use crate::sec_coding::finder::find_vulnerabilities;
use crate::sec_coding::fixer::{
    apply_remediation_patch, compute_eval_metrics, synthesize_remediation,
};
use crate::sec_coding::prover::{prove_findings, VulnProofHarness};
use crate::sentinel::{evaluate_security_gate, scan_artifacts_for_findings, ArtifactChange};

/// Orchestrates CWE finding -> non-weaponized proving -> minimal remediation -> Sentinel
/// regression gating -> precision/recall/fix-rate evaluation and optional `SQLite` KG storage.
#[derive(Clone)]
pub struct SecureCodingPipeline {
    security_policy: SecurityGatePolicy,
    kg_store: Option<SharedKgStore>,
}

impl std::fmt::Debug for SecureCodingPipeline {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SecureCodingPipeline")
            .field("security_policy", &self.security_policy)
            .field("has_kg_store", &self.kg_store.is_some())
            .finish()
    }
}

impl SecureCodingPipeline {
    /// Creates a pipeline enforcing `security_policy` without KG persistence.
    #[must_use]
    pub const fn new(security_policy: SecurityGatePolicy) -> Self {
        Self {
            security_policy,
            kg_store: None,
        }
    }

    /// Attaches a [`SharedKgStore`] to persist `SecurityAuditTarget`, `SecureCodingRun`, and
    /// `remediated_target` provenance edges.
    #[must_use]
    pub fn with_kg_store(mut self, store: SharedKgStore) -> Self {
        self.kg_store = Some(store);
        self
    }

    /// Executes end-to-end finding, pre-fix proof, patch application, post-fix proof, Sentinel
    /// gate verification, and metric scoring across `files`.
    ///
    /// # Errors
    ///
    /// Returns an error if input validation fails, finding/proving fails, final Sentinel check
    /// cannot execute, or KG persistence fails.
    pub fn run<H: VulnProofHarness>(
        &self,
        files: &[SourceFileInput],
        custom_patches: &[RemediationPatch],
        ground_truth: &[(String, VulnClass)],
        harness: &H,
    ) -> anyhow::Result<SecureCodingReport> {
        let run_id = format!("sec_run_{}", Uuid::new_v4());
        let target_hash = hash_input_corpus(files);
        let findings = find_vulnerabilities(files).map_err(|err| anyhow::anyhow!("{err}"))?;
        let mut proofs = prove_findings(files, &findings, harness)?;
        let mut audit_log = vec![format!(
            "stage=discover files={} findings={} pre_proofs={}",
            files.len(),
            findings.len(),
            proofs.len()
        )];

        let mut working_files = files.to_vec();
        let initial_classes: HashSet<(String, VulnClass)> =
            findings.iter().map(|f| (f.path.clone(), f.class)).collect();
        let mut outcomes = Vec::with_capacity(findings.len());

        for (idx, candidate) in findings.iter().enumerate() {
            let outcome = self.remediate_candidate(
                candidate,
                &mut working_files,
                custom_patches,
                &initial_classes,
                harness,
                proofs.get_mut(idx),
            )?;
            audit_log.push(format!(
                "stage=remediate vuln_id='{}' applied={} cleared={} sentinel={} regressions={}",
                outcome.vuln_id,
                outcome.patch_applied,
                outcome.proof_cleared,
                outcome.sentinel_approved,
                outcome.regressions_detected
            ));
            outcomes.push(outcome);
        }

        let final_verdict = self.evaluate_files_with_sentinel(&working_files)?;
        let metrics = compute_eval_metrics(&findings, ground_truth, &outcomes);
        let passed = final_verdict.approved
            && outcomes.iter().all(|o| {
                o.patch_applied
                    && o.proof_cleared
                    && o.sentinel_approved
                    && o.regressions_detected == 0
            });
        audit_log.push(format!(
            "stage=evaluate precision={:.3} recall={:.3} fix_rate={:.3} passed={passed}",
            metrics.precision, metrics.recall, metrics.fix_rate
        ));

        let report = SecureCodingReport {
            run_id,
            findings,
            proofs,
            outcomes,
            metrics,
            passed,
            audit_log,
        };
        self.persist_to_kg(&target_hash, files, &report)?;
        Ok(report)
    }

    fn remediate_candidate<H: VulnProofHarness>(
        &self,
        candidate: &VulnCandidate,
        working_files: &mut Vec<SourceFileInput>,
        custom_patches: &[RemediationPatch],
        initial_classes: &HashSet<(String, VulnClass)>,
        harness: &H,
        proof_slot: Option<&mut VulnProofArtifact>,
    ) -> anyhow::Result<RemediationOutcome> {
        let Some(current_file) = working_files
            .iter()
            .find(|f| f.path == candidate.path)
            .cloned()
        else {
            anyhow::bail!("missing working file '{}'", candidate.path);
        };

        let patch = select_patch(&current_file, candidate, custom_patches);
        let Some(patch) = patch else {
            return Ok(RemediationOutcome {
                vuln_id: candidate.vuln_id.clone(),
                patch_applied: false,
                proof_cleared: false,
                sentinel_approved: false,
                regressions_detected: 0,
            });
        };

        let Ok(next_files) = apply_remediation_patch(working_files, &patch) else {
            return Ok(RemediationOutcome {
                vuln_id: candidate.vuln_id.clone(),
                patch_applied: false,
                proof_cleared: false,
                sentinel_approved: false,
                regressions_detected: 0,
            });
        };
        *working_files = next_files;

        let updated_file = working_files
            .iter()
            .find(|f| f.path == candidate.path)
            .ok_or_else(|| anyhow::anyhow!("updated file '{}' vanished", candidate.path))?;
        let post_proof = harness.check_vulnerability(updated_file, candidate)?;
        let proof_cleared = post_proof.pre_fix_status == ProofStatus::Fixed;
        if let Some(slot) = proof_slot {
            slot.post_fix_status = Some(post_proof.pre_fix_status);
        }

        let sentinel = self.evaluate_files_with_sentinel(std::slice::from_ref(updated_file))?;
        let after_scan = find_vulnerabilities(std::slice::from_ref(updated_file))
            .map_err(|err| anyhow::anyhow!("{err}"))?;
        let regressions_detected = after_scan
            .iter()
            .filter(|f| !initial_classes.contains(&(f.path.clone(), f.class)))
            .count();

        Ok(RemediationOutcome {
            vuln_id: candidate.vuln_id.clone(),
            patch_applied: true,
            proof_cleared,
            sentinel_approved: sentinel.approved,
            regressions_detected,
        })
    }

    fn evaluate_files_with_sentinel(
        &self,
        files: &[SourceFileInput],
    ) -> anyhow::Result<resec_types::sentinel::SecurityGateVerdict> {
        let changes: Vec<ArtifactChange> = files
            .iter()
            .map(|f| ArtifactChange {
                path: f.path.clone(),
                content: f.content.clone(),
                is_test: false,
            })
            .collect();
        let findings = scan_artifacts_for_findings(&changes);
        evaluate_security_gate(
            SentinelRole::SecurityTesting,
            &findings,
            &self.security_policy,
        )
    }

    fn persist_to_kg(
        &self,
        target_hash: &str,
        files: &[SourceFileInput],
        report: &SecureCodingReport,
    ) -> anyhow::Result<()> {
        let Some(store_arc) = &self.kg_store else {
            return Ok(());
        };
        let mut store = store_arc
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let target_ent = upsert_audit_target(&mut store, target_hash, files, &report.run_id)?;
        let run_ent = upsert_audit_run(&mut store, report)?;

        let mut rel_props = JsonMap::new();
        rel_props.insert("passed".to_owned(), json!(report.passed));
        rel_props.insert("fix_rate".to_owned(), json!(report.metrics.fix_rate));
        store.upsert_relation(&KgRelationInput {
            source_id: run_ent.id,
            relation: "remediated_target".to_owned(),
            target_id: target_ent.id,
            properties: rel_props,
            confidence: Some(1.0),
            source_session_id: Some(report.run_id.clone()),
        })?;
        Ok(())
    }
}

fn select_patch(
    file: &SourceFileInput,
    candidate: &VulnCandidate,
    custom_patches: &[RemediationPatch],
) -> Option<RemediationPatch> {
    if let Some(exact) = custom_patches
        .iter()
        .find(|p| p.vuln_id == candidate.vuln_id)
    {
        return Some(exact.clone());
    }
    if let Some(by_snippet) = custom_patches
        .iter()
        .find(|p| p.path == candidate.path && file.content.matches(&p.target_snippet).count() == 1)
    {
        return Some(RemediationPatch {
            vuln_id: candidate.vuln_id.clone(),
            ..by_snippet.clone()
        });
    }
    synthesize_remediation(file, candidate).ok()
}

fn hash_input_corpus(files: &[SourceFileInput]) -> String {
    let mut combined = String::new();
    for file in files {
        combined.push_str(&file.path);
        combined.push('\n');
        combined.push_str(&file.content);
        combined.push('\0');
    }
    sha256_bytes_hex(combined.as_bytes())
}

fn upsert_audit_target(
    store: &mut KnowledgeGraphStore,
    target_hash: &str,
    files: &[SourceFileInput],
    run_id: &str,
) -> anyhow::Result<KgEntity> {
    let mut props = JsonMap::new();
    props.insert("target_hash".to_owned(), json!(target_hash));
    props.insert("file_count".to_owned(), json!(files.len()));
    let name = files
        .first()
        .map_or_else(|| "corpus".to_owned(), |f| f.path.clone());
    let (ent, _) = store.upsert_entity(&KgEntityInput {
        id: Some(format!("sec_target_{target_hash}")),
        kind: "SecurityAuditTarget".to_owned(),
        name,
        properties: props,
        confidence: Some(1.0),
        source_session_id: Some(run_id.to_owned()),
    })?;
    Ok(ent)
}

fn upsert_audit_run(
    store: &mut KnowledgeGraphStore,
    report: &SecureCodingReport,
) -> anyhow::Result<KgEntity> {
    let mut props = JsonMap::new();
    props.insert("passed".to_owned(), json!(report.passed));
    props.insert("precision".to_owned(), json!(report.metrics.precision));
    props.insert("recall".to_owned(), json!(report.metrics.recall));
    props.insert("fix_rate".to_owned(), json!(report.metrics.fix_rate));
    let (ent, _) = store.upsert_entity(&KgEntityInput {
        id: Some(report.run_id.clone()),
        kind: "SecureCodingRun".to_owned(),
        name: report.run_id.clone(),
        properties: props,
        confidence: Some(1.0),
        source_session_id: Some(report.run_id.clone()),
    })?;
    Ok(ent)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sec_coding::prover::DeterministicStaticProver;

    #[test]
    fn pipeline_remediates_tls_and_weak_crypto_with_perfect_metrics() {
        let files = vec![SourceFileInput {
            path: "src/service.rs".to_owned(),
            content: "fn init(c: Builder) -> Builder { c.danger_accept_invalid_certs(true) }\n"
                .to_owned(),
        }];
        let gt = vec![(
            "src/service.rs".to_owned(),
            VulnClass::TlsVerificationBypass,
        )];
        let pipeline = SecureCodingPipeline::new(SecurityGatePolicy::default());
        let report = pipeline
            .run(&files, &[], &gt, &DeterministicStaticProver)
            .expect("run");
        assert!(report.passed);
        assert!((report.metrics.precision - 1.0).abs() < 1e-9);
        assert!((report.metrics.fix_rate - 1.0).abs() < 1e-9);
    }
}
