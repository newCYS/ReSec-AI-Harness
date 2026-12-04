#![forbid(unsafe_code)]

//! Clean-room build-check-refine loop engine with P11 Sentinel gating and optional SQLite
//! knowledge-graph persistence.

use std::fmt::Write as _;
use std::future::Future;

use anyhow::ensure;
use resec_types::craft::{
    CraftLoopReport, CraftStage, ParityCheckResult, RebuildArtifact, StudySpec,
};
use resec_types::kg::{KgEntityInput, KgRelationInput};
use resec_types::sentinel::SecurityGatePolicy;
use resec_types::JsonMap;
use serde_json::json;
use uuid::Uuid;

use crate::craft::rebuild::{
    verify_rebuild_coverage, CleanRoomEnvelope, RebuildVerificationReport,
};
use crate::kg::SharedKgStore;

/// Produces clean-room implementation artifacts from a frozen specification and prior feedback.
pub trait CraftBuilder: Send + Sync {
    /// Generates candidate [`RebuildArtifact`]s for `iteration` using only `envelope` and
    /// `prior_feedback`.
    fn build(
        &self,
        envelope: &CleanRoomEnvelope,
        iteration: u32,
        prior_feedback: &[ParityCheckResult],
    ) -> impl Future<Output = anyhow::Result<Vec<RebuildArtifact>>> + Send;
}

/// Evaluates behavioral parity checks against a [`StudySpec`] and rebuilt artifacts.
pub trait ParityVerifier: Send + Sync {
    /// Runs differential or acceptance checks for `iteration` and returns itemized results.
    fn verify(
        &self,
        spec: &StudySpec,
        artifacts: &[RebuildArtifact],
        iteration: u32,
    ) -> impl Future<Output = anyhow::Result<Vec<ParityCheckResult>>> + Send;
}

/// Configuration for [`CraftLoopEngine`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CraftLoopConfig {
    /// Maximum build-check-refine iterations permitted before blocking.
    pub max_iterations: u32,
    /// P11 Sentinel security gate policy enforced on every iteration.
    pub security_policy: SecurityGatePolicy,
    /// Optional reference corpus excerpts checked for clean-room shingle overlap.
    pub reference_texts: Vec<String>,
}

impl Default for CraftLoopConfig {
    fn default() -> Self {
        Self {
            max_iterations: 4,
            security_policy: SecurityGatePolicy::default(),
            reference_texts: Vec::new(),
        }
    }
}

/// Orchestrates iterative `CleanRoomRebuild -> Check -> Refine -> Verified | Blocked` runs.
#[derive(Clone)]
pub struct CraftLoopEngine {
    config: CraftLoopConfig,
    kg_store: Option<SharedKgStore>,
}

impl std::fmt::Debug for CraftLoopEngine {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CraftLoopEngine")
            .field("config", &self.config)
            .field("has_kg_store", &self.kg_store.is_some())
            .finish()
    }
}

impl CraftLoopEngine {
    /// Creates a loop engine with `config` and no knowledge-graph persistence.
    #[must_use]
    pub const fn new(config: CraftLoopConfig) -> Self {
        Self {
            config,
            kg_store: None,
        }
    }

    /// Attaches a shared [`SharedKgStore`] to persist `CraftSpec`, `CraftRun`, and `verifies_spec`
    /// audit records.
    #[must_use]
    pub fn with_kg_store(mut self, store: SharedKgStore) -> Self {
        self.kg_store = Some(store);
        self
    }

    /// Executes the clean-room build-check-refine loop for `envelope`.
    ///
    /// # Errors
    ///
    /// Returns an error if `max_iterations == 0`, `envelope` fails integrity validation, the
    /// builder or parity verifier returns an error, or KG persistence fails.
    pub async fn run<B: CraftBuilder, V: ParityVerifier>(
        &self,
        envelope: &CleanRoomEnvelope,
        builder: &B,
        verifier: &V,
    ) -> anyhow::Result<CraftLoopReport> {
        ensure!(
            self.config.max_iterations > 0,
            "craft loop max_iterations must be at least 1"
        );
        envelope
            .verify_integrity()
            .map_err(|err| anyhow::anyhow!("{err}"))?;

        let run_id = format!("craft_{}", Uuid::new_v4());
        let mut audit_log = vec![format!(
            "stage=spec_frozen spec_id='{}' hash={}",
            envelope.spec.spec_id, envelope.frozen_spec_hash
        )];
        let ref_slices: Vec<&str> = self
            .config
            .reference_texts
            .iter()
            .map(String::as_str)
            .collect();

        let mut prior_feedback: Vec<ParityCheckResult> = Vec::new();
        let mut last_artifacts: Vec<RebuildArtifact> = Vec::new();
        let mut last_parity: Vec<ParityCheckResult> = Vec::new();

        for iteration in 1..=self.config.max_iterations {
            audit_log.push(format!("stage=clean_room_rebuild iteration={iteration}"));
            last_artifacts = builder.build(envelope, iteration, &prior_feedback).await?;

            let Some(coverage) = self.evaluate_coverage_step(
                envelope,
                &last_artifacts,
                &ref_slices,
                iteration,
                &mut audit_log,
            ) else {
                return self.finish_report(
                    envelope,
                    &run_id,
                    iteration,
                    CraftStage::Blocked,
                    Vec::new(),
                    last_artifacts,
                    audit_log,
                );
            };

            audit_log.push(format!("stage=check iteration={iteration}"));
            last_parity = verifier
                .verify(&envelope.spec, &last_artifacts, iteration)
                .await?;
            let all_parity_passed =
                !last_parity.is_empty() && last_parity.iter().all(|item| item.passed);

            if coverage.passed && all_parity_passed {
                audit_log.push(format!("stage=verified iteration={iteration}"));
                return self.finish_report(
                    envelope,
                    &run_id,
                    iteration,
                    CraftStage::Verified,
                    last_parity,
                    last_artifacts,
                    audit_log,
                );
            }

            if iteration < self.config.max_iterations {
                prior_feedback = build_refine_feedback(&coverage, &last_parity);
                let failed_ids = summarize_failed_checks(&prior_feedback);
                audit_log.push(format!(
                    "stage=refine iteration={iteration} failed_checks=[{failed_ids}]"
                ));
            }
        }

        audit_log.push(format!(
            "stage=blocked iteration={} reason=max_iterations_exhausted",
            self.config.max_iterations
        ));
        self.finish_report(
            envelope,
            &run_id,
            self.config.max_iterations,
            CraftStage::Blocked,
            last_parity,
            last_artifacts,
            audit_log,
        )
    }

    fn evaluate_coverage_step(
        &self,
        envelope: &CleanRoomEnvelope,
        artifacts: &[RebuildArtifact],
        ref_slices: &[&str],
        iteration: u32,
        audit_log: &mut Vec<String>,
    ) -> Option<RebuildVerificationReport> {
        let coverage = match verify_rebuild_coverage(
            envelope,
            artifacts,
            ref_slices,
            &self.config.security_policy,
        ) {
            Ok(report) => report,
            Err(err) => {
                audit_log.push(format!("stage=blocked iteration={iteration} error={err}"));
                return None;
            }
        };
        if has_hard_block(&coverage) {
            audit_log.push(format!(
                "stage=blocked iteration={iteration} reasons='{}'",
                coverage.reasons.join("; ")
            ));
            return None;
        }
        Some(coverage)
    }

    #[allow(clippy::too_many_arguments)]
    fn finish_report(
        &self,
        envelope: &CleanRoomEnvelope,
        run_id: &str,
        iterations: u32,
        final_stage: CraftStage,
        parity_results: Vec<ParityCheckResult>,
        artifacts: Vec<RebuildArtifact>,
        audit_log: Vec<String>,
    ) -> anyhow::Result<CraftLoopReport> {
        let report = CraftLoopReport {
            run_id: run_id.to_owned(),
            spec_id: envelope.spec.spec_id.clone(),
            mode: envelope.spec.mode,
            iterations,
            final_stage,
            parity_results,
            artifacts,
            audit_log,
        };
        self.persist_to_kg(envelope, &report)?;
        Ok(report)
    }

    fn persist_to_kg(
        &self,
        envelope: &CleanRoomEnvelope,
        report: &CraftLoopReport,
    ) -> anyhow::Result<()> {
        let Some(store_arc) = &self.kg_store else {
            return Ok(());
        };
        let mut store = store_arc
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        let mut spec_props = JsonMap::new();
        spec_props.insert("spec_id".to_owned(), json!(envelope.spec.spec_id));
        spec_props.insert(
            "frozen_spec_hash".to_owned(),
            json!(envelope.frozen_spec_hash),
        );
        spec_props.insert("mode".to_owned(), json!(envelope.spec.mode));
        let (spec_entity, _) = store.upsert_entity(&KgEntityInput {
            id: Some(format!("craft_spec_{}", envelope.spec.spec_id)),
            kind: "CraftSpec".to_owned(),
            name: envelope.spec.subject_name.clone(),
            properties: spec_props,
            confidence: Some(1.0),
            source_session_id: Some(report.run_id.clone()),
        })?;

        let mut run_props = JsonMap::new();
        run_props.insert("final_stage".to_owned(), json!(report.final_stage));
        run_props.insert("iterations".to_owned(), json!(report.iterations));
        run_props.insert("mode".to_owned(), json!(report.mode));
        run_props.insert("spec_hash".to_owned(), json!(envelope.frozen_spec_hash));
        let (run_entity, _) = store.upsert_entity(&KgEntityInput {
            id: Some(report.run_id.clone()),
            kind: "CraftRun".to_owned(),
            name: report.run_id.clone(),
            properties: run_props,
            confidence: Some(1.0),
            source_session_id: Some(report.run_id.clone()),
        })?;

        let mut rel_props = JsonMap::new();
        rel_props.insert("final_stage".to_owned(), json!(report.final_stage));
        rel_props.insert("iterations".to_owned(), json!(report.iterations));
        store.upsert_relation(&KgRelationInput {
            source_id: run_entity.id,
            relation: "verifies_spec".to_owned(),
            target_id: spec_entity.id,
            properties: rel_props,
            confidence: Some(1.0),
            source_session_id: Some(report.run_id.clone()),
        })?;
        Ok(())
    }
}

fn has_hard_block(coverage: &RebuildVerificationReport) -> bool {
    !coverage.security_verdict.approved
        || coverage
            .overlap
            .as_ref()
            .is_some_and(|report| !report.passed)
}

fn build_refine_feedback(
    coverage: &RebuildVerificationReport,
    parity: &[ParityCheckResult],
) -> Vec<ParityCheckResult> {
    let mut feedback = parity.to_vec();
    for missing_req in &coverage.missing_req_ids {
        feedback.push(ParityCheckResult {
            check_id: format!("coverage:{missing_req}"),
            req_id: missing_req.clone(),
            passed: false,
            expected: format!("Requirement {missing_req} implemented"),
            actual: "Missing requirement coverage declaration".to_owned(),
            diagnostic: format!("Implement requirement {missing_req} cleanly."),
        });
    }
    feedback
}

fn summarize_failed_checks(results: &[ParityCheckResult]) -> String {
    let mut out = String::new();
    for item in results.iter().filter(|item| !item.passed) {
        if !out.is_empty() {
            out.push_str(", ");
        }
        let _ = write!(out, "{}", item.check_id);
    }
    if out.is_empty() {
        out.push_str("empty_parity_results");
    }
    out
}

#[cfg(test)]
mod tests {
    use resec_types::craft::{CraftMode, EvidenceKind, SpecRequirement};

    use super::*;
    use crate::craft::evidence::EvidenceLedger;

    struct SinglePassBuilder;
    impl CraftBuilder for SinglePassBuilder {
        fn build(
            &self,
            envelope: &CleanRoomEnvelope,
            _iteration: u32,
            _prior_feedback: &[ParityCheckResult],
        ) -> impl Future<Output = anyhow::Result<Vec<RebuildArtifact>>> + Send {
            let reqs = envelope
                .spec
                .requirements
                .iter()
                .map(|req| req.req_id.clone())
                .collect();
            std::future::ready(Ok(vec![RebuildArtifact {
                path: "src/ok.rs".to_owned(),
                content: "pub fn ok() -> u8 { 1 }".to_owned(),
                implemented_req_ids: reqs,
                clean_room_attested: true,
            }]))
        }
    }

    struct SinglePassVerifier;
    impl ParityVerifier for SinglePassVerifier {
        fn verify(
            &self,
            spec: &StudySpec,
            _artifacts: &[RebuildArtifact],
            _iteration: u32,
        ) -> impl Future<Output = anyhow::Result<Vec<ParityCheckResult>>> + Send {
            std::future::ready(Ok(vec![ParityCheckResult {
                check_id: "chk-1".to_owned(),
                req_id: spec.requirements[0].req_id.clone(),
                passed: true,
                expected: "1".to_owned(),
                actual: "1".to_owned(),
                diagnostic: "matched".to_owned(),
            }]))
        }
    }

    #[tokio::test]
    async fn single_pass_verified_run_records_audit_log() {
        let mut ledger = EvidenceLedger::new(CraftMode::CleanRoom);
        ledger
            .record(
                "ev-1",
                EvidenceKind::PublicApi,
                "spec://ok.md",
                "Returns constant 1",
                vec!["ok() == 1".to_owned()],
            )
            .expect("record");
        let spec = StudySpec {
            spec_id: "spec-unit".to_owned(),
            subject_name: "Unit Subject".to_owned(),
            mode: CraftMode::CleanRoom,
            deep_opt_in: None,
            requirements: vec![SpecRequirement {
                req_id: "R1".to_owned(),
                title: "Return one".to_owned(),
                description: "Return 1".to_owned(),
                supporting_evidence_ids: vec!["ev-1".to_owned()],
                acceptance_check: "ok() == 1".to_owned(),
            }],
            evidence: ledger.into_records(),
        };
        let envelope = CleanRoomEnvelope::seal(spec).expect("seal");
        let engine = CraftLoopEngine::new(CraftLoopConfig::default());
        let report = engine
            .run(&envelope, &SinglePassBuilder, &SinglePassVerifier)
            .await
            .expect("run");
        assert_eq!(report.final_stage, CraftStage::Verified);
        assert_eq!(report.iterations, 1);
    }
}
