#![forbid(unsafe_code)]

use std::future::Future;

use resec_types::craft::{
    CraftMode, CraftStage, EvidenceKind, ParityCheckResult, RebuildArtifact, SpecRequirement,
    StudySpec,
};
use resec_types::sentinel::SecurityGatePolicy;

use resec_core::craft::{
    CleanRoomEnvelope, CraftBuilder, CraftLoopConfig, CraftLoopEngine, EvidenceLedger,
    ParityVerifier,
};

fn build_test_envelope() -> CleanRoomEnvelope {
    let mut ledger = EvidenceLedger::new(CraftMode::CleanRoom);
    ledger
        .record(
            "ev-sum",
            EvidenceKind::BehaviorSample,
            "spec://sum.md",
            "Saturating u16 accumulator",
            vec!["Overflow saturates at u16::MAX instead of wrapping".to_owned()],
        )
        .expect("record evidence");

    let spec = StudySpec {
        spec_id: "spec-acc".to_owned(),
        subject_name: "Saturating Accumulator".to_owned(),
        mode: CraftMode::CleanRoom,
        deep_opt_in: None,
        requirements: vec![SpecRequirement {
            req_id: "REQ-SAT".to_owned(),
            title: "Saturating add".to_owned(),
            description: "Add inputs using saturating arithmetic.".to_owned(),
            supporting_evidence_ids: vec!["ev-sum".to_owned()],
            acceptance_check: "65530 + 20 == 65535".to_owned(),
        }],
        evidence: ledger.into_records(),
    };
    CleanRoomEnvelope::seal(spec).expect("seal envelope")
}

struct IterativeBuilder;
impl CraftBuilder for IterativeBuilder {
    fn build(
        &self,
        _envelope: &CleanRoomEnvelope,
        iteration: u32,
        prior_feedback: &[ParityCheckResult],
    ) -> impl Future<Output = anyhow::Result<Vec<RebuildArtifact>>> + Send {
        let content = if iteration == 1 {
            "pub fn add(a: u16, b: u16) -> u16 { a.wrapping_add(b) }".to_owned()
        } else {
            assert!(
                prior_feedback.iter().any(|item| !item.passed),
                "expected failing feedback on refine iteration"
            );
            "pub fn add(a: u16, b: u16) -> u16 { a.saturating_add(b) }".to_owned()
        };
        std::future::ready(Ok(vec![RebuildArtifact {
            path: "src/acc.rs".to_owned(),
            content,
            implemented_req_ids: vec!["REQ-SAT".to_owned()],
            clean_room_attested: true,
        }]))
    }
}

struct SaturatingParityVerifier;
impl ParityVerifier for SaturatingParityVerifier {
    fn verify(
        &self,
        _spec: &StudySpec,
        artifacts: &[RebuildArtifact],
        _iteration: u32,
    ) -> impl Future<Output = anyhow::Result<Vec<ParityCheckResult>>> + Send {
        let passed = artifacts[0].content.contains("saturating_add");
        std::future::ready(Ok(vec![ParityCheckResult {
            check_id: "chk-sat-overflow".to_owned(),
            req_id: "REQ-SAT".to_owned(),
            passed,
            expected: "65535".to_owned(),
            actual: if passed { "65535" } else { "14" }.to_owned(),
            diagnostic: if passed {
                "overflow saturated".to_owned()
            } else {
                "wrapped instead of saturating".to_owned()
            },
        }]))
    }
}

struct CopiedCodeBuilder {
    copied: String,
}
impl CraftBuilder for CopiedCodeBuilder {
    fn build(
        &self,
        _envelope: &CleanRoomEnvelope,
        _iteration: u32,
        _prior_feedback: &[ParityCheckResult],
    ) -> impl Future<Output = anyhow::Result<Vec<RebuildArtifact>>> + Send {
        std::future::ready(Ok(vec![RebuildArtifact {
            path: "src/copied.rs".to_owned(),
            content: self.copied.clone(),
            implemented_req_ids: vec!["REQ-SAT".to_owned()],
            clean_room_attested: true,
        }]))
    }
}

struct AlwaysFailingVerifier;
impl ParityVerifier for AlwaysFailingVerifier {
    fn verify(
        &self,
        _spec: &StudySpec,
        _artifacts: &[RebuildArtifact],
        _iteration: u32,
    ) -> impl Future<Output = anyhow::Result<Vec<ParityCheckResult>>> + Send {
        std::future::ready(Ok(vec![ParityCheckResult {
            check_id: "chk-never".to_owned(),
            req_id: "REQ-SAT".to_owned(),
            passed: false,
            expected: "match".to_owned(),
            actual: "mismatch".to_owned(),
            diagnostic: "persistent parity mismatch".to_owned(),
        }]))
    }
}

#[tokio::test]
async fn craft_loop_converges_from_fail_through_refine_to_verified() {
    let envelope = build_test_envelope();
    let engine = CraftLoopEngine::new(CraftLoopConfig::default());
    let report = engine
        .run(&envelope, &IterativeBuilder, &SaturatingParityVerifier)
        .await
        .expect("run converges");

    assert_eq!(report.final_stage, CraftStage::Verified);
    assert_eq!(report.iterations, 2);
    assert!(report.parity_results.iter().all(|item| item.passed));
    assert!(report
        .audit_log
        .iter()
        .any(|entry| entry.contains("stage=refine iteration=1")));
    assert!(report
        .audit_log
        .iter()
        .any(|entry| entry.contains("stage=verified iteration=2")));
}

#[tokio::test]
async fn craft_loop_hard_blocks_provenance_violation_without_refining() {
    let envelope = build_test_envelope();
    let reference = "pub fn saturating_accumulator_reference_impl(a: u16, b: u16) -> u16 { a.saturating_add(b) }".to_owned();
    let engine = CraftLoopEngine::new(CraftLoopConfig {
        max_iterations: 4,
        security_policy: SecurityGatePolicy::default(),
        reference_texts: vec![reference.clone()],
    });
    let report = engine
        .run(
            &envelope,
            &CopiedCodeBuilder { copied: reference },
            &SaturatingParityVerifier,
        )
        .await
        .expect("hard block report");

    assert_eq!(report.final_stage, CraftStage::Blocked);
    assert_eq!(report.iterations, 1);
    assert!(report
        .audit_log
        .iter()
        .any(|entry| entry.contains("stage=blocked iteration=1")));
}

#[tokio::test]
async fn craft_loop_blocks_when_max_iterations_exhausted() {
    let envelope = build_test_envelope();
    let engine = CraftLoopEngine::new(CraftLoopConfig {
        max_iterations: 2,
        security_policy: SecurityGatePolicy::default(),
        reference_texts: Vec::new(),
    });
    let report = engine
        .run(&envelope, &IterativeBuilder, &AlwaysFailingVerifier)
        .await
        .expect("exhausted report");

    assert_eq!(report.final_stage, CraftStage::Blocked);
    assert_eq!(report.iterations, 2);
    assert!(!report.parity_results.is_empty());
    assert!(report.parity_results.iter().all(|item| !item.passed));
    assert!(report
        .audit_log
        .iter()
        .any(|entry| entry.contains("max_iterations_exhausted")));
}
