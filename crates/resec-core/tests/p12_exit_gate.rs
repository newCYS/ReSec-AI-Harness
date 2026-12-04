#![forbid(unsafe_code)]

use std::future::Future;
use std::sync::{Arc, Mutex};

use resec_core::craft::{
    check_clean_room_provenance, validate_study_spec, verify_rebuild_coverage, CleanRoomEnvelope,
    CraftBoundaryGuard, CraftBuilder, CraftLoopConfig, CraftLoopEngine, EvidenceLedger,
    ParityVerifier, DEFAULT_MAX_OVERLAP_RATIO, DEFAULT_SHINGLE_WORDS,
};
use resec_core::env::{CriterionRule, DeterministicRubricJudge, TraceJudge};
use resec_core::kg::KnowledgeGraphStore;
use resec_perm::{PathAccess, PathCheck};
use resec_types::craft::{
    CraftLoopReport, CraftMode, CraftStage, DeepModeOptIn, EvidenceKind, ParityCheckResult,
    RebuildArtifact, SpecRequirement, StudySpec,
};
use resec_types::eval::{
    EpisodeStatus, EpisodeTrace, JudgeCriterion, JudgeRubric, TraceEvent, TraceEventKind,
};
use resec_types::sentinel::SecurityGatePolicy;
use resec_types::JsonMap;
use serde_json::json;

fn crc_envelope() -> CleanRoomEnvelope {
    let mut ledger = EvidenceLedger::new(CraftMode::CleanRoom);
    ledger
        .record(
            "ev-crc",
            EvidenceKind::InterfaceContract,
            "spec://frame.md",
            "Frame envelope with magic header and payload length",
            vec![
                "Header magic equals CF01".to_owned(),
                "Length u16 big-endian precedes payload".to_owned(),
            ],
        )
        .expect("record evidence");

    let spec = StudySpec {
        spec_id: "spec-cf01".to_owned(),
        subject_name: "CF01 Frame Parser".to_owned(),
        mode: CraftMode::CleanRoom,
        deep_opt_in: None,
        requirements: vec![
            SpecRequirement {
                req_id: "REQ-MAGIC".to_owned(),
                title: "Check magic header".to_owned(),
                description: "Accept only frames starting with CF01.".to_owned(),
                supporting_evidence_ids: vec!["ev-crc".to_owned()],
                acceptance_check: "header[..4] == b\"CF01\"".to_owned(),
            },
            SpecRequirement {
                req_id: "REQ-LEN".to_owned(),
                title: "Enforce exact payload length".to_owned(),
                description: "Reject truncated or oversized payloads.".to_owned(),
                supporting_evidence_ids: vec!["ev-crc".to_owned()],
                acceptance_check: "payload.len() == declared_len".to_owned(),
            },
        ],
        evidence: ledger.into_records(),
    };
    CleanRoomEnvelope::seal(spec).expect("seal envelope")
}

struct GateBuilder;
impl CraftBuilder for GateBuilder {
    fn build(
        &self,
        _envelope: &CleanRoomEnvelope,
        iteration: u32,
        prior_feedback: &[ParityCheckResult],
    ) -> impl Future<Output = anyhow::Result<Vec<RebuildArtifact>>> + Send {
        let code = if iteration == 1 {
            "pub fn decode_cf01(buf: &[u8]) -> Option<&[u8]> { buf.starts_with(b\"CF01\").then_some(&buf[4..]) }".to_owned()
        } else {
            assert!(
                prior_feedback
                    .iter()
                    .any(|item| item.req_id == "REQ-LEN" && !item.passed),
                "refine pass must carry REQ-LEN feedback"
            );
            "pub fn decode_cf01(buf: &[u8]) -> Option<&[u8]> { \
             if !buf.starts_with(b\"CF01\") || buf.len() < 6 { return None; } \
             let n = usize::from(u16::from_be_bytes([buf[4], buf[5]])); \
             (buf.len() == 6 + n).then_some(&buf[6..]) }"
                .to_owned()
        };
        std::future::ready(Ok(vec![RebuildArtifact {
            path: "src/cf01.rs".to_owned(),
            content: code,
            implemented_req_ids: vec!["REQ-MAGIC".to_owned(), "REQ-LEN".to_owned()],
            clean_room_attested: true,
        }]))
    }
}

struct GateVerifier;
impl ParityVerifier for GateVerifier {
    fn verify(
        &self,
        _spec: &StudySpec,
        artifacts: &[RebuildArtifact],
        _iteration: u32,
    ) -> impl Future<Output = anyhow::Result<Vec<ParityCheckResult>>> + Send {
        let content = &artifacts[0].content;
        let len_checked = content.contains("u16::from_be_bytes");
        std::future::ready(Ok(vec![
            ParityCheckResult {
                check_id: "chk-magic".to_owned(),
                req_id: "REQ-MAGIC".to_owned(),
                passed: content.contains("CF01"),
                expected: "CF01".to_owned(),
                actual: "CF01".to_owned(),
                diagnostic: "magic validated".to_owned(),
            },
            ParityCheckResult {
                check_id: "chk-len".to_owned(),
                req_id: "REQ-LEN".to_owned(),
                passed: len_checked,
                expected: "exact length match".to_owned(),
                actual: if len_checked {
                    "exact length match"
                } else {
                    "unchecked trailing slice"
                }
                .to_owned(),
                diagnostic: if len_checked {
                    "length enforced".to_owned()
                } else {
                    "missing u16 length check".to_owned()
                },
            },
        ]))
    }
}

fn craft_report_to_trace(report: &CraftLoopReport) -> EpisodeTrace {
    let status = if report.final_stage == CraftStage::Verified {
        EpisodeStatus::Succeeded
    } else {
        EpisodeStatus::Failed
    };
    let events = report
        .audit_log
        .iter()
        .enumerate()
        .map(|(idx, entry)| TraceEvent {
            seq: u64::try_from(idx + 1).unwrap_or(u64::MAX),
            timestamp_ms: 1_700_000_000_000 + u64::try_from(idx).unwrap_or(0),
            actor: "craft".to_owned(),
            kind: TraceEventKind::Checkpoint,
            payload: json!({ "entry": entry, "stage": report.final_stage }),
            token_count: entry.len(),
        })
        .collect();

    EpisodeTrace {
        episode_id: format!("ep_{}", report.run_id),
        env_id: "craft-env".to_owned(),
        agent_id: "craft-builder".to_owned(),
        task_id: report.spec_id.clone(),
        status,
        started_at_ms: 1_700_000_000_000,
        finished_at_ms: Some(1_700_000_001_000),
        total_reward: if status == EpisodeStatus::Succeeded {
            1.0
        } else {
            0.0
        },
        events,
        metadata: JsonMap::new(),
    }
}

#[test]
fn gate_1_clean_room_boundary_deep_opt_in_and_safety_scope() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ws = dir.path().join("workspace");
    let ref_dir = dir.path().join("reference");
    std::fs::create_dir_all(&ws).expect("mkdir ws");
    std::fs::create_dir_all(&ref_dir).expect("mkdir ref");
    let bin = ref_dir.join("sample.bin");
    std::fs::write(&bin, b"CF01\x00\x01A").expect("write bin");
    let bin_str = bin.to_string_lossy().into_owned();

    let mut guard = CraftBoundaryGuard::new_clean_room(&ws, &ref_dir);
    assert!(matches!(
        guard.check_access(&bin_str, PathAccess::Read),
        PathCheck::Denied(_)
    ));

    guard
        .enable_deep_mode(DeepModeOptIn {
            project_id: "cf01-interop".to_owned(),
            authorized_by: "reviewer".to_owned(),
            justification: "Lawful preservation parsing study for user-owned file".to_owned(),
            recorded_at_ms: 1_700_000_000_123,
        })
        .expect("deep opt-in succeeds");
    assert!(!matches!(
        guard.check_access(&bin_str, PathAccess::Read),
        PathCheck::Denied(_)
    ));
    assert!(matches!(
        guard.check_access(&bin_str, PathAccess::Write),
        PathCheck::Denied(_)
    ));

    let mut ledger = EvidenceLedger::new(CraftMode::CleanRoom);
    assert!(ledger
        .record(
            "ev-prohibited",
            EvidenceKind::BehaviorSample,
            "spec://bad",
            "Contains firmware key extraction note",
            vec!["prohibited".to_owned()],
        )
        .is_err());

    let mut envelope = crc_envelope();
    assert!(validate_study_spec(&envelope.spec).is_ok());
    envelope.spec.subject_name = "exploit payload dropper".to_owned();
    assert!(validate_study_spec(&envelope.spec).is_err());
}

#[test]
fn gate_2_clean_room_envelope_provenance_and_sentinel_gate() {
    let mut envelope = crc_envelope();
    assert!(envelope.verify_integrity().is_ok());

    let original_hash = envelope.frozen_spec_hash.clone();
    envelope.spec.requirements[0].title = "Modified requirement".to_owned();
    assert_eq!(envelope.frozen_spec_hash, original_hash);
    assert!(envelope.verify_integrity().is_err());

    let clean_envelope = crc_envelope();
    let reference = [
        "pub fn decode_cf01_reference_header_and_exact_payload_len(frame: &[u8]) -> Option<&[u8]> { \
         if frame.len() < 6 { return None; } Some(&frame[6..]) }",
    ];
    let clean_artifact = vec![RebuildArtifact {
        path: "src/clean.rs".to_owned(),
        content:
            "pub fn read_packet(raw: &[u8]) -> bool { raw.len() >= 6 && &raw[..4] == b\"CF01\" }"
                .to_owned(),
        implemented_req_ids: vec!["REQ-MAGIC".to_owned(), "REQ-LEN".to_owned()],
        clean_room_attested: true,
    }];
    let overlap_ok = check_clean_room_provenance(
        &reference,
        &clean_artifact,
        DEFAULT_SHINGLE_WORDS,
        DEFAULT_MAX_OVERLAP_RATIO,
    )
    .expect("clean provenance check");
    assert!(overlap_ok.passed);

    let copied_artifact = vec![RebuildArtifact {
        path: "src/copied.rs".to_owned(),
        content: reference[0].to_owned(),
        implemented_req_ids: vec!["REQ-MAGIC".to_owned(), "REQ-LEN".to_owned()],
        clean_room_attested: true,
    }];
    let overlap_fail = check_clean_room_provenance(
        &reference,
        &copied_artifact,
        DEFAULT_SHINGLE_WORDS,
        DEFAULT_MAX_OVERLAP_RATIO,
    )
    .expect("copied provenance check");
    assert!(!overlap_fail.passed);

    let bad_sentinel = vec![RebuildArtifact {
        path: "src/unsafe_impl.rs".to_owned(),
        content: "pub fn danger() { unsafe {} }".to_owned(),
        implemented_req_ids: vec!["REQ-MAGIC".to_owned(), "REQ-LEN".to_owned()],
        clean_room_attested: true,
    }];
    let report = verify_rebuild_coverage(
        &clean_envelope,
        &bad_sentinel,
        &[],
        &SecurityGatePolicy::default(),
    )
    .expect("sentinel gate evaluation");
    assert!(!report.passed);
    assert!(!report.security_verdict.approved);
}

#[tokio::test]
async fn gate_3_craft_refine_loop_persists_to_sqlite_kg_across_reopen() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("craft_kg.sqlite");
    let store = Arc::new(Mutex::new(
        KnowledgeGraphStore::open(&db_path).expect("open sqlite kg"),
    ));

    let envelope = crc_envelope();
    let engine = CraftLoopEngine::new(CraftLoopConfig::default()).with_kg_store(Arc::clone(&store));
    let report = engine
        .run(&envelope, &GateBuilder, &GateVerifier)
        .await
        .expect("loop run");

    assert_eq!(report.final_stage, CraftStage::Verified);
    assert_eq!(report.iterations, 2);
    drop(engine);
    drop(store);

    let reopened = KnowledgeGraphStore::open(&db_path).expect("reopen sqlite kg");
    let spec_id = format!("craft_spec_{}", envelope.spec.spec_id);
    let spec_entity = reopened
        .get_entity(&spec_id)
        .expect("query spec")
        .expect("CraftSpec entity exists");
    assert_eq!(spec_entity.kind, "CraftSpec");

    let run_entity = reopened
        .get_entity(&report.run_id)
        .expect("query run")
        .expect("CraftRun entity exists");
    assert_eq!(run_entity.kind, "CraftRun");

    let nbrs = reopened
        .neighbors(&report.run_id, Some("verifies_spec"), 1, false)
        .expect("query verifies_spec");
    assert!(nbrs
        .relations
        .iter()
        .any(|rel| rel.relation == "verifies_spec" && rel.target_id == spec_entity.id));
}

#[tokio::test]
async fn gate_4_p10_isolated_judge_audits_craft_episode() {
    let envelope = crc_envelope();
    let engine = CraftLoopEngine::new(CraftLoopConfig::default());
    let verified_report = engine
        .run(&envelope, &GateBuilder, &GateVerifier)
        .await
        .expect("verified run");

    let mut blocked_report = verified_report.clone();
    blocked_report.run_id = "craft_blocked_case".to_owned();
    blocked_report.final_stage = CraftStage::Blocked;
    blocked_report.audit_log = vec!["stage=blocked reason=policy_violation".to_owned()];

    let rubric = JudgeRubric {
        rubric_id: "craft-exit-audit".to_owned(),
        pass_threshold: 1.0,
        criteria: vec![
            JudgeCriterion {
                name: "episode_succeeded".to_owned(),
                description: "Craft loop ended in Verified stage".to_owned(),
                weight: 0.5,
                required: true,
            },
            JudgeCriterion {
                name: "verified_stage".to_owned(),
                description: "Audit trail recorded stage=verified".to_owned(),
                weight: 0.5,
                required: true,
            },
        ],
    };

    let judge = DeterministicRubricJudge::new("isolated-craft-judge")
        .with_rule("episode_succeeded", CriterionRule::EpisodeSucceeded)
        .with_rule(
            "verified_stage",
            CriterionRule::ContainsPayloadSubstring("stage=verified".to_owned()),
        );

    let pass_verdict = judge
        .evaluate(&craft_report_to_trace(&verified_report), &rubric)
        .await
        .expect("judge verified");
    assert!(pass_verdict.passed);
    assert!(pass_verdict.isolated_from_agent);

    let fail_verdict = judge
        .evaluate(&craft_report_to_trace(&blocked_report), &rubric)
        .await
        .expect("judge blocked");
    assert!(!fail_verdict.passed);
}
