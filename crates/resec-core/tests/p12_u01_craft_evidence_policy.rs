#![forbid(unsafe_code)]

use resec_perm::{PathAccess, PathCheck};
use resec_types::craft::{CraftMode, DeepModeOptIn, EvidenceKind, SpecRequirement, StudySpec};

use resec_core::craft::{validate_study_spec, CraftBoundaryGuard, EvidenceLedger};

#[test]
fn boundary_guard_defaults_to_clean_room_and_logs_deep_opt_in() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ws = dir.path().join("workspace");
    let ref_dir = dir.path().join("reference_target");
    std::fs::create_dir_all(&ws).expect("mkdir ws");
    std::fs::create_dir_all(&ref_dir).expect("mkdir ref");
    let sample = ref_dir.join("header.bin");
    std::fs::write(&sample, b"BIN1").expect("write ref file");
    let sample_str = sample.to_string_lossy().into_owned();

    let mut guard = CraftBoundaryGuard::new_clean_room(&ws, &ref_dir);
    assert_eq!(guard.mode(), CraftMode::CleanRoom);
    assert!(matches!(
        guard.check_access(&sample_str, PathAccess::Read),
        PathCheck::Denied(_)
    ));

    guard
        .enable_deep_mode(DeepModeOptIn {
            project_id: "proj-1".to_owned(),
            authorized_by: "lead-eng".to_owned(),
            justification: "Interoperability format inspection for user-owned file".to_owned(),
            recorded_at_ms: 1_700_000_000_000,
        })
        .expect("deep opt-in succeeds");
    assert_eq!(guard.mode(), CraftMode::Deep);
    assert!(!matches!(
        guard.check_access(&sample_str, PathAccess::Read),
        PathCheck::Denied(_)
    ));
    assert!(matches!(
        guard.check_access(&sample_str, PathAccess::Write),
        PathCheck::Denied(_)
    ));
    assert!(guard.audit_log().iter().any(|l| l.contains("mode=deep")));
}

#[test]
fn evidence_ledger_and_validate_study_spec_enforce_grounding_mode_and_safety() {
    let mut ledger = EvidenceLedger::new(CraftMode::CleanRoom);
    assert!(ledger
        .record(
            "ev-bad-mode",
            EvidenceKind::DisassemblyNote,
            "ref://bin",
            "Disassembly snippet",
            vec!["mov eax, 1".to_owned()],
        )
        .is_err());

    let ev = ledger
        .record(
            "ev-1",
            EvidenceKind::PublicApi,
            "spec://api.md",
            "CRC32 checksum frame trailer",
            vec!["4-byte little-endian IEEE CRC32".to_owned()],
        )
        .expect("valid evidence");
    assert_eq!(ev.hash_hex.len(), 64);

    let valid_spec = StudySpec {
        spec_id: "spec-1".to_owned(),
        subject_name: "Archive Frame Parser".to_owned(),
        mode: CraftMode::CleanRoom,
        deep_opt_in: None,
        requirements: vec![SpecRequirement {
            req_id: "R1".to_owned(),
            title: "Verify frame checksum".to_owned(),
            description: "Reject frames whose trailing CRC32 mismatches.".to_owned(),
            supporting_evidence_ids: vec!["ev-1".to_owned()],
            acceptance_check: "corrupt trailer returns Err".to_owned(),
        }],
        evidence: ledger.into_records(),
    };
    assert!(validate_study_spec(&valid_spec).is_ok());

    let mut ungrounded = valid_spec.clone();
    ungrounded.requirements[0].supporting_evidence_ids.clear();
    assert!(validate_study_spec(&ungrounded).is_err());

    let mut unsafe_spec = valid_spec;
    unsafe_spec.requirements[0].description = "Implement DRM bypass handler".to_owned();
    assert!(validate_study_spec(&unsafe_spec).is_err());
}
