#![forbid(unsafe_code)]

use resec_types::craft::{CraftMode, EvidenceKind, RebuildArtifact, SpecRequirement, StudySpec};
use resec_types::sentinel::SecurityGatePolicy;

use resec_core::craft::{
    check_clean_room_provenance, verify_rebuild_coverage, CleanRoomEnvelope, EvidenceLedger,
    DEFAULT_MAX_OVERLAP_RATIO, DEFAULT_SHINGLE_WORDS,
};

fn sample_envelope() -> CleanRoomEnvelope {
    let mut ledger = EvidenceLedger::new(CraftMode::CleanRoom);
    ledger
        .record(
            "ev-hdr",
            EvidenceKind::FormatHeader,
            "spec://pkt.md",
            "Packet header version and checksum layout",
            vec![
                "Byte 0 is version=1".to_owned(),
                "Last 4 bytes carry XOR checksum".to_owned(),
            ],
        )
        .expect("record evidence");

    let spec = StudySpec {
        spec_id: "spec-pkt-1".to_owned(),
        subject_name: "Clean-Room Packet Codec".to_owned(),
        mode: CraftMode::CleanRoom,
        deep_opt_in: None,
        requirements: vec![
            SpecRequirement {
                req_id: "REQ-VERSION".to_owned(),
                title: "Check packet version".to_owned(),
                description: "Reject packet headers whose version byte != 1.".to_owned(),
                supporting_evidence_ids: vec!["ev-hdr".to_owned()],
                acceptance_check: "decode([2, 0]) -> Err".to_owned(),
            },
            SpecRequirement {
                req_id: "REQ-CRC".to_owned(),
                title: "Verify trailing checksum".to_owned(),
                description: "Verify 4-byte checksum matches body.".to_owned(),
                supporting_evidence_ids: vec!["ev-hdr".to_owned()],
                acceptance_check: "corrupt trailer -> Err".to_owned(),
            },
        ],
        evidence: ledger.into_records(),
    };
    CleanRoomEnvelope::seal(spec).expect("seal envelope")
}

#[test]
fn provenance_checker_passes_clean_code_and_rejects_copied_spans() {
    let reference = [
        "pub fn decode_packet_header_and_verify_trailer_checksum(bytes: &[u8]) -> Result<u8, &'static str> { \
         if bytes.len() < 5 || bytes[0] != 1 { return Err(\"invalid\"); } Ok(bytes[1]) }",
    ];
    let clean_art = vec![RebuildArtifact {
        path: "src/codec.rs".to_owned(),
        content: "pub fn parse_frame(buf: &[u8]) -> Result<u8, String> { match buf.first() { Some(1) => Ok(0), _ => Err(\"bad\".into()) } }".to_owned(),
        implemented_req_ids: vec!["REQ-VERSION".to_owned()],
        clean_room_attested: true,
    }];
    let clean = check_clean_room_provenance(
        &reference,
        &clean_art,
        DEFAULT_SHINGLE_WORDS,
        DEFAULT_MAX_OVERLAP_RATIO,
    )
    .expect("clean check");
    assert!(clean.passed);
    assert_eq!(clean.matched_shingles, 0);

    let copied_art = vec![RebuildArtifact {
        path: "src/copied.rs".to_owned(),
        content: reference[0].to_owned(),
        implemented_req_ids: vec!["REQ-VERSION".to_owned()],
        clean_room_attested: true,
    }];
    let copied = check_clean_room_provenance(
        &reference,
        &copied_art,
        DEFAULT_SHINGLE_WORDS,
        DEFAULT_MAX_OVERLAP_RATIO,
    )
    .expect("copied check");
    assert!(!copied.passed);
    assert!(copied.matched_shingles > 0);
    assert!(!copied.sample_matches.is_empty());
}

#[test]
fn verify_rebuild_coverage_enforces_reqs_attestation_safety_and_sentinel_gate() {
    let envelope = sample_envelope();
    let policy = SecurityGatePolicy::default();

    let complete = vec![RebuildArtifact {
        path: "src/packet.rs".to_owned(),
        content: "pub fn parse(raw: &[u8]) -> bool { raw.len() >= 5 && raw[0] == 1 }".to_owned(),
        implemented_req_ids: vec!["REQ-VERSION".to_owned(), "REQ-CRC".to_owned()],
        clean_room_attested: true,
    }];
    let ok_report =
        verify_rebuild_coverage(&envelope, &complete, &[], &policy).expect("coverage ok");
    assert!(ok_report.passed);
    assert!(ok_report.missing_req_ids.is_empty());

    let incomplete = vec![RebuildArtifact {
        path: "src/packet.rs".to_owned(),
        content: "pub fn parse(raw: &[u8]) -> bool { !raw.is_empty() && raw[0] == 1 }".to_owned(),
        implemented_req_ids: vec!["REQ-VERSION".to_owned()],
        clean_room_attested: true,
    }];
    let missing_report =
        verify_rebuild_coverage(&envelope, &incomplete, &[], &policy).expect("missing req report");
    assert!(!missing_report.passed);
    assert_eq!(missing_report.missing_req_ids, vec!["REQ-CRC".to_owned()]);

    let mut unattested = complete.clone();
    unattested[0].clean_room_attested = false;
    assert!(verify_rebuild_coverage(&envelope, &unattested, &[], &policy).is_err());

    let mut unsafe_scope = complete.clone();
    unsafe_scope[0].content = "// helper for drm bypass routine".to_owned();
    assert!(verify_rebuild_coverage(&envelope, &unsafe_scope, &[], &policy).is_err());

    let fake_key = format!("{}{}", "sk-ant-", "testfixture0123456789012345");
    let mut insecure = complete;
    insecure[0].content =
        format!("const KEY: &str = \"{fake_key}\"; pub fn bad() {{ unsafe {{}} }}");
    let blocked =
        verify_rebuild_coverage(&envelope, &insecure, &[], &policy).expect("sentinel block");
    assert!(!blocked.passed);
    assert!(!blocked.security_verdict.approved);
    assert!(blocked
        .reasons
        .iter()
        .any(|r| r.contains("sentinel security gate")));
}
