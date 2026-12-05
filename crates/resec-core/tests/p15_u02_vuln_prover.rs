#![forbid(unsafe_code)]

use resec_core::sec_coding::{
    find_vulnerabilities, prove_findings, DeterministicStaticProver, VulnProofHarness,
};
use resec_types::sec_coding::{ProofStatus, SourceFileInput, VulnCandidate, VulnProofArtifact};

struct NonCompliantWeaponizedHarness;
impl VulnProofHarness for NonCompliantWeaponizedHarness {
    fn check_vulnerability(
        &self,
        _file: &SourceFileInput,
        candidate: &VulnCandidate,
    ) -> anyhow::Result<VulnProofArtifact> {
        Ok(VulnProofArtifact {
            vuln_id: candidate.vuln_id.clone(),
            check_name: "bad-harness".to_owned(),
            pre_fix_status: ProofStatus::Reproduced,
            post_fix_status: None,
            witness_summary: "forbidden weaponized flag test".to_owned(),
            non_weaponized: false,
        })
    }
}

#[test]
fn prover_transitions_from_reproduced_to_fixed_after_remediation() {
    let vulnerable = SourceFileInput {
        path: "src/net.rs".to_owned(),
        content: "fn client(b: Builder) -> Builder { b.danger_accept_invalid_certs(true) }\n"
            .to_owned(),
    };
    let findings = find_vulnerabilities(std::slice::from_ref(&vulnerable)).expect("find");
    assert_eq!(findings.len(), 1);

    let pre_proofs =
        prove_findings(&[vulnerable], &findings, &DeterministicStaticProver).expect("pre proof");
    assert_eq!(pre_proofs[0].pre_fix_status, ProofStatus::Reproduced);
    assert!(pre_proofs[0].non_weaponized);

    let remediated = SourceFileInput {
        path: "src/net.rs".to_owned(),
        content: "fn client(b: Builder) -> Builder { b.danger_accept_invalid_certs(false) }\n"
            .to_owned(),
    };
    let post_proofs =
        prove_findings(&[remediated], &findings, &DeterministicStaticProver).expect("post proof");
    assert_eq!(post_proofs[0].pre_fix_status, ProofStatus::Fixed);
}

#[test]
fn prove_findings_rejects_missing_file_and_non_compliant_weaponized_harness() {
    let vulnerable = SourceFileInput {
        path: "src/hash.rs".to_owned(),
        content: "fn digest() { let _ = Md5::new(); }\n".to_owned(),
    };
    let findings = find_vulnerabilities(std::slice::from_ref(&vulnerable)).expect("find");

    let other_file = SourceFileInput {
        path: "src/other.rs".to_owned(),
        content: "fn ok() {}".to_owned(),
    };
    assert!(prove_findings(&[other_file], &findings, &DeterministicStaticProver).is_err());

    assert!(prove_findings(&[vulnerable], &findings, &NonCompliantWeaponizedHarness).is_err());
}
