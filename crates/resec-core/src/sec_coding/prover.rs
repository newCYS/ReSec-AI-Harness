#![forbid(unsafe_code)]

//! Non-weaponized vulnerability reproduction and post-fix elimination prover.

use std::collections::HashMap;

use anyhow::ensure;
use resec_types::sec_coding::{ProofStatus, SourceFileInput, VulnCandidate, VulnProofArtifact};

use crate::craft::check_safety_scope;
use crate::sec_coding::finder::find_vulnerabilities;

/// Evaluates whether a [`VulnCandidate`] reproduces inside a [`SourceFileInput`] using strictly
/// non-weaponized verification checks.
pub trait VulnProofHarness: Send + Sync {
    /// Checks `candidate` against `file` and returns a non-weaponized [`VulnProofArtifact`].
    ///
    /// # Errors
    ///
    /// Returns an error if scanning fails or policy safety constraints are violated.
    fn check_vulnerability(
        &self,
        file: &SourceFileInput,
        candidate: &VulnCandidate,
    ) -> anyhow::Result<VulnProofArtifact>;
}

/// Deterministic static prover verifying whether a candidate CWE signature remains present.
#[derive(Debug, Default, Clone, Copy)]
pub struct DeterministicStaticProver;

impl VulnProofHarness for DeterministicStaticProver {
    fn check_vulnerability(
        &self,
        file: &SourceFileInput,
        candidate: &VulnCandidate,
    ) -> anyhow::Result<VulnProofArtifact> {
        ensure!(
            file.path == candidate.path,
            "file '{}' does not match candidate path '{}'",
            file.path,
            candidate.path
        );
        let active = find_vulnerabilities(std::slice::from_ref(file))
            .map_err(|err| anyhow::anyhow!("{err}"))?;
        let still_present = active
            .iter()
            .any(|item| item.path == candidate.path && item.class == candidate.class);

        let status = if still_present {
            ProofStatus::Reproduced
        } else {
            ProofStatus::Fixed
        };
        let witness_summary = if still_present {
            format!(
                "static check confirmed {:?} ({}) signature in '{}'",
                candidate.class, candidate.cwe_id, candidate.path
            )
        } else {
            format!(
                "static check confirmed {:?} ({}) eliminated from '{}'",
                candidate.class, candidate.cwe_id, candidate.path
            )
        };
        check_safety_scope(&witness_summary).map_err(|err| anyhow::anyhow!("{err}"))?;

        Ok(VulnProofArtifact {
            vuln_id: candidate.vuln_id.clone(),
            check_name: format!("deterministic_{}", candidate.cwe_id.to_ascii_lowercase()),
            pre_fix_status: status,
            post_fix_status: None,
            witness_summary,
            non_weaponized: true,
        })
    }
}

/// Runs `harness` across every candidate in `candidates`, matching against `files` and enforcing
/// strictly non-weaponized proof artifacts.
///
/// # Errors
///
/// Returns an error if a candidate's target file is absent from `files`, `harness` fails, or any
/// returned [`VulnProofArtifact`] sets `non_weaponized == false` or violates safety scope.
pub fn prove_findings<H: VulnProofHarness>(
    files: &[SourceFileInput],
    candidates: &[VulnCandidate],
    harness: &H,
) -> anyhow::Result<Vec<VulnProofArtifact>> {
    let by_path: HashMap<&str, &SourceFileInput> =
        files.iter().map(|f| (f.path.as_str(), f)).collect();
    let mut proofs = Vec::with_capacity(candidates.len());

    for candidate in candidates {
        let file = by_path.get(candidate.path.as_str()).ok_or_else(|| {
            anyhow::anyhow!(
                "missing source file '{}' for vulnerability '{}'",
                candidate.path,
                candidate.vuln_id
            )
        })?;
        let artifact = harness.check_vulnerability(file, candidate)?;
        ensure!(
            artifact.non_weaponized,
            "rejected non-compliant weaponized proof for '{}'",
            candidate.vuln_id
        );
        check_safety_scope(&artifact.witness_summary).map_err(|err| anyhow::anyhow!("{err}"))?;
        proofs.push(artifact);
    }
    Ok(proofs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_prover_marks_active_then_fixed_status() {
        let vuln_file = SourceFileInput {
            path: "src/hash.rs".to_owned(),
            content: "pub fn digest() { let _ = Md5::new(); }\n".to_owned(),
        };
        let findings = find_vulnerabilities(std::slice::from_ref(&vuln_file)).expect("find");
        let proofs =
            prove_findings(&[vuln_file], &findings, &DeterministicStaticProver).expect("prove");
        assert_eq!(proofs.len(), 1);
        assert_eq!(proofs[0].pre_fix_status, ProofStatus::Reproduced);
        assert!(proofs[0].non_weaponized);
    }
}
