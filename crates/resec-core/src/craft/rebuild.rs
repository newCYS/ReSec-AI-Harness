#![forbid(unsafe_code)]

//! Frozen clean-room specification envelope, shingle provenance overlap checking, and
//! requirement/security-gated rebuild verification.

use std::collections::HashSet;

use resec_types::craft::{RebuildArtifact, StudySpec};
use resec_types::sentinel::{SecurityGatePolicy, SecurityGateVerdict, SentinelRole};
use serde::{Deserialize, Serialize};

use crate::craft::evidence::{check_safety_scope, sha256_hex, validate_study_spec};
use crate::sentinel::{evaluate_security_gate, scan_artifacts_for_findings, ArtifactChange};

/// Default word-shingle length used for clean-room provenance overlap detection.
pub const DEFAULT_SHINGLE_WORDS: usize = 6;

/// Default maximum permitted shingle overlap ratio (`5%`) against reference texts.
pub const DEFAULT_MAX_OVERLAP_RATIO: f64 = 0.05;

const MAX_SAMPLE_MATCHES: usize = 5;

/// Immutable specification bundle frozen with a SHA-256 integrity digest before rebuilds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CleanRoomEnvelope {
    /// Frozen study specification passed to clean-room builders.
    pub spec: StudySpec,
    /// SHA-256 hex digest over canonical JSON of [`Self::spec`].
    pub frozen_spec_hash: String,
}

impl CleanRoomEnvelope {
    /// Validates `spec` and seals it into an integrity-checked [`CleanRoomEnvelope`].
    ///
    /// # Errors
    ///
    /// Returns an error if `spec` fails validation or canonical JSON serialization fails.
    pub fn seal(spec: StudySpec) -> Result<Self, String> {
        validate_study_spec(&spec)?;
        let canonical = serde_json::to_string(&spec)
            .map_err(|err| format!("failed to serialize study spec: {err}"))?;
        let frozen_spec_hash = sha256_hex(&canonical);
        Ok(Self {
            spec,
            frozen_spec_hash,
        })
    }

    /// Re-validates [`Self::spec`] and confirms it has not mutated since sealing.
    ///
    /// # Errors
    ///
    /// Returns an error if `spec` is invalid or its canonical digest mismatches
    /// [`Self::frozen_spec_hash`].
    pub fn verify_integrity(&self) -> Result<(), String> {
        validate_study_spec(&self.spec)?;
        let canonical = serde_json::to_string(&self.spec)
            .map_err(|err| format!("failed to serialize study spec: {err}"))?;
        let actual = sha256_hex(&canonical);
        if actual != self.frozen_spec_hash {
            return Err(format!(
                "clean_room_envelope hash mismatch: expected {}, got {actual}",
                self.frozen_spec_hash
            ));
        }
        Ok(())
    }
}

/// Result of n-gram word-shingle provenance overlap analysis against reference materials.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OverlapReport {
    /// Number of consecutive normalized words per shingle.
    pub shingle_words: usize,
    /// Count of distinct shingles generated across rebuilt artifacts.
    pub artifact_shingles: usize,
    /// Count of rebuilt artifact shingles also present in reference texts.
    pub matched_shingles: usize,
    /// Fraction `matched_shingles / artifact_shingles` (`0.0` when no shingles exist).
    pub overlap_ratio: f64,
    /// Maximum allowed overlap ratio for clean-room provenance pass.
    pub max_allowed_ratio: f64,
    /// `true` when `overlap_ratio <= max_allowed_ratio`.
    pub passed: bool,
    /// Up to five deterministically sorted overlapping shingles for diagnostics.
    #[serde(default)]
    pub sample_matches: Vec<String>,
}

/// Aggregate result of clean-room coverage, provenance, and Sentinel security gate checks.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RebuildVerificationReport {
    /// Target specification identifier.
    pub spec_id: String,
    /// Requirement IDs implemented by at least one rebuild artifact.
    #[serde(default)]
    pub covered_req_ids: Vec<String>,
    /// Requirement IDs absent from all artifact declarations.
    #[serde(default)]
    pub missing_req_ids: Vec<String>,
    /// Sentinel security gate verdict covering rebuilt artifacts.
    pub security_verdict: SecurityGateVerdict,
    /// Clean-room shingle overlap report when reference texts were provided.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub overlap: Option<OverlapReport>,
    /// `true` when coverage, security gate, and provenance checks all succeeded.
    pub passed: bool,
    /// Human-readable failure reasons when `passed` is `false`.
    #[serde(default)]
    pub reasons: Vec<String>,
}

/// Checks rebuilt `artifacts` for verbatim `shingle_words`-token overlap with `reference_texts`.
///
/// # Errors
///
/// Returns an error if `shingle_words < 3` or `max_overlap_ratio` is outside `[0.0, 1.0]`.
pub fn check_clean_room_provenance(
    reference_texts: &[&str],
    artifacts: &[RebuildArtifact],
    shingle_words: usize,
    max_overlap_ratio: f64,
) -> Result<OverlapReport, String> {
    if shingle_words < 3 {
        return Err(format!(
            "shingle_words must be at least 3, got {shingle_words}"
        ));
    }
    if !max_overlap_ratio.is_finite() || !(0.0..=1.0).contains(&max_overlap_ratio) {
        return Err(format!(
            "max_overlap_ratio must be finite within [0.0, 1.0], got {max_overlap_ratio}"
        ));
    }

    let mut ref_shingles = HashSet::new();
    for text in reference_texts {
        collect_shingles(text, shingle_words, &mut ref_shingles);
    }

    let mut art_shingles = HashSet::new();
    for artifact in artifacts {
        collect_shingles(&artifact.content, shingle_words, &mut art_shingles);
    }

    let mut matches: Vec<String> = art_shingles
        .iter()
        .filter(|shingle| ref_shingles.contains(*shingle))
        .cloned()
        .collect();
    matches.sort();

    let artifact_shingles = art_shingles.len();
    let matched_shingles = matches.len();
    matches.truncate(MAX_SAMPLE_MATCHES);

    let overlap_ratio = if artifact_shingles == 0 {
        0.0
    } else {
        usize_to_f64(matched_shingles) / usize_to_f64(artifact_shingles)
    };
    let passed = overlap_ratio <= max_overlap_ratio;

    Ok(OverlapReport {
        shingle_words,
        artifact_shingles,
        matched_shingles,
        overlap_ratio,
        max_allowed_ratio: max_overlap_ratio,
        passed,
        sample_matches: matches,
    })
}

/// Verifies envelope integrity, artifact attestations, requirement coverage, clean-room
/// provenance overlap, and P11 Sentinel security gate approval for `artifacts`.
///
/// # Errors
///
/// Returns an error if the envelope fails integrity validation, `artifacts` is empty, an artifact
/// lacks clean-room attestation or contains prohibited safety-scope content, or gate evaluation
/// fails unexpectedly.
pub fn verify_rebuild_coverage(
    envelope: &CleanRoomEnvelope,
    artifacts: &[RebuildArtifact],
    reference_texts: &[&str],
    security_policy: &SecurityGatePolicy,
) -> Result<RebuildVerificationReport, String> {
    envelope.verify_integrity()?;
    validate_artifacts(artifacts)?;

    let (covered_req_ids, missing_req_ids) = collect_requirement_coverage(envelope, artifacts);
    let overlap = if reference_texts.is_empty() {
        None
    } else {
        Some(check_clean_room_provenance(
            reference_texts,
            artifacts,
            DEFAULT_SHINGLE_WORDS,
            DEFAULT_MAX_OVERLAP_RATIO,
        )?)
    };

    let changes: Vec<ArtifactChange> = artifacts
        .iter()
        .map(|artifact| ArtifactChange {
            path: artifact.path.clone(),
            content: artifact.content.clone(),
            is_test: is_test_artifact_path(&artifact.path),
        })
        .collect();
    let findings = scan_artifacts_for_findings(&changes);
    let security_verdict =
        evaluate_security_gate(SentinelRole::SecurityTesting, &findings, security_policy)
            .map_err(|err| format!("security gate evaluation failed: {err}"))?;

    let mut reasons = Vec::new();
    if !missing_req_ids.is_empty() {
        reasons.push(format!(
            "missing requirement coverage: {}",
            missing_req_ids.join(", ")
        ));
    }
    if let Some(report) = &overlap {
        if !report.passed {
            reasons.push(format!(
                "clean-room provenance overlap {:.3} exceeds {:.3} (matches={})",
                report.overlap_ratio, report.max_allowed_ratio, report.matched_shingles
            ));
        }
    }
    if !security_verdict.approved {
        reasons.push(format!(
            "sentinel security gate blocked rebuild ({} blocking findings)",
            security_verdict.blocking_findings.len()
        ));
    }

    let passed = missing_req_ids.is_empty()
        && security_verdict.approved
        && overlap.as_ref().is_none_or(|report| report.passed);

    Ok(RebuildVerificationReport {
        spec_id: envelope.spec.spec_id.clone(),
        covered_req_ids,
        missing_req_ids,
        security_verdict,
        overlap,
        passed,
        reasons,
    })
}

fn validate_artifacts(artifacts: &[RebuildArtifact]) -> Result<(), String> {
    if artifacts.is_empty() {
        return Err("rebuild verification requires at least one artifact".to_owned());
    }
    for artifact in artifacts {
        if artifact.path.trim().is_empty() || artifact.content.trim().is_empty() {
            return Err("rebuild artifact path and content must be non-empty".to_owned());
        }
        if !artifact.clean_room_attested {
            return Err(format!(
                "artifact '{}' is missing clean_room_attested declaration",
                artifact.path
            ));
        }
        check_safety_scope(&artifact.content)?;
    }
    Ok(())
}

fn collect_requirement_coverage(
    envelope: &CleanRoomEnvelope,
    artifacts: &[RebuildArtifact],
) -> (Vec<String>, Vec<String>) {
    let mut implemented = HashSet::new();
    for artifact in artifacts {
        for req_id in &artifact.implemented_req_ids {
            implemented.insert(req_id.as_str());
        }
    }
    let mut covered = Vec::new();
    let mut missing = Vec::new();
    for req in &envelope.spec.requirements {
        if implemented.contains(req.req_id.as_str()) {
            covered.push(req.req_id.clone());
        } else {
            missing.push(req.req_id.clone());
        }
    }
    (covered, missing)
}

fn collect_shingles(text: &str, shingle_words: usize, out: &mut HashSet<String>) {
    let tokens: Vec<String> = text
        .split(|ch: char| !ch.is_ascii_alphanumeric())
        .filter(|tok| !tok.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();
    for window in tokens.windows(shingle_words) {
        out.insert(window.join(" "));
    }
}

fn is_test_artifact_path(path: &str) -> bool {
    let normalized = path.replace('\\', "/");
    normalized.starts_with("tests/") || normalized.contains("/tests/")
}

fn usize_to_f64(value: usize) -> f64 {
    f64::from(u32::try_from(value).unwrap_or(u32::MAX))
}

#[cfg(test)]
mod tests {
    use resec_types::craft::{CraftMode, EvidenceKind, SpecRequirement};

    use super::*;
    use crate::craft::evidence::EvidenceLedger;

    #[test]
    fn clean_room_envelope_detects_tampered_spec() {
        let mut ledger = EvidenceLedger::new(CraftMode::CleanRoom);
        ledger
            .record(
                "ev-1",
                EvidenceKind::InterfaceContract,
                "spec://wire.md",
                "Big-endian header magic",
                vec!["First 4 bytes equal RS01".to_owned()],
            )
            .expect("record evidence");
        let spec = StudySpec {
            spec_id: "spec-hdr".to_owned(),
            subject_name: "Wire Header Parser".to_owned(),
            mode: CraftMode::CleanRoom,
            deep_opt_in: None,
            requirements: vec![SpecRequirement {
                req_id: "REQ-1".to_owned(),
                title: "Validate magic bytes".to_owned(),
                description: "Accept frames starting with RS01.".to_owned(),
                supporting_evidence_ids: vec!["ev-1".to_owned()],
                acceptance_check: "magic == b\"RS01\"".to_owned(),
            }],
            evidence: ledger.into_records(),
        };

        let mut envelope = CleanRoomEnvelope::seal(spec).expect("seal envelope");
        assert!(envelope.verify_integrity().is_ok());

        envelope.spec.subject_name = "Tampered Subject".to_owned();
        assert!(envelope.verify_integrity().is_err());
    }
}
