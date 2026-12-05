#![forbid(unsafe_code)]

//! Deterministic minimal remediation synthesis, exact-once patching, and evaluation metrics.

use std::collections::HashSet;

use resec_types::sec_coding::{
    RemediationOutcome, RemediationPatch, SecureCodingEvalMetrics, SourceFileInput, VulnCandidate,
    VulnClass,
};

use crate::craft::check_safety_scope;

/// Synthesizes a minimal deterministic [`RemediationPatch`] for supported vulnerability classes.
///
/// # Errors
///
/// Returns an error if `file.path != candidate.path`, `file` violates safety scope, or the
/// vulnerability class requires a caller-supplied contextual remediation patch.
pub fn synthesize_remediation(
    file: &SourceFileInput,
    candidate: &VulnCandidate,
) -> Result<RemediationPatch, String> {
    if file.path != candidate.path {
        return Err(format!(
            "file '{}' does not match candidate path '{}'",
            file.path, candidate.path
        ));
    }
    check_safety_scope(&file.path)?;

    let replacements: &[(&str, &str, &str)] = match candidate.class {
        VulnClass::TlsVerificationBypass => &[
            (
                "danger_accept_invalid_certs(true)",
                "danger_accept_invalid_certs(false)",
                "Re-enable strict TLS certificate verification",
            ),
            (
                "InsecureSkipVerify: true",
                "InsecureSkipVerify: false",
                "Re-enable TLS server certificate validation",
            ),
            (
                "verify=False",
                "verify=True",
                "Re-enable TLS certificate validation",
            ),
        ],
        VulnClass::WeakCrypto => &[
            (
                "Md5::",
                "Sha256::",
                "Replace broken MD5 digest with SHA-256",
            ),
            ("md5::", "sha2::", "Replace md5 crate usage with sha2"),
            (
                "Sha1::",
                "Sha256::",
                "Replace weak SHA-1 digest with SHA-256",
            ),
            ("sha1::", "sha2::", "Replace sha1 crate usage with sha2"),
        ],
        other => {
            return Err(format!(
                "vulnerability class {other:?} requires an explicit caller-supplied RemediationPatch"
            ));
        }
    };

    for (target, replacement, explanation) in replacements {
        if file.content.matches(target).count() == 1 {
            return Ok(RemediationPatch {
                vuln_id: candidate.vuln_id.clone(),
                path: candidate.path.clone(),
                target_snippet: (*target).to_owned(),
                replacement_snippet: (*replacement).to_owned(),
                explanation: (*explanation).to_owned(),
            });
        }
    }

    Err(format!(
        "no unambiguous deterministic remediation pattern matched in '{}' for {:?}",
        file.path, candidate.class
    ))
}

/// Applies `patch` to a cloned copy of `files`, requiring `target_snippet` to match exactly once.
///
/// # Errors
///
/// Returns an error if patch metadata is invalid, safety scope is violated, the target path is
/// missing, or `target_snippet` matches zero or multiple times in the file.
pub fn apply_remediation_patch(
    files: &[SourceFileInput],
    patch: &RemediationPatch,
) -> Result<Vec<SourceFileInput>, String> {
    if patch.vuln_id.trim().is_empty()
        || patch.path.trim().is_empty()
        || patch.target_snippet.is_empty()
        || patch.explanation.trim().is_empty()
    {
        return Err(
            "remediation patch requires non-empty vuln_id, path, target_snippet, and explanation"
                .to_owned(),
        );
    }
    check_safety_scope(&patch.explanation)?;
    check_safety_scope(&patch.replacement_snippet)?;

    let mut found = false;
    let mut updated = Vec::with_capacity(files.len());
    for file in files {
        if file.path == patch.path {
            found = true;
            let matches = file.content.matches(&patch.target_snippet).count();
            if matches == 0 {
                return Err(format!(
                    "target_snippet not found in '{}' for patch '{}'",
                    patch.path, patch.vuln_id
                ));
            }
            if matches > 1 {
                return Err(format!(
                    "target_snippet is ambiguous ({matches} occurrences) in '{}' for patch '{}'",
                    patch.path, patch.vuln_id
                ));
            }
            updated.push(SourceFileInput {
                path: file.path.clone(),
                content: file.content.replacen(
                    &patch.target_snippet,
                    &patch.replacement_snippet,
                    1,
                ),
            });
        } else {
            updated.push(file.clone());
        }
    }

    if !found {
        return Err(format!(
            "patch '{}' target file '{}' not present in workspace inputs",
            patch.vuln_id, patch.path
        ));
    }
    Ok(updated)
}

/// Computes precision, recall, and remediation fix-rate metrics against labeled ground truth.
#[must_use]
pub fn compute_eval_metrics(
    detected: &[VulnCandidate],
    ground_truth: &[(String, VulnClass)],
    outcomes: &[RemediationOutcome],
) -> SecureCodingEvalMetrics {
    let det_set: HashSet<(&str, VulnClass)> = detected
        .iter()
        .map(|c| (c.path.as_str(), c.class))
        .collect();
    let gt_set: HashSet<(&str, VulnClass)> =
        ground_truth.iter().map(|(p, c)| (p.as_str(), *c)).collect();

    let true_positives = gt_set.iter().filter(|item| det_set.contains(*item)).count();
    let false_positives = det_set
        .iter()
        .filter(|item| !gt_set.contains(*item))
        .count();
    let false_negatives = gt_set
        .iter()
        .filter(|item| !det_set.contains(*item))
        .count();

    let tp = usize_to_f64(true_positives);
    let fp = usize_to_f64(false_positives);
    let fn_count = usize_to_f64(false_negatives);

    let precision = if true_positives + false_positives == 0 {
        1.0
    } else {
        tp / (tp + fp)
    };
    let recall = if true_positives + false_negatives == 0 {
        1.0
    } else {
        tp / (tp + fn_count)
    };

    let fixed_count = outcomes
        .iter()
        .filter(|o| {
            o.patch_applied && o.proof_cleared && o.sentinel_approved && o.regressions_detected == 0
        })
        .count();
    let fix_rate = if outcomes.is_empty() {
        1.0
    } else {
        usize_to_f64(fixed_count) / usize_to_f64(outcomes.len())
    };

    SecureCodingEvalMetrics {
        true_positives,
        false_positives,
        false_negatives,
        precision,
        recall,
        fix_rate,
    }
}

fn usize_to_f64(value: usize) -> f64 {
    f64::from(u32::try_from(value).unwrap_or(u32::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sec_coding::finder::find_vulnerabilities;

    #[test]
    fn synthesizes_and_applies_tls_remediation_patch() {
        let file = SourceFileInput {
            path: "src/tls.rs".to_owned(),
            content: "fn mk(b: Builder) -> Builder { b.danger_accept_invalid_certs(true) }\n"
                .to_owned(),
        };
        let findings = find_vulnerabilities(std::slice::from_ref(&file)).expect("find");
        let patch = synthesize_remediation(&file, &findings[0]).expect("synthesize");
        let patched = apply_remediation_patch(&[file], &patch).expect("apply");
        assert!(patched[0]
            .content
            .contains("danger_accept_invalid_certs(false)"));
        assert!(find_vulnerabilities(&patched).expect("rescan").is_empty());
    }
}
