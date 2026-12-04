#![forbid(unsafe_code)]

//! Deterministic artifact security scanner and policy-enforced release gate.

use std::fmt::Write as _;

use anyhow::anyhow;
use resec_types::sentinel::{
    FindingCategory, SecurityFinding, SecurityGatePolicy, SecurityGateVerdict, SecuritySeverity,
    SentinelRole,
};
use uuid::Uuid;

const SECRET_PREFIX_RULES: [(&str, usize); 5] = [
    ("sk-ant-", 20),
    ("sk-proj-", 20),
    ("AIza", 30),
    ("ghp_", 30),
    ("AKIA", 16),
];

/// Single workspace file modification submitted for Sentinel security review.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactChange {
    /// Workspace-relative file path.
    pub path: String,
    /// Full file or patch content under review.
    pub content: String,
    /// Indicates whether the artifact lives strictly in test code.
    pub is_test: bool,
}

/// Deterministically scans `changes` for secret leaks, unsafe patterns, policy violations, and
/// insecure configuration directives.
#[must_use]
pub fn scan_artifacts_for_findings(changes: &[ArtifactChange]) -> Vec<SecurityFinding> {
    let mut findings = Vec::new();
    let pem_begin = ["-----BEGIN ", "PRIVATE KEY-----"].concat();

    for change in changes {
        let is_non_test_rust = !change.is_test
            && std::path::Path::new(&change.path)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("rs"));
        for (line_idx, line) in change.content.lines().enumerate() {
            let line_no = line_idx + 1;
            let trimmed = line.trim();
            if has_secret_token(line, &pem_begin) {
                findings.push(mk_finding(
                    &change.path,
                    line_no,
                    FindingCategory::SecretExposure,
                    SecuritySeverity::Critical,
                    "Hardcoded secret or private key material detected",
                    format!("redacted credential signature at line {line_no}"),
                    "Remove credential material and load secrets from runtime storage.",
                ));
            }
            if is_non_test_rust {
                scan_non_test_rust_line(&change.path, line_no, trimmed, &mut findings);
            }
            scan_common_insecure_line(&change.path, line_no, trimmed, &mut findings);
        }
    }
    findings
}

/// Evaluates `findings` against `policy`, requiring [`SentinelRole::SecurityTesting`] authorship.
///
/// # Errors
///
/// Returns an error if `reviewer_role` is not [`SentinelRole::SecurityTesting`] (preventing
/// self-approval or orchestrator override).
pub fn evaluate_security_gate(
    reviewer_role: SentinelRole,
    findings: &[SecurityFinding],
    policy: &SecurityGatePolicy,
) -> anyhow::Result<SecurityGateVerdict> {
    if reviewer_role != SentinelRole::SecurityTesting {
        return Err(anyhow!(
            "security gate approval requires {:?} reviewer, got {:?}",
            SentinelRole::SecurityTesting,
            reviewer_role
        ));
    }

    let mut blocking = Vec::new();
    let mut non_blocking = Vec::new();
    let mut active_medium = 0_usize;

    for finding in findings {
        if finding.severity == SecuritySeverity::Critical {
            blocking.push(finding.clone());
            continue;
        }
        if finding.severity >= policy.block_on_min_severity {
            if finding.waived && policy.allow_waiver_below_critical {
                non_blocking.push(finding.clone());
            } else {
                blocking.push(finding.clone());
            }
            continue;
        }
        if finding.severity == SecuritySeverity::Medium && !finding.waived {
            active_medium = active_medium.saturating_add(1);
            if active_medium > policy.max_medium_findings {
                blocking.push(finding.clone());
                continue;
            }
        }
        non_blocking.push(finding.clone());
    }

    let approved = blocking.is_empty();
    let mut rationale = format!(
        "reviewed={} blocking={} non_blocking={} max_medium={}",
        findings.len(),
        blocking.len(),
        non_blocking.len(),
        policy.max_medium_findings
    );
    if !approved {
        let _ = write!(rationale, " status=blocked");
    }

    Ok(SecurityGateVerdict {
        gate_id: format!("gate_{}", Uuid::new_v4()),
        approved,
        blocking_findings: blocking,
        non_blocking_findings: non_blocking,
        reviewer_role,
        rationale,
    })
}

fn scan_non_test_rust_line(
    path: &str,
    line_no: usize,
    trimmed: &str,
    out: &mut Vec<SecurityFinding>,
) {
    if trimmed.contains("unsafe {") || trimmed.contains("unsafe fn") {
        out.push(mk_finding(
            path,
            line_no,
            FindingCategory::UnsafeExecution,
            SecuritySeverity::High,
            "Unsafe Rust construct forbidden in production crates",
            "unsafe block/function signature".to_owned(),
            "Replace unsafe block with safe Rust abstractions.",
        ));
    }
    if trimmed.contains("std::process::Command") {
        out.push(mk_finding(
            path,
            line_no,
            FindingCategory::PolicyViolation,
            SecuritySeverity::High,
            "Direct std::process::Command bypasses resec-sandbox",
            "std::process::Command call".to_owned(),
            "Execute subprocesses exclusively via resec-sandbox::process.",
        ));
    }
    if trimmed.contains(".unwrap()") || trimmed.contains("panic!(") {
        out.push(mk_finding(
            path,
            line_no,
            FindingCategory::PolicyViolation,
            SecuritySeverity::Medium,
            "Unwrap or explicit panic in non-test code",
            "panic-prone call at line".to_owned(),
            "Propagate structured errors with Result instead of panicking.",
        ));
    }
}

fn scan_common_insecure_line(
    path: &str,
    line_no: usize,
    trimmed: &str,
    out: &mut Vec<SecurityFinding>,
) {
    if trimmed.contains("danger_accept_invalid_certs(true)") {
        out.push(mk_finding(
            path,
            line_no,
            FindingCategory::AuthBypass,
            SecuritySeverity::High,
            "TLS certificate validation disabled",
            "danger_accept_invalid_certs(true)".to_owned(),
            "Enforce system CA verification on all TLS clients.",
        ));
    }
    if trimmed.contains("\"Action\": \"*\"") || trimmed.contains("Access-Control-Allow-Origin: *") {
        out.push(mk_finding(
            path,
            line_no,
            FindingCategory::InfraMisconfig,
            SecuritySeverity::High,
            "Overly permissive wildcard IAM action or CORS origin",
            trimmed.to_owned(),
            "Restrict IAM actions and CORS origins to explicit allowlists.",
        ));
    }
    if (trimmed.contains("curl ") && (trimmed.contains("| sh") || trimmed.contains("| bash")))
        || trimmed.contains("chmod 777")
    {
        out.push(mk_finding(
            path,
            line_no,
            FindingCategory::InjectionRisk,
            SecuritySeverity::High,
            "Untrusted remote shell pipe or world-writable chmod 777",
            trimmed.to_owned(),
            "Verify checksums offline and apply least-privilege file modes.",
        ));
    }
}

fn has_secret_token(line: &str, pem_begin: &str) -> bool {
    if line.contains(pem_begin) {
        return true;
    }
    for (prefix, min_tail) in SECRET_PREFIX_RULES {
        if let Some(pos) = line.find(prefix) {
            let tail = &line[pos + prefix.len()..];
            let run = tail
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                .count();
            if run >= min_tail {
                return true;
            }
        }
    }
    false
}

fn mk_finding(
    path: &str,
    line_no: usize,
    category: FindingCategory,
    severity: SecuritySeverity,
    title: &str,
    evidence: String,
    remediation: &str,
) -> SecurityFinding {
    SecurityFinding {
        finding_id: format!("sec_{}", Uuid::new_v4()),
        category,
        severity,
        title: title.to_owned(),
        location: format!("{path}:{line_no}"),
        evidence,
        remediation: remediation.to_owned(),
        waived: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn critical_finding_cannot_be_waived_and_coding_cannot_self_approve() {
        let secret = format!("{}{}", "sk-ant-", "unitfixture1234567890123");
        let findings = scan_artifacts_for_findings(&[ArtifactChange {
            path: "src/cfg.rs".to_owned(),
            content: format!("let key = \"{secret}\";"),
            is_test: false,
        }]);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, SecuritySeverity::Critical);

        let mut waived = findings;
        waived[0].waived = true;
        let verdict = evaluate_security_gate(
            SentinelRole::SecurityTesting,
            &waived,
            &SecurityGatePolicy::default(),
        )
        .expect("security reviewer");
        assert!(!verdict.approved);
        assert!(
            evaluate_security_gate(SentinelRole::Coding, &[], &SecurityGatePolicy::default())
                .is_err()
        );
    }
}
