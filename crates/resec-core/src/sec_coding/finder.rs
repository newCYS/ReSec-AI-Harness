#![forbid(unsafe_code)]

//! Deterministic CWE-backed static vulnerability finder integrated with P11 Sentinel secret
//! redaction.

use std::collections::HashSet;

use resec_types::sec_coding::{SourceFileInput, VulnCandidate, VulnClass, VulnSeverity};
use resec_types::sentinel::FindingCategory;

use crate::craft::check_safety_scope;
use crate::porting::sha256_bytes_hex;
use crate::sentinel::{scan_artifacts_for_findings, ArtifactChange};

/// Scans `files` deterministically across 7 CWE vulnerability classes (`CWE-89`, `CWE-78`,
/// `CWE-22`, `CWE-798`, `CWE-119`, `CWE-327`, `CWE-295`).
///
/// # Errors
///
/// Returns an error if `files` is empty or any file path is blank or violates repository safety
/// scope.
pub fn find_vulnerabilities(files: &[SourceFileInput]) -> Result<Vec<VulnCandidate>, String> {
    if files.is_empty() {
        return Err("vulnerability scan requires at least one source file".to_owned());
    }
    for file in files {
        if file.path.trim().is_empty() {
            return Err("source file path must not be empty".to_owned());
        }
        check_safety_scope(&file.path)?;
    }

    let mut seen: HashSet<(String, usize, VulnClass)> = HashSet::new();
    let mut out = Vec::new();

    collect_sentinel_findings(files, &mut seen, &mut out);
    for file in files {
        for (idx, line) in file.content.lines().enumerate() {
            scan_line(&file.path, idx + 1, line.trim(), &mut seen, &mut out);
        }
    }
    Ok(out)
}

fn collect_sentinel_findings(
    files: &[SourceFileInput],
    seen: &mut HashSet<(String, usize, VulnClass)>,
    out: &mut Vec<VulnCandidate>,
) {
    let changes: Vec<ArtifactChange> = files
        .iter()
        .map(|f| ArtifactChange {
            path: f.path.clone(),
            content: f.content.clone(),
            is_test: false,
        })
        .collect();

    for finding in scan_artifacts_for_findings(&changes) {
        let Some((class, cwe_id, severity)) =
            map_sentinel_category(finding.category, &finding.evidence)
        else {
            continue;
        };
        let (path, line) = parse_location(&finding.location);
        if seen.insert((path.clone(), line, class)) {
            out.push(build_candidate(
                class,
                severity,
                path,
                line,
                finding.evidence,
                cwe_id,
                finding.title,
            ));
        }
    }
}

fn map_sentinel_category(
    category: FindingCategory,
    evidence: &str,
) -> Option<(VulnClass, &'static str, VulnSeverity)> {
    match category {
        FindingCategory::SecretExposure => Some((
            VulnClass::HardcodedSecret,
            "CWE-798",
            VulnSeverity::Critical,
        )),
        FindingCategory::UnsafeExecution => {
            Some((VulnClass::UnsafeMemory, "CWE-119", VulnSeverity::High))
        }
        FindingCategory::AuthBypass if evidence.contains("danger_accept_invalid_certs") => Some((
            VulnClass::TlsVerificationBypass,
            "CWE-295",
            VulnSeverity::High,
        )),
        FindingCategory::InjectionRisk => Some((
            VulnClass::CommandInjection,
            "CWE-78",
            VulnSeverity::Critical,
        )),
        _ => None,
    }
}

fn scan_line(
    path: &str,
    line_no: usize,
    trimmed: &str,
    seen: &mut HashSet<(String, usize, VulnClass)>,
    out: &mut Vec<VulnCandidate>,
) {
    if is_sql_injection(trimmed) {
        push_if_new(
            path,
            line_no,
            VulnClass::SqlInjection,
            VulnSeverity::High,
            trimmed,
            "CWE-89",
            "Dynamic SQL query formatting allows SQL injection; use bound parameters.",
            seen,
            out,
        );
    }
    if is_command_injection(trimmed) {
        push_if_new(
            path,
            line_no,
            VulnClass::CommandInjection,
            VulnSeverity::Critical,
            trimmed,
            "CWE-78",
            "Interpolated shell command execution allows OS command injection.",
            seen,
            out,
        );
    }
    if is_path_traversal(trimmed) {
        push_if_new(
            path,
            line_no,
            VulnClass::PathTraversal,
            VulnSeverity::High,
            trimmed,
            "CWE-22",
            "Unvalidated path interpolation/join permits directory traversal.",
            seen,
            out,
        );
    }
    scan_line_crypto_memory_tls(path, line_no, trimmed, seen, out);
}

fn scan_line_crypto_memory_tls(
    path: &str,
    line_no: usize,
    trimmed: &str,
    seen: &mut HashSet<(String, usize, VulnClass)>,
    out: &mut Vec<VulnCandidate>,
) {
    if is_unsafe_memory(trimmed) {
        push_if_new(
            path,
            line_no,
            VulnClass::UnsafeMemory,
            VulnSeverity::High,
            trimmed,
            "CWE-119",
            "Unsafe memory block or unchecked buffer copy risks memory corruption.",
            seen,
            out,
        );
    }
    if is_weak_crypto(trimmed) {
        push_if_new(
            path,
            line_no,
            VulnClass::WeakCrypto,
            VulnSeverity::Medium,
            trimmed,
            "CWE-327",
            "Legacy cryptographic primitive (MD5/SHA-1/RC4/DES) is collision/crack prone.",
            seen,
            out,
        );
    }
    if is_tls_bypass(trimmed) {
        push_if_new(
            path,
            line_no,
            VulnClass::TlsVerificationBypass,
            VulnSeverity::High,
            trimmed,
            "CWE-295",
            "TLS certificate validation bypass exposes transport to MITM interception.",
            seen,
            out,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn push_if_new(
    path: &str,
    line_no: usize,
    class: VulnClass,
    severity: VulnSeverity,
    snippet: &str,
    cwe_id: &str,
    rationale: &str,
    seen: &mut HashSet<(String, usize, VulnClass)>,
    out: &mut Vec<VulnCandidate>,
) {
    let owned_path = path.to_owned();
    if seen.insert((owned_path.clone(), line_no, class)) {
        out.push(build_candidate(
            class,
            severity,
            owned_path,
            line_no,
            snippet.to_owned(),
            cwe_id,
            rationale.to_owned(),
        ));
    }
}

fn build_candidate(
    class: VulnClass,
    severity: VulnSeverity,
    path: String,
    line: usize,
    snippet: String,
    cwe_id: &str,
    rationale: String,
) -> VulnCandidate {
    let digest = sha256_bytes_hex(format!("{path}|{line}|{class:?}|{cwe_id}").as_bytes());
    let short_hash = digest.get(..12).unwrap_or("000000000000");
    VulnCandidate {
        vuln_id: format!("vuln_{short_hash}"),
        class,
        severity,
        path,
        line,
        snippet,
        cwe_id: cwe_id.to_owned(),
        rationale,
    }
}

fn parse_location(loc: &str) -> (String, usize) {
    if let Some((path, line_str)) = loc.rsplit_once(':') {
        if let Ok(line) = line_str.parse::<usize>() {
            return (path.to_owned(), line);
        }
    }
    (loc.to_owned(), 1)
}

fn is_sql_injection(line: &str) -> bool {
    let upper = line.to_ascii_uppercase();
    let has_sql_kw = upper.contains("SELECT ")
        || upper.contains("DELETE ")
        || upper.contains("UPDATE ")
        || upper.contains("INSERT ");
    has_sql_kw && (line.contains("format!(") || line.contains("${") || line.contains("\" + "))
}

fn is_command_injection(line: &str) -> bool {
    let has_shell = line.contains("sh -c") || line.contains("cmd /C") || line.contains("cmd /c");
    (has_shell && (line.contains("format!(") || line.contains("${") || line.contains("\" + ")))
        || line.contains("os.system(")
        || line.contains("shell_exec(")
}

fn is_path_traversal(line: &str) -> bool {
    line.contains("Path::new(&")
        || line.contains(".join(&user")
        || line.contains(".join(user_")
        || (line.contains("fs::read") && line.contains("format!("))
}

fn is_unsafe_memory(line: &str) -> bool {
    line.contains("unsafe {")
        || line.contains("unsafe fn")
        || line.contains("strcpy(")
        || line.contains("memcpy(")
        || line.contains("std::mem::transmute")
}

fn is_weak_crypto(line: &str) -> bool {
    line.contains("Md5::")
        || line.contains("md5::")
        || line.contains("Sha1::")
        || line.contains("sha1::")
        || line.contains("DES_ecb")
}

fn is_tls_bypass(line: &str) -> bool {
    line.contains("danger_accept_invalid_certs(true)")
        || line.contains("InsecureSkipVerify: true")
        || line.contains("verify=False")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_source_produces_zero_findings() {
        let files = vec![SourceFileInput {
            path: "src/clean.rs".to_owned(),
            content: "pub fn query_user(id: i64) -> &'static str { \"SELECT id FROM users WHERE id = ?\" }".to_owned(),
        }];
        let findings = find_vulnerabilities(&files).expect("scan");
        assert!(findings.is_empty());
    }
}
