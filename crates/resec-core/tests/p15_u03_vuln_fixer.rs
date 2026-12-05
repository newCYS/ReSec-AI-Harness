#![forbid(unsafe_code)]

use resec_core::sec_coding::{
    apply_remediation_patch, compute_eval_metrics, find_vulnerabilities, synthesize_remediation,
};
use resec_types::sec_coding::{RemediationOutcome, RemediationPatch, SourceFileInput, VulnClass};

#[test]
fn synthesizes_minimal_patches_and_rejects_missing_or_ambiguous_targets() {
    let files = vec![
        SourceFileInput {
            path: "src/client.rs".to_owned(),
            content: "fn tls(c: Builder) -> Builder { c.danger_accept_invalid_certs(true) }\n"
                .to_owned(),
        },
        SourceFileInput {
            path: "src/hash.rs".to_owned(),
            content: "fn h() { let _ = Md5::new(); }\n".to_owned(),
        },
    ];
    let findings = find_vulnerabilities(&files).expect("find");
    assert_eq!(findings.len(), 2);

    let tls_patch = synthesize_remediation(&files[0], &findings[0]).expect("tls patch");
    let hash_patch = synthesize_remediation(&files[1], &findings[1]).expect("hash patch");

    let after_tls = apply_remediation_patch(&files, &tls_patch).expect("apply tls");
    let after_both = apply_remediation_patch(&after_tls, &hash_patch).expect("apply hash");
    assert!(find_vulnerabilities(&after_both).expect("clean").is_empty());

    let missing_snippet = RemediationPatch {
        vuln_id: "v-miss".to_owned(),
        path: "src/client.rs".to_owned(),
        target_snippet: "does_not_exist()".to_owned(),
        replacement_snippet: "fixed()".to_owned(),
        explanation: "test missing".to_owned(),
    };
    assert!(apply_remediation_patch(&files, &missing_snippet).is_err());

    let dup_files = vec![SourceFileInput {
        path: "src/dup.rs".to_owned(),
        content: "Md5::new();\nMd5::new();\n".to_owned(),
    }];
    let ambiguous_patch = RemediationPatch {
        vuln_id: "v-ambig".to_owned(),
        path: "src/dup.rs".to_owned(),
        target_snippet: "Md5::new()".to_owned(),
        replacement_snippet: "Sha256::new()".to_owned(),
        explanation: "ambiguous check".to_owned(),
    };
    assert!(apply_remediation_patch(&dup_files, &ambiguous_patch).is_err());
}

#[test]
fn compute_eval_metrics_computes_exact_precision_recall_and_fix_rate() {
    let files = vec![SourceFileInput {
        path: "src/net.rs".to_owned(),
        content: "fn tls(c: Builder) -> Builder { c.danger_accept_invalid_certs(true) }\n"
            .to_owned(),
    }];
    let detected = find_vulnerabilities(&files).expect("find");
    let ground_truth = vec![
        ("src/net.rs".to_owned(), VulnClass::TlsVerificationBypass),
        ("src/missed.rs".to_owned(), VulnClass::SqlInjection),
    ];
    let outcomes = vec![RemediationOutcome {
        vuln_id: detected[0].vuln_id.clone(),
        patch_applied: true,
        proof_cleared: true,
        sentinel_approved: true,
        regressions_detected: 0,
    }];

    let metrics = compute_eval_metrics(&detected, &ground_truth, &outcomes);
    assert_eq!(metrics.true_positives, 1);
    assert_eq!(metrics.false_positives, 0);
    assert_eq!(metrics.false_negatives, 1);
    assert!((metrics.precision - 1.0).abs() < 1e-9);
    assert!((metrics.recall - 0.5).abs() < 1e-9);
    assert!((metrics.fix_rate - 1.0).abs() < 1e-9);
}
