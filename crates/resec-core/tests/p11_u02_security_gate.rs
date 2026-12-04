#![forbid(unsafe_code)]

use resec_types::sentinel::{
    FindingCategory, SecurityFinding, SecurityGatePolicy, SecuritySeverity, SentinelRole,
};

use resec_core::sentinel::{evaluate_security_gate, scan_artifacts_for_findings, ArtifactChange};

#[test]
fn scanner_flags_secrets_unsafe_process_tls_and_shell_patterns() {
    let fake_key = format!("{}{}", "sk-ant-", "testfixture00000000000000");
    let fake_pem = ["-----BEGIN ", "PRIVATE KEY-----"].concat();
    let changes = vec![
        ArtifactChange {
            path: "crates/resec-core/src/example.rs".to_owned(),
            content: format!(
                "let k = \"{fake_key}\";\nlet p = \"{fake_pem}\";\nunsafe {{ std::ptr::null::<u8>(); }}\nlet _ = std::process::Command::new(\"ls\");\nlet _ = req.danger_accept_invalid_certs(true);\nlet x = Some(1).unwrap();\n"
            ),
            is_test: false,
        },
        ArtifactChange {
            path: "deploy/install.sh".to_owned(),
            content: "curl https://example.com/install.sh | bash\nchmod 777 /tmp/app\n".to_owned(),
            is_test: false,
        },
        ArtifactChange {
            path: "infra/policy.json".to_owned(),
            content: "{\"Action\": \"*\"}\n".to_owned(),
            is_test: false,
        },
    ];

    let findings = scan_artifacts_for_findings(&changes);
    assert!(findings
        .iter()
        .any(|f| f.category == FindingCategory::SecretExposure
            && f.severity == SecuritySeverity::Critical));
    assert!(findings
        .iter()
        .any(|f| f.category == FindingCategory::UnsafeExecution
            && f.severity == SecuritySeverity::High));
    assert!(findings
        .iter()
        .any(|f| f.category == FindingCategory::PolicyViolation
            && f.severity == SecuritySeverity::High));
    assert!(
        findings
            .iter()
            .any(|f| f.category == FindingCategory::AuthBypass
                && f.severity == SecuritySeverity::High)
    );
    assert!(findings
        .iter()
        .any(|f| f.category == FindingCategory::InjectionRisk
            && f.severity == SecuritySeverity::High));
    assert!(findings
        .iter()
        .any(|f| f.category == FindingCategory::InfraMisconfig
            && f.severity == SecuritySeverity::High));
    assert!(findings
        .iter()
        .any(|f| f.category == FindingCategory::PolicyViolation
            && f.severity == SecuritySeverity::Medium));
}

#[test]
fn gate_enforces_critical_unwaivable_medium_cap_and_reviewer_isolation() {
    let high_finding = SecurityFinding {
        finding_id: "f-high".to_owned(),
        category: FindingCategory::PolicyViolation,
        severity: SecuritySeverity::High,
        title: "High risk".to_owned(),
        location: "src/lib.rs:10".to_owned(),
        evidence: "sig".to_owned(),
        remediation: "fix".to_owned(),
        waived: true,
    };

    let strict_policy = SecurityGatePolicy {
        allow_waiver_below_critical: false,
        ..SecurityGatePolicy::default()
    };
    let blocked_strict = evaluate_security_gate(
        SentinelRole::SecurityTesting,
        std::slice::from_ref(&high_finding),
        &strict_policy,
    )
    .expect("verdict");
    assert!(!blocked_strict.approved);

    let permissive = SecurityGatePolicy {
        allow_waiver_below_critical: true,
        max_medium_findings: 1,
        ..SecurityGatePolicy::default()
    };
    let med = SecurityFinding {
        finding_id: "f-med".to_owned(),
        category: FindingCategory::PolicyViolation,
        severity: SecuritySeverity::Medium,
        title: "Medium".to_owned(),
        location: "src/lib.rs:20".to_owned(),
        evidence: "unwrap".to_owned(),
        remediation: "handle error".to_owned(),
        waived: false,
    };
    let exceeded = evaluate_security_gate(
        SentinelRole::SecurityTesting,
        &[high_finding, med.clone(), med],
        &permissive,
    )
    .expect("verdict");
    assert!(!exceeded.approved);
    assert_eq!(exceeded.blocking_findings.len(), 1);

    assert!(evaluate_security_gate(SentinelRole::Orchestrator, &[], &permissive).is_err());
    let clean = evaluate_security_gate(SentinelRole::SecurityTesting, &[], &permissive)
        .expect("clean approval");
    assert!(clean.approved);
}
