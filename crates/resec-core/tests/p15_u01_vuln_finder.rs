#![forbid(unsafe_code)]

use std::collections::HashSet;

use resec_core::sec_coding::find_vulnerabilities;
use resec_types::sec_coding::{SourceFileInput, VulnClass, VulnSeverity};

#[test]
fn detects_all_seven_cwe_classes_and_redacts_secrets() {
    let synthetic_token = format!("{}{}", "sk-ant-", "testfixture0123456789012345");
    let vulnerable_src = format!(
        "fn sqli(u: &str) -> String {{ format!(\"SELECT * FROM users WHERE name = '{{u}}'\") }}\n\
         fn cmdi(arg: &str) {{ let _ = format!(\"sh -c {{arg}}\"); }}\n\
         fn trav(user_path: &str) {{ let _ = Path::new(&user_path); }}\n\
         const API_KEY: &str = \"{synthetic_token}\";\n\
         fn mem() {{ unsafe {{}} }}\n\
         fn digest() {{ let _ = Md5::new(); }}\n\
         fn tls(c: ClientBuilder) -> ClientBuilder {{ c.danger_accept_invalid_certs(true) }}\n"
    );

    let files = vec![SourceFileInput {
        path: "src/app.rs".to_owned(),
        content: vulnerable_src,
    }];
    let findings = find_vulnerabilities(&files).expect("scan");
    assert_eq!(findings.len(), 7);

    let classes: HashSet<VulnClass> = findings.iter().map(|f| f.class).collect();
    assert!(classes.contains(&VulnClass::SqlInjection));
    assert!(classes.contains(&VulnClass::CommandInjection));
    assert!(classes.contains(&VulnClass::PathTraversal));
    assert!(classes.contains(&VulnClass::HardcodedSecret));
    assert!(classes.contains(&VulnClass::UnsafeMemory));
    assert!(classes.contains(&VulnClass::WeakCrypto));
    assert!(classes.contains(&VulnClass::TlsVerificationBypass));

    let secret_finding = findings
        .iter()
        .find(|f| f.class == VulnClass::HardcodedSecret)
        .expect("secret finding");
    assert_eq!(secret_finding.severity, VulnSeverity::Critical);
    assert_eq!(secret_finding.cwe_id, "CWE-798");
    assert!(!secret_finding.snippet.contains(&synthetic_token));
}

#[test]
fn finder_passes_clean_files_and_rejects_empty_or_unsafe_inputs() {
    let clean = vec![SourceFileInput {
        path: "src/safe.rs".to_owned(),
        content: "use sha2::Sha256;\npub fn ok() -> u8 { 1 }\n".to_owned(),
    }];
    assert!(find_vulnerabilities(&clean).expect("clean scan").is_empty());

    assert!(find_vulnerabilities(&[]).is_err());
    assert!(find_vulnerabilities(&[SourceFileInput {
        path: "src/drm bypass.rs".to_owned(),
        content: "pub fn x() {}".to_owned(),
    }])
    .is_err());
}
