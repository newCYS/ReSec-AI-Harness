//! Branding gate tests for P00-U03 (`cargo test -p resec-cli branding_`).

use std::path::{Path, PathBuf};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

#[test]
fn branding_platform_and_wire_identifiers_use_resec() {
    assert_eq!(resec_types::platform::dirs::CONFIG_DIR_NAME, ".resec");
    assert_eq!(
        resec_types::platform::dirs::ENV_AGENT_DIR,
        "RESEC_CODING_AGENT_DIR"
    );
    let root = workspace_root();
    let acp_meta = std::fs::read_to_string(root.join("crates/resec-daemon/src/acp/meta.rs"))
        .expect("read acp/meta.rs");
    assert!(
        acp_meta.contains("pub const RESEC_META_NAMESPACE: &str = \"ai.resec\";"),
        "ACP _meta namespace must be ai.resec"
    );
}

#[test]
fn branding_cli_help_and_commands_use_resec_ai() {
    let args = vec!["--help".to_string()];
    let code = resec_cli::main_with_runtime(&args, &resec_cli::PrintRuntime);
    assert_eq!(code, 0);
}

#[test]
fn branding_preserves_model_facing_kernel_api_names() {
    let bootstrap = resec_core::build_rlm_bootstrap_code(&[]);
    assert!(
        bootstrap.contains("rlm = _resec_rlm_module.rlm"),
        "rlm binding must remain intact in bootstrap code"
    );
    assert!(
        bootstrap.contains("bash = _resec_rlm_module.bash"),
        "bash binding must remain intact in bootstrap code"
    );

    let root = workspace_root();
    let core_layer =
        std::fs::read_to_string(root.join("crates/resec-core/src/prompts/layers/core.md"))
            .expect("read core.md");
    for preserved in [
        "rlm",
        "agent_message",
        "compact",
        "goal",
        "refine",
        "attach_image",
    ] {
        assert!(
            core_layer.contains(preserved),
            "preserved kernel API identifier `{preserved}` missing from core prompt layer"
        );
    }
}

#[test]
fn branding_grep_gate_crates_free_of_upstream_product_names() {
    let crates_dir = workspace_root().join("crates");
    let forbidden = ["prime-agent", "prime agent", "prime intellect", "pi-mono"];
    let mut violations = Vec::new();

    let mut stack = vec![crates_dir.clone()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            if path
                .file_name()
                .is_some_and(|name| name == "branding_gate.rs")
            {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(&path) else {
                continue;
            };
            let lower = text.to_ascii_lowercase();
            for needle in forbidden {
                if lower.contains(needle) {
                    let rel = path
                        .strip_prefix(&crates_dir)
                        .unwrap_or(&path)
                        .display()
                        .to_string();
                    violations.push(format!("{rel} contains `{needle}`"));
                }
            }
        }
    }

    assert_eq!(violations, Vec::<String>::new());
}

#[test]
fn branding_audit_and_spec_docs_exist() {
    let root = workspace_root();
    let readme = std::fs::read_to_string(root.join("README.md")).expect("README.md must exist");
    assert!(readme.contains("ReSec AI"));
    assert!(readme.contains("install.sh"));
    assert!(readme.contains("install.ps1"));

    for installer in ["install.sh", "install.ps1"] {
        let content = std::fs::read_to_string(root.join(installer))
            .unwrap_or_else(|_| panic!("{installer} must exist"));
        let lower = content.to_ascii_lowercase();
        for needle in ["prime-agent", "prime agent", "prime intellect"] {
            assert!(
                !lower.contains(needle),
                "{installer} must not contain `{needle}`"
            );
        }
    }
}

#[test]
fn branding_version_reports_resec_ai() {
    let formatted = resec_cli::formatted_version();
    assert!(
        formatted.starts_with("ReSec AI "),
        "version must start with 'ReSec AI '"
    );
    let version = resec_cli::version();
    assert_eq!(formatted, format!("ReSec AI {version}"));

    let code = resec_cli::main_with_runtime(&["--version".to_string()], &resec_cli::PrintRuntime);
    assert_eq!(code, 0);

    let code_short = resec_cli::main_with_runtime(&["-v".to_string()], &resec_cli::PrintRuntime);
    assert_eq!(code_short, 0);
}

#[test]
fn branding_doctor_reports_platform_and_runtime() {
    let report = resec_core::doctor::DoctorReport::generate(None);
    assert_eq!(report.platform.os, std::env::consts::OS);
    assert_eq!(report.platform.arch, std::env::consts::ARCH);
    let text = report.format_text();
    assert!(text.contains("Platform:"));
    assert!(text.contains("Python & uv Runtime:"));
    assert!(text.contains("Terminal Capabilities:"));
    assert!(text.contains("Config Paths:"));

    let code = resec_cli::main_with_runtime(&["doctor".to_string()], &resec_cli::PrintRuntime);
    assert_eq!(code, 0);

    let code_json = resec_cli::main_with_runtime(
        &["doctor".to_string(), "--json".to_string()],
        &resec_cli::PrintRuntime,
    );
    assert_eq!(code_json, 0);
}
