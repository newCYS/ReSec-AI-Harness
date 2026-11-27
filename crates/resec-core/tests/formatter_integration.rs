//! Cross-platform integration tests for `resec_core::formatter`.

use std::collections::BTreeMap;

use resec_config::{FormatterConfig, FormatterEntryConfig};
use resec_core::formatter::{FormatterError, FormatterRegistry};
use resec_sandbox::which::which;

fn python_program() -> String {
    which("python3").or_else(|| which("python")).map_or_else(
        || "python".to_string(),
        |p| p.to_string_lossy().into_owned(),
    )
}

#[tokio::test]
async fn formatter_status_and_global_or_per_entry_disable() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let workspace = dir.path().join("workspace");
    std::fs::create_dir_all(&workspace).expect("mkdir workspace");

    let target = workspace.join("sample.txt");
    std::fs::write(&target, "hello\n").expect("write sample");

    let default_reg = FormatterRegistry::from_config(workspace.clone(), None);
    let statuses = default_reg.status();
    assert!(statuses.iter().any(|s| s.name == "rustfmt" && s.enabled));
    assert!(statuses.iter().any(|s| s.name == "prettier" && s.enabled));

    let disabled_reg =
        FormatterRegistry::from_config(workspace.clone(), Some(&FormatterConfig::Enabled(false)));
    assert!(disabled_reg.status().iter().all(|s| !s.enabled));
    let outcome = disabled_reg
        .format_file(&target)
        .await
        .expect("disabled format_file");
    assert!(!outcome.formatted);
    assert!(!outcome.changed);

    // Per-formatter disable override.
    let mut entries = BTreeMap::new();
    entries.insert(
        "rustfmt".to_string(),
        FormatterEntryConfig {
            disabled: Some(true),
            ..FormatterEntryConfig::default()
        },
    );
    let override_reg =
        FormatterRegistry::from_config(workspace, Some(&FormatterConfig::Formatters(entries)));
    let rustfmt_status = override_reg
        .status()
        .into_iter()
        .find(|s| s.name == "rustfmt")
        .expect("rustfmt entry");
    assert!(!rustfmt_status.enabled);
    assert!(rustfmt_status.custom);
}

#[tokio::test]
async fn formatter_custom_command_runs_safely_and_guards_boundaries() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let workspace = dir.path().join("workspace");
    let outside = dir.path().join("outside");
    std::fs::create_dir_all(&workspace).expect("mkdir workspace");
    std::fs::create_dir_all(&outside).expect("mkdir outside");

    let script_path = workspace.join("fmt_upper.py");
    std::fs::write(
        &script_path,
        "import pathlib, sys\np = pathlib.Path(sys.argv[1])\np.write_text(p.read_text(encoding='utf-8').upper(), encoding='utf-8', newline='\\n')\n",
    )
    .expect("write formatter script");

    // Intentionally include spaces and shell metacharacters in the target filename.
    let target = workspace.join("note & (test) 1.custom");
    std::fs::write(&target, "hello world\n").expect("write target");

    let outside_file = outside.join("secret.custom");
    std::fs::write(&outside_file, "secret\n").expect("write outside");

    let mut entries = BTreeMap::new();
    entries.insert(
        "upper_custom".to_string(),
        FormatterEntryConfig {
            disabled: Some(false),
            command: vec![
                python_program(),
                script_path.to_string_lossy().into_owned(),
                "$FILE".to_string(),
            ],
            environment: BTreeMap::new(),
            extensions: vec!["custom".to_string()],
        },
    );

    let registry = FormatterRegistry::from_config(
        workspace.clone(),
        Some(&FormatterConfig::Formatters(entries)),
    );
    let status = registry
        .status()
        .into_iter()
        .find(|s| s.name == "upper_custom")
        .expect("custom formatter status");
    assert!(status.enabled && status.available && status.custom);
    assert_eq!(status.extensions, vec![".custom"]);

    let outcome = registry.format_file(&target).await.expect("format custom");
    assert!(outcome.formatted);
    assert!(outcome.changed);
    assert_eq!(outcome.formatter.as_deref(), Some("upper_custom"));
    assert_eq!(
        std::fs::read_to_string(&target).expect("read formatted"),
        "HELLO WORLD\n"
    );

    // Second pass sees unchanged file bytes.
    let second = registry
        .format_file(&target)
        .await
        .expect("format unchanged");
    assert!(second.formatted);
    assert!(!second.changed);

    // Outside workspace and missing files are rejected properly.
    assert!(registry
        .format_file(&outside_file)
        .await
        .is_err_and(|e| matches!(e, FormatterError::OutsideWorkspace(_))));
    assert!(registry
        .format_file(&workspace.join("missing.custom"))
        .await
        .is_err_and(|e| matches!(e, FormatterError::NotFound(_))));
}

#[tokio::test]
async fn formatter_rejects_blocked_env_and_surfaces_nonzero_exit() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let workspace = dir.path().join("workspace");
    std::fs::create_dir_all(&workspace).expect("mkdir workspace");
    let target = workspace.join("bad.failfmt");
    std::fs::write(&target, "data\n").expect("write target");

    let mut bad_env = BTreeMap::new();
    bad_env.insert("LD_PRELOAD".to_string(), "/tmp/bad.so".to_string());
    let mut entries = BTreeMap::new();
    entries.insert(
        "blocked".to_string(),
        FormatterEntryConfig {
            disabled: Some(false),
            command: vec![python_program(), "-c".to_string(), "pass".to_string()],
            environment: bad_env,
            extensions: vec![".failfmt".to_string()],
        },
    );
    let blocked_reg = FormatterRegistry::from_config(
        workspace.clone(),
        Some(&FormatterConfig::Formatters(entries)),
    );
    assert!(blocked_reg
        .format_file(&target)
        .await
        .is_err_and(|e| matches!(e, FormatterError::InvalidInput(_))));

    let mut fail_entries = BTreeMap::new();
    fail_entries.insert(
        "failing".to_string(),
        FormatterEntryConfig {
            disabled: Some(false),
            command: vec![
                python_program(),
                "-c".to_string(),
                "import sys; sys.stderr.write('boom'); sys.exit(2)".to_string(),
            ],
            environment: BTreeMap::new(),
            extensions: vec![".failfmt".to_string()],
        },
    );
    let fail_reg =
        FormatterRegistry::from_config(workspace, Some(&FormatterConfig::Formatters(fail_entries)));
    assert!(fail_reg
        .format_file(&target)
        .await
        .is_err_and(|e| matches!(e, FormatterError::ExecutionFailed { code: Some(2), .. })));
}
