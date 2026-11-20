//! `cargo xtask layers`: enforces the ReSec AI one-way crate dependency DAG from `00-MASTER-PLAN §3`:
//! `types` < `telemetry,agent,ai` < `models` < `sandbox,perm,config,store` < `tools,rlm,craft-*,port,shader`
//! < `core` < `env,orchestrator,kg,sentinel,bench` < `daemon,server` < `tui` < `cli`.

use std::collections::BTreeMap;
use std::path::Path;

/// Workspace crates and their numeric layer tier.
/// A crate at layer `mine` may depend only on workspace crates at layer `theirs < mine`.
pub const LAYERS: &[(&str, u8)] = &[
    // Tier 0: shared vocabulary
    ("resec-types", 0),
    // Tier 1: telemetry, agent loop, provider layer
    ("resec-telemetry", 10),
    ("resec-agent", 10),
    ("resec-ai", 10),
    ("resec-testkit", 15),
    // Tier 2: live model catalog
    ("resec-models", 20),
    // Tier 3: sandbox, permissions, config, storage
    ("resec-sandbox", 30),
    ("resec-perm", 30),
    ("resec-config", 30),
    ("resec-store", 30),
    // Tier 4: tools, RLM kernel, Craft evidence/RE engine, binary porting, shader translation
    ("resec-craft-evidence", 40),
    ("resec-craft-formats", 40),
    ("resec-craft-disasm", 41),
    ("resec-craft-js", 41),
    ("resec-craft-analysis", 42),
    ("resec-craft-engines", 43),
    ("resec-tools", 44),
    ("resec-rlm", 44),
    ("resec-craft-engine", 45),
    ("resec-port", 45),
    ("resec-shader", 45),
    ("resec-craft-rebuild", 46),
    // Tier 5: core session engine
    ("resec-core", 50),
    // Tier 6: multi-agent environments, knowledge graph, orchestrator, sentinel, benchmarks
    ("resec-env", 60),
    ("resec-kg", 60),
    ("resec-orchestrator", 61),
    ("resec-sentinel", 62),
    ("resec-bench", 63),
    // Tier 7: daemon supervisor and HTTP/SSE/ACP server
    ("resec-daemon", 70),
    ("resec-server", 71),
    // Tier 8: terminal UI (may depend ONLY on `resec-types` among workspace crates)
    ("resec-tui", 80),
    // Tier 9: CLI composition root
    ("resec-cli", 90),
];

/// Terminal UI toolkits that only `resec-tui` (and `resec-cli` test/composition) may depend on.
const UI_ONLY: &[&str] = &["ratatui", "crossterm"];

#[derive(Debug, Default)]
struct ManifestDeps {
    name: String,
    runtime_deps: Vec<String>,
    dev_deps: Vec<String>,
}

fn parse_manifest_deps(path: &Path) -> Result<ManifestDeps, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let table: toml::Table =
        toml::from_str(&text).map_err(|e| format!("invalid TOML in {}: {e}", path.display()))?;
    let name = table
        .get("package")
        .and_then(|p| p.get("name"))
        .and_then(toml::Value::as_str)
        .unwrap_or_default()
        .to_string();
    if name.is_empty() {
        return Err(format!("missing [package].name in {}", path.display()));
    }

    let mut runtime_deps = Vec::new();
    let mut dev_deps = Vec::new();

    let collect_into = |val: Option<&toml::Value>, out: &mut Vec<String>| {
        if let Some(t) = val.and_then(toml::Value::as_table) {
            out.extend(t.keys().cloned());
        }
    };

    collect_into(table.get("dependencies"), &mut runtime_deps);
    collect_into(table.get("build-dependencies"), &mut runtime_deps);
    collect_into(table.get("dev-dependencies"), &mut dev_deps);

    if let Some(targets) = table.get("target").and_then(toml::Value::as_table) {
        for target_cfg in targets.values() {
            collect_into(target_cfg.get("dependencies"), &mut runtime_deps);
            collect_into(target_cfg.get("build-dependencies"), &mut runtime_deps);
            collect_into(target_cfg.get("dev-dependencies"), &mut dev_deps);
        }
    }

    Ok(ManifestDeps {
        name,
        runtime_deps,
        dev_deps,
    })
}

/// Checks all workspace crates under `root/crates` against the layering law.
///
/// # Errors
///
/// Returns the list of human-readable layer violation diagnostics when any rule fails.
pub fn check_layers(root: &Path) -> Result<(), Vec<String>> {
    let layer_map: BTreeMap<&str, u8> = LAYERS.iter().copied().collect();
    let crates_dir = root.join("crates");
    let entries = std::fs::read_dir(&crates_dir)
        .map_err(|e| vec![format!("layers: cannot read {}: {e}", crates_dir.display())])?;

    let mut manifests = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            let cargo_toml = path.join("Cargo.toml");
            if cargo_toml.is_file() {
                manifests.push(cargo_toml);
            }
        }
    }
    manifests.sort();

    if manifests.is_empty() {
        return Err(vec![format!(
            "layers: no crate manifests found in {}",
            crates_dir.display()
        )]);
    }

    let mut errors = Vec::new();

    for manifest_path in manifests {
        let parsed = match parse_manifest_deps(&manifest_path) {
            Ok(m) => m,
            Err(e) => {
                errors.push(format!("layers: {e}"));
                continue;
            }
        };
        let name = parsed.name.as_str();
        let Some(&mine) = layer_map.get(name) else {
            errors.push(format!(
                "layers: {name} is not registered in xtask/src/layers.rs LAYERS"
            ));
            continue;
        };

        let ui_allowed = matches!(name, "resec-tui" | "resec-cli");

        for dep in &parsed.runtime_deps {
            if let Some(&theirs) = layer_map.get(dep.as_str()) {
                if theirs >= mine {
                    errors.push(format!(
                        "layers: {name} (L{mine}) depends on {dep} (L{theirs})"
                    ));
                }
                if name == "resec-tui" && dep != "resec-types" {
                    errors.push(format!(
                        "layers: resec-tui may depend only on resec-types among workspace crates, found {dep}"
                    ));
                }
            }
            if !ui_allowed && UI_ONLY.contains(&dep.as_str()) {
                errors.push(format!(
                    "layers: {name} (L{mine}) uses UI toolkit {dep}; only resec-tui (and resec-cli) may"
                ));
            }
        }

        for dep in &parsed.dev_deps {
            if let Some(&theirs) = layer_map.get(dep.as_str()) {
                if theirs >= mine {
                    errors.push(format!(
                        "layers: {name} (L{mine}) dev-depends on {dep} (L{theirs})"
                    ));
                }
                if name == "resec-tui" && dep != "resec-types" {
                    errors.push(format!(
                        "layers: resec-tui may dev-depend only on resec-types among workspace crates, found {dep}"
                    ));
                }
            }
        }
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

pub fn run(root: &Path) -> bool {
    match check_layers(root) {
        Ok(()) => {
            eprintln!("layers: ok");
            true
        }
        Err(errors) => {
            for err in errors {
                eprintln!("{err}");
            }
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn write_crate(root: &Path, dir_name: &str, cargo_toml: &str) {
        let dir = root.join("crates").join(dir_name);
        fs::create_dir_all(&dir).expect("create fixture crate dir");
        fs::write(dir.join("Cargo.toml"), cargo_toml).expect("write fixture Cargo.toml");
    }

    #[test]
    fn workspace_layers_pass_on_real_repo() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .expect("workspace root");
        let res = check_layers(root);
        assert!(res.is_ok(), "real workspace must pass layers: {res:?}");
    }

    #[test]
    fn layers_fails_on_deliberate_bad_edge_in_fixture() {
        let tmp = tempfile::tempdir().expect("tempdir");
        write_crate(
            tmp.path(),
            "resec-types",
            r#"
[package]
name = "resec-types"
version = "0.1.0"
edition = "2021"

[dependencies]
resec-core = { path = "../resec-core" }
"#,
        );
        write_crate(
            tmp.path(),
            "resec-core",
            r#"
[package]
name = "resec-core"
version = "0.1.0"
edition = "2021"

[dependencies]
resec-types = { path = "../resec-types" }
"#,
        );

        let err =
            check_layers(tmp.path()).expect_err("bad edge resec-types -> resec-core must fail");
        assert!(
            err.iter()
                .any(|msg| msg.contains("resec-types (L0) depends on resec-core (L50)")),
            "expected diagnostic naming the bad edge, got: {err:?}"
        );
    }

    #[test]
    fn layers_fails_when_tui_depends_on_non_types_workspace_crate() {
        let tmp = tempfile::tempdir().expect("tempdir");
        write_crate(
            tmp.path(),
            "resec-tui",
            r#"
[package]
name = "resec-tui"
version = "0.1.0"
edition = "2021"

[dependencies]
resec-types = { path = "../resec-types" }
resec-core = { path = "../resec-core" }
"#,
        );

        let err = check_layers(tmp.path()).expect_err("resec-tui -> resec-core must fail");
        assert!(
            err.iter().any(|msg| msg.contains(
                "resec-tui may depend only on resec-types among workspace crates, found resec-core"
            )),
            "expected resec-tui isolation error, got: {err:?}"
        );
    }

    #[test]
    fn layers_fails_on_unregistered_crate_or_ui_leak() {
        let tmp = tempfile::tempdir().expect("tempdir");
        write_crate(
            tmp.path(),
            "resec-unknown",
            r#"
[package]
name = "resec-unknown"
version = "0.1.0"
edition = "2021"
"#,
        );
        write_crate(
            tmp.path(),
            "resec-core",
            r#"
[package]
name = "resec-core"
version = "0.1.0"
edition = "2021"

[dependencies]
ratatui = "0.29"
"#,
        );

        let err = check_layers(tmp.path()).expect_err("unregistered crate and UI leak must fail");
        assert!(
            err.iter()
                .any(|msg| msg.contains("resec-unknown is not registered")),
            "expected unregistered crate diagnostic, got: {err:?}"
        );
        assert!(
            err.iter()
                .any(|msg| msg.contains("uses UI toolkit ratatui")),
            "expected UI toolkit leak diagnostic, got: {err:?}"
        );
    }
}
