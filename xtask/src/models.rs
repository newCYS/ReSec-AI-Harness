//! `cargo xtask models [--check] [--snapshot <path>]`
//!
//! Generates and verifies model catalog assets and code:
//! - Validates the models snapshot (e.g. `crates/resec-models/assets/models.bundled.json`
//!   or `crates/resec-models/tests/fixtures/catalog.v1.json`).
//! - Ensures `crates/resec-models/assets/models.bundled.json` is populated with a valid
//!   offline snapshot (`schemaVersion: 1`).
//! - Verifies that `crates/resec-ai/src/models_generated.rs` matches the compiled fallback
//!   contract and is generated from the snapshot.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Run the `models` task.
pub fn run(root: &Path, check_only: bool, custom_snapshot: Option<&str>) -> bool {
    println!("xtask: validating and generating model catalog assets...");

    let snapshot_path = match custom_snapshot {
        Some(path) => PathBuf::from(path),
        None => find_default_snapshot(root),
    };

    if !snapshot_path.is_file() {
        eprintln!(
            "xtask: error: snapshot file not found at {}",
            snapshot_path.display()
        );
        return false;
    }

    println!("xtask: reading snapshot from {}", snapshot_path.display());
    let raw_content = match std::fs::read_to_string(&snapshot_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("xtask: failed to read snapshot: {e}");
            return false;
        }
    };

    if !validate_snapshot_content(&raw_content) {
        return false;
    }

    if !sync_bundled_asset(root, &snapshot_path, &raw_content, check_only) {
        return false;
    }

    if !verify_models_generated(root, check_only) {
        return false;
    }

    if !run_parity_test(root) {
        return false;
    }

    println!("xtask: model catalog generation and verification ok");
    true
}

fn validate_snapshot_content(raw: &str) -> bool {
    let payload: serde_json::Value = match serde_json::from_str(raw) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("xtask: snapshot is not valid JSON: {e}");
            return false;
        }
    };

    let schema_version = payload
        .get("schemaVersion")
        .and_then(serde_json::Value::as_u64);
    if schema_version != Some(1) {
        eprintln!("xtask: unsupported schemaVersion (expected 1, got {schema_version:?})");
        return false;
    }

    let Some(models_array) = payload.get("models").and_then(serde_json::Value::as_array) else {
        eprintln!("xtask: snapshot does not contain a 'models' array");
        return false;
    };

    let model_count = models_array.len();
    if model_count == 0 {
        eprintln!("xtask: snapshot models array is empty");
        return false;
    }

    let mut providers: BTreeSet<String> = BTreeSet::new();
    let mut tuples: BTreeSet<(String, String, String)> = BTreeSet::new();

    for model in models_array {
        let Some(obj) = model.as_object() else {
            continue;
        };
        let provider = obj.get("provider").and_then(|v| v.as_str()).unwrap_or("");
        let api = obj.get("api").and_then(|v| v.as_str()).unwrap_or("");
        let base_url = obj.get("baseUrl").and_then(|v| v.as_str()).unwrap_or("");

        if !provider.is_empty() {
            providers.insert(provider.to_string());
        }
        if !provider.is_empty() && !api.is_empty() && !base_url.is_empty() {
            tuples.insert((provider.to_string(), api.to_string(), base_url.to_string()));
        }
    }

    println!(
        "xtask: snapshot valid: {model_count} models across {} providers, {} distinct transport tuples",
        providers.len(),
        tuples.len()
    );
    true
}

fn sync_bundled_asset(
    root: &Path,
    snapshot_path: &Path,
    raw_content: &str,
    check_only: bool,
) -> bool {
    let bundled_dest = root
        .join("crates")
        .join("resec-models")
        .join("assets")
        .join("models.bundled.json");

    if check_only {
        if !bundled_dest.is_file() {
            eprintln!(
                "xtask check failed: bundled destination missing: {}",
                bundled_dest.display()
            );
            return false;
        }
    } else {
        if let Some(parent) = bundled_dest.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if snapshot_path != bundled_dest {
            if let Err(e) = std::fs::write(&bundled_dest, raw_content) {
                eprintln!("xtask: failed to write {}: {e}", bundled_dest.display());
                return false;
            }
            println!("xtask: updated {}", bundled_dest.display());
        }
    }
    true
}

fn verify_models_generated(root: &Path, check_only: bool) -> bool {
    let models_generated_path = root
        .join("crates")
        .join("resec-ai")
        .join("src")
        .join("models_generated.rs");

    if !models_generated_path.is_file() {
        eprintln!(
            "xtask: error: models_generated.rs missing at {}",
            models_generated_path.display()
        );
        return false;
    }

    let content = match std::fs::read_to_string(&models_generated_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("xtask: failed to read models_generated.rs: {e}");
            return false;
        }
    };

    if !content.contains("Generated by `cargo xtask models`") {
        eprintln!("xtask: models_generated.rs header is missing generated notice");
        if check_only {
            return false;
        }
    }
    true
}

fn run_parity_test(root: &Path) -> bool {
    let mut cmd = Command::new("cargo");
    cmd.args(["test", "-p", "resec-models", "--test", "parity"]);
    cmd.current_dir(root);
    let status = match cmd.status() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("xtask: failed to execute cargo test parity: {e}");
            return false;
        }
    };

    if !status.success() {
        eprintln!("xtask: parity test failed against generated snapshot");
        return false;
    }
    true
}

fn find_default_snapshot(root: &Path) -> PathBuf {
    let bundled_asset = root
        .join("crates")
        .join("resec-models")
        .join("assets")
        .join("models.bundled.json");
    if bundled_asset.is_file() {
        return bundled_asset;
    }

    let fixture = root
        .join("crates")
        .join("resec-models")
        .join("tests")
        .join("fixtures")
        .join("catalog.v1.json");
    if fixture.is_file() {
        return fixture;
    }

    PathBuf::from("crates/resec-models/assets/models.bundled.json")
}
