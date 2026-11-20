use std::fs;
use std::process::Command;

#[test]
fn cli_layers_fails_on_deliberate_bad_edge_fixture() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let types_dir = tmp.path().join("crates/resec-types");
    fs::create_dir_all(&types_dir).expect("mkdir");
    fs::write(
        types_dir.join("Cargo.toml"),
        r#"
[package]
name = "resec-types"
version = "0.1.0"
edition = "2021"

[dependencies]
resec-cli = { path = "../resec-cli" }
"#,
    )
    .expect("write Cargo.toml");

    let exe = env!("CARGO_BIN_EXE_xtask");
    let output = Command::new(exe)
        .args(["layers", "--root", tmp.path().to_str().expect("utf8 path")])
        .output()
        .expect("spawn xtask layers");

    assert!(
        !output.status.success(),
        "xtask layers must exit non-zero on a bad dependency edge"
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("resec-types (L0) depends on resec-cli (L90)"),
        "expected stderr to report the bad edge, got: {stderr}"
    );
}
