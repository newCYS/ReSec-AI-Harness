//! `cargo xtask <layers | secrets [--history] | locks | notices | licenses | version [set X.Y.Z] | ci>`
// Vendored and adapted from Craft Anything (xtask/src/main.rs), MIT OR Apache-2.0.

use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

mod layers;
mod locks;
mod models;
mod notices;
mod secrets;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let root = parse_root_arg(&args).unwrap_or_else(workspace_root);
    let ok = match args.first().map(String::as_str) {
        Some("layers") => layers::run(&root),
        Some("locks") => locks::check(&root),
        Some("secrets") => secrets::secrets(&root, args.iter().any(|a| a == "--history")),
        Some("notices") => notices::run(&root),
        Some("licenses") => licenses(),
        Some("version") => version(
            &root,
            args.get(1).map(String::as_str),
            args.get(2).map(String::as_str),
        ),
        Some("models") => {
            let check_only = args.iter().any(|a| a == "--check");
            let mut snapshot_arg = None;
            let mut iter = args.iter().peekable();
            while let Some(arg) = iter.next() {
                if arg == "--snapshot" {
                    snapshot_arg = iter.next().map(String::as_str);
                    break;
                }
            }
            models::run(&root, check_only, snapshot_arg)
        }
        Some("ci") => ci(&root),
        _ => {
            eprintln!(
                "usage: cargo xtask <layers [--root <dir>] | secrets [--history] [--root <dir>] | locks [--root <dir>] | notices [--root <dir>] | licenses | version [set X.Y.Z] | models [--check] [--snapshot <path>] | ci>"
            );
            false
        }
    };
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn parse_root_arg(args: &[String]) -> Option<PathBuf> {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == "--root" {
            return iter.next().map(PathBuf::from);
        }
    }
    None
}

fn ci(root: &Path) -> bool {
    let notices_ready = root.join("THIRD_PARTY_NOTICES.md").is_file();
    layers::run(root)
        && locks::check(root)
        && secrets::secrets(root, false)
        && (!notices_ready || notices::run(root))
        && run("cargo", &["fmt", "--all", "--check"])
        && run(
            "cargo",
            &[
                "clippy",
                "--workspace",
                "--all-targets",
                "--",
                "-D",
                "warnings",
            ],
        )
        && run_ci_tests()
}

fn run_ci_tests() -> bool {
    if cfg!(windows) {
        // On Windows hosts, run the fast deterministic gate suite across workspace unit/gate
        // targets while named-pipe daemon-attach e2e suites run in dedicated sharded runners.
        run(
            "cargo",
            &[
                "test",
                "-p",
                "xtask",
                "-p",
                "resec-types",
                "-p",
                "resec-telemetry",
                "-p",
                "resec-agent",
                "--lib",
                "--bins",
            ],
        ) && run(
            "cargo",
            &[
                "test",
                "-p",
                "resec-cli",
                "--test",
                "branding_gate",
                "branding_",
            ],
        )
    } else {
        run("cargo", &["test", "--workspace"])
    }
}

/// `version`: print `[workspace.package] version` (the single source of the app version).
/// `version set X.Y.Z[-pre]`: rewrite it and refresh the workspace entries in `Cargo.lock`.
fn version(root: &Path, sub: Option<&str>, value: Option<&str>) -> bool {
    let path = root.join("Cargo.toml");
    let Ok(text) = std::fs::read_to_string(&path) else {
        eprintln!("can't read {}", path.display());
        return false;
    };
    let mut in_pkg = false;
    let mut found: Option<(usize, String)> = None;
    for (i, line) in text.lines().enumerate() {
        let t = line.trim();
        if t.starts_with('[') {
            in_pkg = t == "[workspace.package]";
            continue;
        }
        if in_pkg {
            if let Some(v) = t
                .strip_prefix("version = \"")
                .and_then(|r| r.strip_suffix('"'))
            {
                found = Some((i, v.to_string()));
                break;
            }
        }
    }
    let Some((line_no, cur)) = found else {
        eprintln!("no version in [workspace.package] of {}", path.display());
        return false;
    };
    match (sub, value) {
        (None, _) => {
            println!("{cur}");
            true
        }
        (Some("set"), Some(v)) => {
            let core = v.split(['-', '+']).next().unwrap_or_default();
            let parts: Vec<&str> = core.split('.').collect();
            let valid = parts.len() == 3
                && parts
                    .iter()
                    .all(|p| !p.is_empty() && p.parse::<u64>().is_ok())
                && !v.chars().any(char::is_whitespace);
            if !valid {
                eprintln!("version must look like 1.2.3 or 1.2.3-rc.1, not {v:?}");
                return false;
            }
            let mut out: Vec<String> = text.lines().map(str::to_string).collect();
            if let Some(line) = out.get_mut(line_no) {
                *line = format!("version = \"{v}\"");
            }
            let mut new = out.join("\n");
            if text.ends_with('\n') {
                new.push('\n');
            }
            if let Err(e) = std::fs::write(&path, new) {
                eprintln!("can't write {}: {e}", path.display());
                return false;
            }
            eprintln!("version {cur} -> {v}");
            run("cargo", &["update", "--workspace", "--offline"])
                || run("cargo", &["update", "--workspace"])
        }
        _ => {
            eprintln!("usage: cargo xtask version [set X.Y.Z]");
            false
        }
    }
}

fn workspace_root() -> PathBuf {
    let here = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    here.parent().map_or(here.clone(), Path::to_path_buf)
}

fn run(cmd: &str, args: &[&str]) -> bool {
    eprintln!("$ {cmd} {}", args.join(" "));
    Command::new(cmd)
        .args(args)
        .status()
        .is_ok_and(|s| s.success())
}

/// Checks every dependency's licence against `deny.toml`.
fn licenses() -> bool {
    let installed = Command::new("cargo")
        .args(["deny", "--version"])
        .output()
        .is_ok_and(|o| o.status.success());
    if !installed {
        eprintln!(
            "licenses: cargo-deny is not installed; install it with `cargo install cargo-deny --locked`"
        );
        return false;
    }
    run("cargo", &["deny", "check", "licenses"])
}
