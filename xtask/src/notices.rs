//! `cargo xtask notices`: verifies root licence files (`LICENSE-MIT`, `LICENSE-APACHE`,
//! `THIRD_PARTY_NOTICES.md`), per-file vendored headers, and clean-room separation from
//! `reference/anyps5` (GPL-2.0-only).
// Vendored and adapted from Craft Anything (xtask/src/main.rs), MIT OR Apache-2.0.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Forbidden `AnyPS5`-specific identifiers that must never appear in `crates/`.
const FORBIDDEN_ANYPS5_TOKENS: &[&str] = &[
    "RelinkerPipeline",
    "GuestModuleBuilder",
    "RdnaDecoder",
    "SpirvBackend",
    "anyps5",
];

/// Public format / ISA / standard identifiers ignored when computing clean-room token shingles.
const PUBLIC_SPEC_TOKENS: &[&str] = &[
    "const",
    "let",
    "mut",
    "pub",
    "fn",
    "struct",
    "enum",
    "impl",
    "return",
    "match",
    "if",
    "else",
    "for",
    "while",
    "loop",
    "true",
    "false",
    "u8",
    "u16",
    "u32",
    "u64",
    "usize",
    "i8",
    "i16",
    "i32",
    "i64",
    "isize",
    "f32",
    "f64",
    "bool",
    "str",
    "String",
    "Vec",
    "Option",
    "Some",
    "None",
    "Result",
    "Ok",
    "Err",
    "Self",
    "self",
    "super",
    "crate",
    "use",
    "mod",
    "where",
    "type",
    "trait",
    "async",
    "await",
    "move",
    "ref",
    "in",
    "as",
    "break",
    "continue",
    "default",
    "void",
    "int",
    "uint32_t",
    "uint64_t",
    "uint16_t",
    "uint8_t",
    "size_t",
    "auto",
    "class",
    "namespace",
    "std",
    "vector",
    "string",
    "byte",
    "bytes",
    "data",
    "char",
    "buffer",
    "ELF",
    "PE",
    "PT_LOAD",
    "PT_DYNAMIC",
    "PT_INTERP",
    "DT_NEEDED",
];

const SHINGLE_LEN: usize = 8;
const MAX_SHINGLE_HITS_PER_FILE: usize = 3;

fn collect_rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if path.is_dir() {
            if name != "target" && !name.starts_with('.') {
                collect_rust_files(&path, out);
            }
        } else if path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("rs"))
        {
            out.push(path);
        }
    }
}

fn collect_anyps5_source_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_anyps5_source_files(&path, out);
        } else if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
            if matches!(ext, "cpp" | "hpp" | "h" | "c" | "cs" | "rs") {
                out.push(path);
            }
        }
    }
}

fn extract_ident_tokens(text: &str, public_allow: &BTreeSet<&str>) -> Vec<String> {
    let mut tokens = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("//") || trimmed.starts_with('#') || trimmed.starts_with("use ") {
            continue;
        }
        for raw in trimmed.split(|c: char| !c.is_ascii_alphanumeric() && c != '_') {
            let first = raw.chars().next();
            if raw.len() >= 4
                && first.is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
                && !public_allow.contains(raw)
            {
                tokens.push(raw.to_ascii_lowercase());
            }
        }
    }
    tokens
}

fn is_informative_shingle(window: &[String]) -> bool {
    let mut distinct = BTreeSet::new();
    for tok in window {
        distinct.insert(tok.as_str());
        if distinct.len() >= 3 {
            return true;
        }
    }
    false
}

fn build_anyps5_shingles(anyps5_core: &Path, public_allow: &BTreeSet<&str>) -> BTreeSet<u64> {
    let mut files = Vec::new();
    collect_anyps5_source_files(anyps5_core, &mut files);
    let mut shingles = BTreeSet::new();
    for file in files {
        let Ok(text) = std::fs::read_to_string(&file) else {
            continue;
        };
        let tokens = extract_ident_tokens(&text, public_allow);
        if tokens.len() < SHINGLE_LEN {
            continue;
        }
        for window in tokens.windows(SHINGLE_LEN) {
            if is_informative_shingle(window) {
                shingles.insert(fnv1a_shingle(window));
            }
        }
    }
    shingles
}

fn fnv1a_shingle(window: &[String]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for tok in window {
        for &b in tok.as_bytes() {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
        hash ^= 0xff;
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

fn check_root_files(root: &Path, errors: &mut Vec<String>) {
    for required in ["LICENSE-MIT", "LICENSE-APACHE", "THIRD_PARTY_NOTICES.md"] {
        let path = root.join(required);
        match std::fs::read_to_string(&path) {
            Ok(content) if !content.trim().is_empty() => {}
            Ok(_) => errors.push(format!("notices: {required} is empty")),
            Err(e) => errors.push(format!("notices: missing {required} ({e})")),
        }
    }

    let notices_path = root.join("THIRD_PARTY_NOTICES.md");
    if let Ok(notices) = std::fs::read_to_string(&notices_path) {
        let lower = notices.to_ascii_lowercase();
        if !lower.contains("prime intellect") || !lower.contains("prime agent") {
            errors.push(
                "notices: THIRD_PARTY_NOTICES.md must credit Prime Agent (Prime Intellect Ltd.)"
                    .to_string(),
            );
        }
        if !lower.contains("craft anything") || !lower.contains("artcraft") {
            errors.push(
                "notices: THIRD_PARTY_NOTICES.md must credit Craft Anything (ArtCraft Team)"
                    .to_string(),
            );
        }
        if !lower.contains("opencode") {
            errors.push(
                "notices: THIRD_PARTY_NOTICES.md must note behavioural adaptation from OpenCode"
                    .to_string(),
            );
        }
        if lower.contains("anyps5") {
            errors.push(
                "notices: THIRD_PARTY_NOTICES.md must NOT contain an AnyPS5 entry (GPL-2.0 code may never be copied)"
                    .to_string(),
            );
        }
    }
}

fn check_rust_source_file(
    root: &Path,
    file: &Path,
    text: &str,
    public_allow: &BTreeSet<&str>,
    anyps5_shingles: &BTreeSet<u64>,
    errors: &mut Vec<String>,
) {
    let rel = file
        .strip_prefix(root)
        .unwrap_or(file)
        .display()
        .to_string();

    for (line_idx, line) in text.lines().take(10).enumerate() {
        let trimmed = line.trim();
        let is_vendored_decl = trimmed
            .strip_prefix("//")
            .or_else(|| trimmed.strip_prefix("//!"))
            .is_some_and(|rest| {
                rest.trim_start()
                    .to_ascii_lowercase()
                    .starts_with("vendored")
            });
        if is_vendored_decl {
            let has_origin = trimmed.contains("Prime Agent")
                || trimmed.contains("Craft Anything")
                || trimmed.contains("crossterm");
            let has_licence = trimmed.contains("MIT") || trimmed.contains("Apache-2.0");
            if !has_origin || !has_licence {
                errors.push(format!(
                    "notices: {rel}:{}: vendored header must name origin and permissive licence (MIT / Apache-2.0)",
                    line_idx + 1
                ));
            }
        }
    }

    if file.starts_with(root.join("crates")) {
        for (line_idx, line) in text.lines().enumerate() {
            for &forbidden in FORBIDDEN_ANYPS5_TOKENS {
                if line
                    .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                    .any(|tok| tok.eq_ignore_ascii_case(forbidden))
                {
                    errors.push(format!(
                        "notices: {rel}:{}: contains forbidden AnyPS5 identifier `{forbidden}`",
                        line_idx + 1
                    ));
                }
            }
        }

        if !anyps5_shingles.is_empty() {
            let tokens = extract_ident_tokens(text, public_allow);
            if tokens.len() >= SHINGLE_LEN {
                let hits = tokens
                    .windows(SHINGLE_LEN)
                    .filter(|w| {
                        is_informative_shingle(w) && anyps5_shingles.contains(&fnv1a_shingle(w))
                    })
                    .count();
                if hits > MAX_SHINGLE_HITS_PER_FILE {
                    errors.push(format!(
                        "notices: {rel}: {hits} token-shingle overlaps with reference/anyps5 (max allowed: {MAX_SHINGLE_HITS_PER_FILE})"
                    ));
                }
            }
        }
    }
}

/// Checks root licences, `THIRD_PARTY_NOTICES.md`, vendored file headers, and `AnyPS5` clean-room separation.
///
/// # Errors
///
/// Returns human-readable error strings if any notice or clean-room rule is violated.
pub fn check_notices(root: &Path) -> Result<(), Vec<String>> {
    let mut errors = Vec::new();
    check_root_files(root, &mut errors);

    let public_allow: BTreeSet<&str> = PUBLIC_SPEC_TOKENS.iter().copied().collect();
    let anyps5_core = root.join("reference").join("anyps5").join("core");
    let anyps5_shingles = if anyps5_core.is_dir() {
        build_anyps5_shingles(&anyps5_core, &public_allow)
    } else {
        BTreeSet::new()
    };

    let mut rust_files = Vec::new();
    collect_rust_files(&root.join("crates"), &mut rust_files);
    collect_rust_files(&root.join("xtask"), &mut rust_files);
    rust_files.sort();

    for file in rust_files {
        let Ok(text) = std::fs::read_to_string(&file) else {
            continue;
        };
        check_rust_source_file(
            root,
            &file,
            &text,
            &public_allow,
            &anyps5_shingles,
            &mut errors,
        );
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

pub fn run(root: &Path) -> bool {
    match check_notices(root) {
        Ok(()) => {
            println!("notices: ok");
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

    fn seed_valid_notices_fixture(root: &Path) {
        fs::write(root.join("LICENSE-MIT"), "MIT License\n").unwrap();
        fs::write(root.join("LICENSE-APACHE"), "Apache License 2.0\n").unwrap();
        fs::write(
            root.join("THIRD_PARTY_NOTICES.md"),
            "# Third-Party Notices\n- Prime Agent (© 2025-2026 Prime Intellect Ltd., MIT)\n- Craft Anything (© ArtCraft Team, MIT OR Apache-2.0)\n- OpenCode (MIT, behavioural specification)\n",
        )
        .unwrap();
        let src = root.join("crates/resec-types/src");
        fs::create_dir_all(&src).unwrap();
        fs::write(
            src.join("lib.rs"),
            "// Vendored and adapted from Prime Agent, MIT.\npub fn ok() -> bool { true }\n",
        )
        .unwrap();
    }

    #[test]
    fn valid_notices_fixture_passes() {
        let tmp = tempfile::tempdir().unwrap();
        seed_valid_notices_fixture(tmp.path());
        assert_eq!(check_notices(tmp.path()), Ok(()));
    }

    #[test]
    fn notices_fails_on_anyps5_entry_or_token_leak() {
        let tmp = tempfile::tempdir().unwrap();
        seed_valid_notices_fixture(tmp.path());
        fs::write(
            tmp.path().join("THIRD_PARTY_NOTICES.md"),
            "Prime Agent (Prime Intellect), Craft Anything (ArtCraft), OpenCode, and AnyPS5\n",
        )
        .unwrap();
        fs::write(
            tmp.path().join("crates/resec-types/src/lib.rs"),
            "// Vendored from Something without license\npub struct RelinkerPipeline;\n",
        )
        .unwrap();

        let errs =
            check_notices(tmp.path()).expect_err("must fail on AnyPS5 and header violations");
        assert!(
            errs.iter()
                .any(|e| e.contains("must NOT contain an AnyPS5 entry")),
            "{errs:?}"
        );
        assert!(
            errs.iter()
                .any(|e| e.contains("vendored header must name origin and permissive licence")),
            "{errs:?}"
        );
        assert!(
            errs.iter()
                .any(|e| e.contains("contains forbidden AnyPS5 identifier `RelinkerPipeline`")),
            "{errs:?}"
        );
    }

    #[test]
    fn notices_fails_on_anyps5_shingle_overlap() {
        let tmp = tempfile::tempdir().unwrap();
        seed_valid_notices_fixture(tmp.path());

        let anyps5_dir = tmp.path().join("reference/anyps5/core/relinker");
        fs::create_dir_all(&anyps5_dir).unwrap();
        let sample = "void dispatch_guest_reloc_table(uint64_t alpha_sym, uint64_t beta_sym, uint64_t gamma_sym, uint64_t delta_sym, uint64_t epsilon_sym, uint64_t zeta_sym, uint64_t eta_sym, uint64_t theta_sym, uint64_t iota_sym, uint64_t kappa_sym, uint64_t lambda_sym) {}";
        fs::write(anyps5_dir.join("pipeline.cpp"), sample).unwrap();

        fs::write(
            tmp.path().join("crates/resec-types/src/lib.rs"),
            "pub fn dispatch_guest_reloc_table(alpha_sym: u64, beta_sym: u64, gamma_sym: u64, delta_sym: u64, epsilon_sym: u64, zeta_sym: u64, eta_sym: u64, theta_sym: u64, iota_sym: u64, kappa_sym: u64, lambda_sym: u64) {}\n",
        )
        .unwrap();

        let errs = check_notices(tmp.path()).expect_err("must fail on shingle overlap");
        assert!(
            errs.iter()
                .any(|e| e.contains("token-shingle overlaps with reference/anyps5")),
            "{errs:?}"
        );
    }
}
