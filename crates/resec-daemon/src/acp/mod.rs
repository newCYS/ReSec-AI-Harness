//! ACP stdio mode served over a daemon session; see `daemon.rs`.

mod config_options;
pub mod daemon;
mod jsonrpc;
mod mcp;
mod meta;
mod producer;
mod types;
mod wire_config;
mod wire_events;

use std::path::{Path, PathBuf};

use serde_json::{json, Value};

fn internal_error(id: &Value, details: &str) -> Value {
    jsonrpc::error_response(
        id,
        jsonrpc::INTERNAL_ERROR,
        "Internal error",
        Some(&json!({ "details": details })),
    )
}

/// Two paths are the same cwd when their canonical forms match, or when they
/// are the same directory on disk (dev/inode) — the bind-mount and
/// case-normalized-FS cases a lexical comparison misses.
fn same_cwd(requested: &Path, actual: &Path) -> bool {
    let canonical = |path: &Path| -> PathBuf {
        crate::lease::strip_windows_verbatim_prefix(
            std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf()),
        )
    };
    let requested = canonical(requested);
    let actual = canonical(actual);
    if requested == actual {
        return true;
    }
    #[cfg(windows)]
    {
        let normalize_win = |path: &Path| -> String {
            path.to_string_lossy()
                .replace('/', "\\")
                .to_ascii_lowercase()
        };
        if normalize_win(&requested) == normalize_win(&actual) {
            return true;
        }
    }
    #[cfg(unix)]
    {
        let identity = |path: &Path| -> Option<(u64, u64)> {
            use std::os::unix::fs::MetadataExt;
            let metadata = std::fs::metadata(path).ok()?;
            if metadata.dev() == 0 || metadata.ino() == 0 {
                return None;
            }
            Some((metadata.dev(), metadata.ino()))
        };
        if let (Some(left), Some(right)) = (identity(&requested), identity(&actual)) {
            return left == right;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_cwd_matches_identical_and_rejects_distinct_dirs() {
        let dir_a = tempfile::tempdir().expect("temp dir a");
        let dir_b = tempfile::tempdir().expect("temp dir b");
        assert!(same_cwd(dir_a.path(), dir_a.path()));
        assert!(same_cwd(&dir_a.path().join("."), dir_a.path()));
        assert!(!same_cwd(dir_a.path(), dir_b.path()));
    }

    #[cfg(windows)]
    #[test]
    fn same_cwd_normalizes_windows_verbatim_case_and_separators() {
        let dir = tempfile::tempdir().expect("temp dir");
        let raw = dir.path().to_string_lossy().to_string();
        let verbatim = PathBuf::from(format!(r"\\?\{raw}"));
        let forward_lower = PathBuf::from(raw.replace('\\', "/").to_ascii_lowercase());
        assert!(same_cwd(&verbatim, dir.path()));
        assert!(same_cwd(&forward_lower, dir.path()));

        let missing_a = Path::new(r"\\?\C:\ReSec-Missing\Sub/Dir");
        let missing_b = Path::new(r"c:/resec-missing/sub\dir");
        assert!(same_cwd(missing_a, missing_b));
        assert!(!same_cwd(missing_a, Path::new(r"c:\resec-missing\other")));
    }
}
