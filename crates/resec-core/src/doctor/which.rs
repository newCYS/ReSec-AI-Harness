//! Internal binary lookup on `PATH` (with `PATHEXT` on Windows).
//! Adapted from Craft Anything (`reference/craft-anything/crates/platform/src/which.rs`).

use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// Find the first match for `name` on `PATH`, or `name` itself when it is already an executable path.
#[must_use]
pub fn which(name: &str) -> Option<PathBuf> {
    which_in(name, std::env::var_os("PATH"))
}

/// Find `name` on an explicit search path.
#[must_use]
pub fn which_in(name: &str, path: Option<OsString>) -> Option<PathBuf> {
    if name.is_empty() {
        return None;
    }
    let as_path = Path::new(name);
    if as_path.components().count() > 1 || as_path.is_absolute() {
        for candidate in candidates(as_path) {
            if is_executable(&candidate) {
                return Some(candidate);
            }
        }
        return None;
    }
    let path = path?;
    for dir in std::env::split_paths(&path) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        for candidate in candidates(&dir.join(name)) {
            if is_executable(&candidate) {
                return Some(candidate);
            }
        }
    }
    None
}

#[cfg(windows)]
fn candidates(base: &Path) -> Vec<PathBuf> {
    let mut v = Vec::new();
    if base.extension().is_none() {
        let exts = std::env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".into());
        for e in exts.split(';').filter(|e| !e.is_empty()) {
            let mut s = base.as_os_str().to_os_string();
            s.push(e.to_ascii_lowercase());
            v.push(PathBuf::from(s));
        }
    }
    v.push(base.to_path_buf());
    v
}

#[cfg(not(windows))]
fn candidates(base: &Path) -> Vec<PathBuf> {
    vec![base.to_path_buf()]
}

#[cfg(unix)]
fn is_executable(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn is_executable(p: &Path) -> bool {
    p.is_file()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_which_nonexistent_returns_none() {
        assert!(which("definitely-not-an-installed-tool-xyz123").is_none());
        assert!(which("").is_none());
    }

    #[test]
    fn test_which_in_empty_path() {
        assert!(which_in("python", None).is_none());
    }
}
