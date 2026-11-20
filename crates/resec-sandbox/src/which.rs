//! Executable discovery on `PATH` (with `PATHEXT` on Windows). No subprocess is run.
//!
//! Adapted from Craft Anything (`crates/platform/src/which.rs`), MIT OR Apache-2.0.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// The first match for `name` on `PATH`, or `name` itself when it is already a path to a file.
#[must_use]
pub fn which(name: &str) -> Option<PathBuf> {
    which_all(name).into_iter().next()
}

/// Every match for `name` on [`search_path`], in order (useful to spot duplicate installs).
#[must_use]
pub fn which_all(name: &str) -> Vec<PathBuf> {
    which_in(name, search_path())
}

#[cfg(unix)]
const USUAL_HOME_DIRS: &[&str] = &[
    ".local/bin",
    ".claude/local",
    ".npm-global/bin",
    ".bun/bin",
    ".volta/bin",
    ".cargo/bin",
    ".opencode/bin",
    ".resec/bin",
    "bin",
];

#[cfg(unix)]
const USUAL_DIRS: &[&str] = &["/opt/homebrew/bin", "/usr/local/bin"];

#[cfg(windows)]
const USUAL_HOME_DIRS: &[&str] = &[
    r".local\bin",
    r"AppData\Roaming\npm",
    r"AppData\Local\Microsoft\WinGet\Links",
    r".bun\bin",
    r".cargo\bin",
    r".resec\bin",
    r"AppData\Local\hermes\bin",
];

#[cfg(not(any(unix, windows)))]
const USUAL_HOME_DIRS: &[&str] = &[];

#[cfg(windows)]
const USUAL_DIRS: &[&str] = &[r"C:\Program Files\WinGet\Links"];

#[cfg(not(any(unix, windows)))]
const USUAL_DIRS: &[&str] = &[];

const HOME_VAR: &str = if cfg!(windows) { "USERPROFILE" } else { "HOME" };

/// `PATH` plus the usual folders for command-line programs, after it so the user's own order
/// wins. An app opened without a full login shell gets the system's short `PATH` and would
/// miss CLI tools installed in `~/.local/bin`; on Windows an installer may not have added its
/// folder to `PATH` yet.
#[must_use]
pub fn search_path() -> Option<OsString> {
    let local_data = cfg!(windows)
        .then(|| std::env::var_os("LOCALAPPDATA"))
        .flatten()
        .map(PathBuf::from);
    let home = std::env::var_os(HOME_VAR).map(PathBuf::from);
    with_usual_dirs(std::env::var_os("PATH"), home.as_deref(), local_data)
}

/// How to start `program`, and the arguments that go before the caller's. On Windows only `.exe`
/// files start by bare name, and npm installs tools as `.cmd` shims: an npm shim's script is
/// run by its interpreter directly (avoiding the 8191-character `cmd.exe` command line cap),
/// and any other batch file by its full path.
#[cfg(windows)]
#[must_use]
pub(crate) fn launch_target(program: &std::ffi::OsStr) -> (OsString, Vec<OsString>) {
    let Some(found) = which_in(&program.to_string_lossy(), search_path())
        .into_iter()
        .next()
    else {
        return (program.to_owned(), Vec::new());
    };

    if !found
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("cmd") || e.eq_ignore_ascii_case("bat"))
    {
        return (found.into_os_string(), Vec::new());
    }

    let dir = found.parent().map(Path::to_path_buf).unwrap_or_default();
    let shim = std::fs::metadata(&found)
        .ok()
        .filter(|m| m.len() <= 64 * 1024)
        .and_then(|_| std::fs::read_to_string(&found).ok())
        .and_then(|text| parse_npm_shim(&text));

    match shim {
        Some((None, target)) if is_executable(&dir.join(&target)) => {
            (dir.join(target).into_os_string(), Vec::new())
        }
        Some((Some(interpreter), target)) if dir.join(&target).is_file() => {
            let local = dir.join(format!("{interpreter}.exe"));
            let resolved = if local.is_file() {
                Some(local)
            } else {
                which_in(&interpreter, search_path()).into_iter().next()
            };
            match resolved {
                Some(i) => (i.into_os_string(), vec![dir.join(target).into_os_string()]),
                None => (found.into_os_string(), Vec::new()),
            }
        }
        _ => (found.into_os_string(), Vec::new()),
    }
}

#[cfg(not(windows))]
#[must_use]
pub(crate) fn launch_target(program: &std::ffi::OsStr) -> (OsString, Vec<OsString>) {
    (program.to_owned(), Vec::new())
}

/// What an npm (or pnpm) `.cmd` shim runs: its interpreter (`node`; none when target is `.exe`)
/// and the target, relative to the shim's folder.
#[cfg(any(windows, test))]
fn parse_npm_shim(text: &str) -> Option<(Option<String>, String)> {
    let run = text.lines().find(|l| l.contains("%*"))?;
    let quoted: Vec<&str> = run.split('"').skip(1).step_by(2).collect();
    let target = quoted.iter().rev().find_map(|q| {
        q.strip_prefix(r"%dp0%\")
            .or_else(|| q.strip_prefix(r"%~dp0\"))
    })?;
    if target.to_ascii_lowercase().ends_with(".exe") {
        return Some((None, target.to_string()));
    }
    let interpreter = if quoted.contains(&"%_prog%") {
        text.lines()
            .filter_map(|l| l.trim().strip_prefix("SET \"_prog=")?.strip_suffix('"'))
            .find(|p| !p.contains('%'))?
    } else {
        quoted
            .iter()
            .any(|q| q.to_ascii_lowercase().ends_with(r"\node.exe"))
            .then_some("node")?
    };
    Some((Some(interpreter.to_string()), target.to_string()))
}

#[cfg(unix)]
fn nvm_bins(home: &Path) -> Vec<PathBuf> {
    let Ok(versions) = std::fs::read_dir(home.join(".nvm/versions/node")) else {
        return Vec::new();
    };
    let mut found: Vec<(Vec<u64>, PathBuf)> = versions
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let version = name
                .trim_start_matches('v')
                .split('.')
                .map(|n| n.parse().unwrap_or(0))
                .collect();
            Some((version, e.path().join("bin")))
        })
        .collect();
    found.sort_by(|a, b| b.0.cmp(&a.0));
    found.into_iter().map(|(_, bin)| bin).take(8).collect()
}

#[cfg(not(unix))]
fn nvm_bins(_home: &Path) -> Vec<PathBuf> {
    Vec::new()
}

fn npm_global_bin(home: &Path) -> Option<PathBuf> {
    let set = ["NPM_CONFIG_PREFIX", "npm_config_prefix"]
        .iter()
        .find_map(std::env::var_os)
        .filter(|v| !v.is_empty());
    let prefix = set.map(PathBuf::from).or_else(|| npmrc_prefix(home))?;
    Some(if cfg!(windows) {
        prefix
    } else {
        prefix.join("bin")
    })
}

fn npmrc_prefix(home: &Path) -> Option<PathBuf> {
    let file = home.join(".npmrc");
    let text = std::fs::metadata(&file)
        .ok()
        .filter(|m| m.len() <= 64 * 1024)
        .and_then(|_| std::fs::read_to_string(&file).ok())?;
    let value = text
        .lines()
        .rev()
        .filter_map(|l| l.split_once('='))
        .find(|(k, _)| k.trim() == "prefix")?
        .1
        .trim()
        .trim_matches('"');
    if value.is_empty() {
        return None;
    }
    Some(
        match value
            .strip_prefix("~/")
            .or_else(|| value.strip_prefix("~\\"))
        {
            Some(rest) => home.join(rest),
            None => PathBuf::from(value),
        },
    )
}

fn with_usual_dirs(
    path: Option<OsString>,
    home: Option<&Path>,
    local_data: Option<PathBuf>,
) -> Option<OsString> {
    let mut dirs: Vec<PathBuf> = path
        .as_ref()
        .map(|p| std::env::split_paths(p).collect())
        .unwrap_or_default();
    let before = dirs.len();
    let in_home = home.iter().flat_map(|h| {
        USUAL_HOME_DIRS
            .iter()
            .map(move |d| h.join(d))
            .chain(nvm_bins(h))
            .chain(npm_global_bin(h))
    });

    let local_data = local_data
        .filter(|p| !p.as_os_str().is_empty())
        .or_else(|| {
            home.as_ref()
                .filter(|_| cfg!(windows))
                .map(|h| h.join("AppData").join("Local"))
        });
    let extra_tools = local_data
        .into_iter()
        .flat_map(|p| [p.join("resec").join("bin"), p.join("hermes").join("bin")]);

    for d in in_home
        .chain(extra_tools)
        .chain(USUAL_DIRS.iter().map(PathBuf::from))
    {
        if !dirs.contains(&d) {
            dirs.push(d);
        }
    }
    if dirs.len() == before {
        return path;
    }
    std::env::join_paths(&dirs).ok().or(path)
}

/// Like [`which_all`] with an explicit search path.
#[must_use]
pub fn which_in(name: &str, path: Option<OsString>) -> Vec<PathBuf> {
    let mut out = Vec::new();
    if name.is_empty() {
        return out;
    }
    let as_path = Path::new(name);
    if as_path.components().count() > 1 || as_path.is_absolute() {
        for c in candidates(as_path) {
            if is_executable(&c) {
                out.push(c);
                break;
            }
        }
        return out;
    }
    let Some(path) = path else { return out };
    for dir in std::env::split_paths(&path) {
        if dir.as_os_str().is_empty() {
            continue;
        }
        for c in candidates(&dir.join(name)) {
            if is_executable(&c) && !out.contains(&c) {
                out.push(c);
                break;
            }
        }
    }
    out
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
    fn finds_existing_or_misses_nonsense() {
        assert!(which("definitely-not-a-program-xyz-123456").is_none());
        assert!(which("").is_none());
    }

    #[cfg(windows)]
    #[test]
    fn candidates_include_pathext() {
        let c = candidates(Path::new("cmd"));
        assert!(c.iter().any(|p| p.ends_with("cmd.exe")));
    }
}
