//! Cross-platform shell selection, dialect classification, and argv builders.
//!
//! Behaviour spec: `OpenCode` (`packages/core/src/shell/select.ts`).
//! Uses `resec_sandbox::which` for executable lookup; never spawns subprocesses.

use std::path::{Path, PathBuf};

pub use resec_perm::shell_resources::{dialect_of, is_powershell, shell_name, ShellDialect};

/// Resolution mode matching `OpenCode` `ShellSelect.ResolveInput`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ResolvePriority {
    /// Honour any user-configured shell path if executable.
    Config,
    /// Prefer interactive/AI-compatible shells (excludes `fish` and `nu`).
    #[default]
    Compat,
}

/// Return `true` when `file` is excluded by `ResolvePriority::Compat`.
#[must_use]
pub fn is_compatible(file: &str) -> bool {
    !matches!(shell_name(file).as_str(), "fish" | "nu")
}

/// Build non-interactive execution flags for `shell` to run `command`.
#[must_use]
pub fn shell_args(shell: &str, command: &str) -> Vec<String> {
    let name = shell_name(shell);
    if name == "cmd" {
        return vec!["/c".to_string(), command.to_string()];
    }
    if matches!(name.as_str(), "pwsh" | "powershell") {
        return vec![
            "-NoLogo".to_string(),
            "-NoProfile".to_string(),
            "-NonInteractive".to_string(),
            "-Command".to_string(),
            command.to_string(),
        ];
    }
    if name == "zsh" {
        // zsh aborts the whole command line on an unmatched glob unless +o nomatch is set.
        return vec![
            "+o".to_string(),
            "nomatch".to_string(),
            "-c".to_string(),
            command.to_string(),
        ];
    }
    vec!["-c".to_string(), command.to_string()]
}

/// Resolve the shell executable path for the current host.
#[must_use]
pub fn resolve_shell(configured: Option<&str>, priority: ResolvePriority) -> String {
    let compat_only = priority == ResolvePriority::Compat;
    if let Some(candidate) = configured.filter(|s| !s.trim().is_empty()) {
        if let Some(resolved) = resolve_candidate(candidate, compat_only) {
            return resolved;
        }
    }

    for key in ["RESEC_SHELL", "SHELL"] {
        if let Ok(env_shell) = std::env::var(key) {
            if let Some(resolved) = resolve_candidate(&env_shell, compat_only) {
                return resolved;
            }
        }
    }

    platform_fallback()
}

fn resolve_candidate(raw: &str, compat_only: bool) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if compat_only && !is_compatible(trimmed) {
        return None;
    }
    let path = Path::new(trimmed);
    if path.components().count() > 1 || path.is_absolute() {
        if cfg!(windows) && trimmed.starts_with('/') && shell_name(trimmed) == "bash" {
            if let Some(gb) = find_git_bash() {
                return Some(gb);
            }
        }
        if path.is_file() {
            return Some(trimmed.to_string());
        }
        return None;
    }
    if cfg!(windows) && shell_name(trimmed) == "bash" {
        if let Some(gb) = find_git_bash() {
            return Some(gb);
        }
    }
    resec_sandbox::which::which(trimmed).map(|p| p.to_string_lossy().into_owned())
}

#[cfg(windows)]
fn find_git_bash() -> Option<String> {
    if let Some(git) = resec_sandbox::which::which("git") {
        // Typical Git for Windows layout: <root>/cmd/git.exe -> <root>/bin/bash.exe.
        if let Some(root) = git.parent().and_then(Path::parent) {
            let candidate = root.join("bin").join("bash.exe");
            if candidate.is_file() {
                return Some(candidate.to_string_lossy().into_owned());
            }
        }
    }
    for env_key in ["ProgramFiles", "ProgramFiles(x86)"] {
        if let Ok(base) = std::env::var(env_key) {
            let candidate = PathBuf::from(base).join("Git").join("bin").join("bash.exe");
            if candidate.is_file() {
                return Some(candidate.to_string_lossy().into_owned());
            }
        }
    }
    None
}

#[cfg(not(windows))]
fn find_git_bash() -> Option<String> {
    let _ = PathBuf::new();
    None
}

#[cfg(windows)]
fn platform_fallback() -> String {
    if let Some(pwsh) = resec_sandbox::which::which("pwsh") {
        return pwsh.to_string_lossy().into_owned();
    }
    if let Some(ps) = resec_sandbox::which::which("powershell") {
        return ps.to_string_lossy().into_owned();
    }
    if let Some(gb) = find_git_bash() {
        return gb;
    }
    std::env::var("COMSPEC")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "cmd.exe".to_string())
}

#[cfg(not(windows))]
fn platform_fallback() -> String {
    if cfg!(target_os = "macos") && Path::new("/bin/zsh").is_file() {
        return "/bin/zsh".to_string();
    }
    if Path::new("/bin/bash").is_file() {
        return "/bin/bash".to_string();
    }
    if let Some(bash) = resec_sandbox::which::which("bash") {
        return bash.to_string_lossy().into_owned();
    }
    "/bin/sh".to_string()
}

/// Human-friendly OS name used in the `shell` tool description.
#[must_use]
pub fn host_os_label() -> &'static str {
    if cfg!(target_os = "macos") {
        "macOS"
    } else if cfg!(windows) {
        "Windows"
    } else if cfg!(target_os = "linux") {
        "Linux"
    } else {
        std::env::consts::OS
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_shell_names_and_dialects() {
        assert_eq!(shell_name("/bin/bash"), "bash");
        assert_eq!(shell_name("/usr/local/bin/zsh"), "zsh");
        assert_eq!(
            shell_name(r"C:\Program Files\PowerShell\7\pwsh.exe"),
            "pwsh"
        );
        assert_eq!(
            shell_name(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"),
            "powershell"
        );
        assert_eq!(shell_name(r"C:\Windows\System32\cmd.exe"), "cmd");

        assert!(is_powershell("pwsh"));
        assert!(is_powershell(r"C:\Program Files\PowerShell\7\pwsh.exe"));
        assert!(!is_powershell("/bin/bash"));

        assert_eq!(dialect_of("pwsh.exe"), ShellDialect::PowerShell);
        assert_eq!(dialect_of("/bin/zsh"), ShellDialect::Zsh);
        assert_eq!(dialect_of("/bin/bash"), ShellDialect::Bash);
        assert_eq!(dialect_of("/bin/sh"), ShellDialect::Posix);
        assert_eq!(dialect_of("cmd.exe"), ShellDialect::Cmd);

        assert!(!is_compatible("/usr/bin/fish"));
        assert!(!is_compatible("nu.exe"));
        assert!(is_compatible("/bin/bash"));
    }

    #[test]
    fn builds_dialect_specific_args() {
        assert_eq!(shell_args("cmd.exe", "dir"), vec!["/c", "dir"]);
        assert_eq!(
            shell_args("pwsh", "Write-Host hi"),
            vec![
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Write-Host hi"
            ]
        );
        assert_eq!(
            shell_args("/bin/zsh", "echo *.rs"),
            vec!["+o", "nomatch", "-c", "echo *.rs"]
        );
        assert_eq!(shell_args("/bin/bash", "ls"), vec!["-c", "ls"]);
    }

    #[test]
    fn resolve_shell_returns_nonempty_path() {
        let compat = resolve_shell(None, ResolvePriority::Compat);
        assert!(!compat.is_empty());
        assert!(is_compatible(&compat));

        let fish_compat = resolve_shell(Some("fish"), ResolvePriority::Compat);
        assert!(!shell_name(&fish_compat).eq("fish"));
    }
}
