//! Doctor diagnostic subsystem: checks platform, Python/uv runtime presence,
//! terminal capabilities, and configuration paths.

pub mod which;

use serde::{Deserialize, Serialize};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Platform information reported by `resec doctor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformInfo {
    pub os: String,
    pub arch: String,
    pub pointer_width: usize,
    pub family: String,
}

impl PlatformInfo {
    #[must_use]
    pub fn current() -> Self {
        Self {
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            pointer_width: std::mem::size_of::<usize>() * 8,
            family: std::env::consts::FAMILY.to_string(),
        }
    }
}

/// A probed binary (e.g. `python` or `uv`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CommandProbe {
    pub name: String,
    pub found: bool,
    pub path: Option<PathBuf>,
    pub version: Option<String>,
}

/// Probed Python & uv runtime environment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PythonEnvironment {
    pub python: CommandProbe,
    pub uv: CommandProbe,
    pub kernel_venv: Option<PathBuf>,
    pub kernel_venv_exists: bool,
}

/// Terminal capabilities for interactive TUI rendering.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalCapabilities {
    pub is_terminal: bool,
    pub term: Option<String>,
    pub term_program: Option<String>,
    pub color_support: bool,
    pub unicode_support: bool,
}

/// Configuration and state directory paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigPaths {
    pub home_dir: Option<PathBuf>,
    pub agent_dir: Option<PathBuf>,
    pub agent_dir_exists: bool,
    pub sessions_dir: Option<PathBuf>,
    pub sessions_dir_exists: bool,
    pub daemon_socket: Option<PathBuf>,
}

/// The overall diagnostic report produced by `resec doctor`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DoctorReport {
    pub platform: PlatformInfo,
    pub python_env: PythonEnvironment,
    pub terminal: TerminalCapabilities,
    pub paths: ConfigPaths,
}

impl DoctorReport {
    /// Collect the complete diagnostic report.
    #[must_use]
    pub fn generate(custom_agent_dir: Option<&Path>) -> Self {
        let platform = PlatformInfo::current();
        let paths = probe_config_paths(custom_agent_dir);
        let python_env = probe_python_environment(paths.agent_dir.as_deref());
        let terminal = probe_terminal_capabilities();

        Self {
            platform,
            python_env,
            terminal,
            paths,
        }
    }

    /// Format the diagnostic report as human-readable text.
    #[must_use]
    pub fn format_text(&self) -> String {
        use std::fmt::Write as _;
        let mut out = String::new();

        let _ = writeln!(out, "Platform:");
        let _ = writeln!(
            out,
            "  OS:             {} ({}, {}-bit)",
            self.platform.os, self.platform.arch, self.platform.pointer_width
        );
        let _ = writeln!(out, "  Family:         {}\n", self.platform.family);

        let _ = writeln!(out, "Python & uv Runtime:");
        let _ = writeln!(
            out,
            "  Python:         {}",
            format_probe(&self.python_env.python)
        );
        let _ = writeln!(
            out,
            "  uv:             {}",
            format_probe(&self.python_env.uv)
        );
        let _ = writeln!(
            out,
            "  Kernel venv:    {} ({})\n",
            self.python_env
                .kernel_venv
                .as_ref()
                .map_or("None", |p| p.to_str().unwrap_or("<path>")),
            if self.python_env.kernel_venv_exists {
                "present"
            } else {
                "not found"
            }
        );

        let _ = writeln!(out, "Terminal Capabilities:");
        let _ = writeln!(
            out,
            "  Interactive:    {}",
            if self.terminal.is_terminal {
                "yes"
            } else {
                "no"
            }
        );
        if let Some(term) = &self.terminal.term {
            let _ = writeln!(out, "  TERM:           {term}");
        }
        if let Some(program) = &self.terminal.term_program {
            let _ = writeln!(out, "  Terminal app:   {program}");
        }
        let _ = writeln!(
            out,
            "  Color support:  {}",
            if self.terminal.color_support {
                "yes"
            } else {
                "no"
            }
        );
        let _ = writeln!(
            out,
            "  Unicode:        {}\n",
            if self.terminal.unicode_support {
                "yes"
            } else {
                "no"
            }
        );

        let _ = writeln!(out, "Config Paths:");
        let _ = writeln!(
            out,
            "  Home dir:       {}",
            self.paths
                .home_dir
                .as_ref()
                .map_or("None", |p| p.to_str().unwrap_or("<path>"))
        );
        let _ = writeln!(
            out,
            "  Agent dir:      {} ({})",
            self.paths
                .agent_dir
                .as_ref()
                .map_or("None", |p| p.to_str().unwrap_or("<path>")),
            if self.paths.agent_dir_exists {
                "exists"
            } else {
                "missing"
            }
        );
        let _ = writeln!(
            out,
            "  Sessions dir:   {} ({})",
            self.paths
                .sessions_dir
                .as_ref()
                .map_or("None", |p| p.to_str().unwrap_or("<path>")),
            if self.paths.sessions_dir_exists {
                "exists"
            } else {
                "missing"
            }
        );
        if let Some(socket) = &self.paths.daemon_socket {
            let _ = writeln!(out, "  Daemon socket:  {}", socket.display());
        }

        out
    }
}

fn format_probe(probe: &CommandProbe) -> String {
    if !probe.found {
        return "not found".to_string();
    }
    let ver = probe.version.as_deref().unwrap_or("unknown version");
    let path_str = probe
        .path
        .as_ref()
        .map_or(String::new(), |p| format!(" at {}", p.display()));
    format!("{ver}{path_str}")
}

fn probe_command(names: &[&str]) -> CommandProbe {
    for name in names {
        if let Some(path) = which::which(name) {
            let version = run_version_probe(&path);
            return CommandProbe {
                name: (*name).to_string(),
                found: true,
                path: Some(path),
                version,
            };
        }
    }
    CommandProbe {
        name: names.first().copied().unwrap_or("unknown").to_string(),
        found: false,
        path: None,
        version: None,
    }
}

fn run_version_probe(exe: &Path) -> Option<String> {
    let output = Command::new(exe)
        .arg("--version")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .output()
        .ok()?;

    if !output.status.success() {
        return None;
    }

    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if !stdout.is_empty() {
        return Some(stdout);
    }
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if !stderr.is_empty() {
        return Some(stderr);
    }
    None
}

fn probe_python_environment(agent_dir: Option<&Path>) -> PythonEnvironment {
    let python = probe_command(&["python3", "python"]);
    let uv = probe_command(&["uv"]);

    let kernel_venv = agent_dir.map(|dir| dir.join("kernel-venv"));
    let kernel_venv_exists = kernel_venv.as_ref().is_some_and(|venv| {
        venv.join("bin").join("python").is_file()
            || venv.join("Scripts").join("python.exe").is_file()
    });

    PythonEnvironment {
        python,
        uv,
        kernel_venv,
        kernel_venv_exists,
    }
}

fn probe_terminal_capabilities() -> TerminalCapabilities {
    let stdout_term = std::io::stdout().is_terminal();
    let stdin_term = std::io::stdin().is_terminal();
    let is_terminal = stdout_term && stdin_term;

    let term = std::env::var("TERM").ok().filter(|s| !s.is_empty());
    let term_program = std::env::var("TERM_PROGRAM")
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            std::env::var("WT_SESSION")
                .ok()
                .map(|_| "Windows Terminal".to_string())
        });

    let no_color = std::env::var_os("NO_COLOR").is_some();
    let color_support = if no_color {
        false
    } else if std::env::var_os("COLORTERM").is_some() {
        true
    } else if let Some(t) = &term {
        t.contains("color") || t.contains("256") || t.contains("xterm") || t.contains("screen")
    } else {
        cfg!(windows)
    };

    let unicode_support = if cfg!(windows) {
        true
    } else if let Ok(lang) = std::env::var("LANG") {
        lang.to_ascii_lowercase().contains("utf-8") || lang.to_ascii_lowercase().contains("utf8")
    } else {
        true
    };

    TerminalCapabilities {
        is_terminal,
        term,
        term_program,
        color_support,
        unicode_support,
    }
}

fn probe_config_paths(custom_agent_dir: Option<&Path>) -> ConfigPaths {
    let home_dir = resec_types::platform::home_dir();
    let agent_dir = custom_agent_dir
        .map(Path::to_path_buf)
        .or_else(resec_types::platform::agent_dir);
    let agent_dir_exists = agent_dir.as_ref().is_some_and(|p| p.is_dir());

    let sessions_dir = if let Some(env_sessions) =
        std::env::var_os("RESEC_SESSION_DIR").filter(|s| !s.is_empty())
    {
        Some(PathBuf::from(env_sessions))
    } else {
        agent_dir.as_ref().map(|dir| dir.join("sessions"))
    };
    let sessions_dir_exists = sessions_dir.as_ref().is_some_and(|p| p.is_dir());

    let daemon_socket = std::env::var_os("RESEC_DAEMON_SOCKET")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            home_dir.as_ref().map(|home| {
                if cfg!(windows) {
                    PathBuf::from(r"\\.\pipe\resec-daemon")
                } else {
                    home.join(".resec").join("daemon.sock")
                }
            })
        });

    ConfigPaths {
        home_dir,
        agent_dir,
        agent_dir_exists,
        sessions_dir,
        sessions_dir_exists,
        daemon_socket,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_platform_info() {
        let info = PlatformInfo::current();
        assert!(!info.os.is_empty());
        assert!(!info.arch.is_empty());
        assert!(info.pointer_width == 32 || info.pointer_width == 64);
    }

    #[test]
    fn test_doctor_report_generation_and_format() {
        let temp = tempfile::tempdir().expect("tempdir");
        let report = DoctorReport::generate(Some(temp.path()));
        assert_eq!(report.platform.os, std::env::consts::OS);
        assert_eq!(report.paths.agent_dir, Some(temp.path().to_path_buf()));
        assert!(report.paths.agent_dir_exists);

        let text = report.format_text();
        assert!(text.contains("Platform:"));
        assert!(text.contains("Python & uv Runtime:"));
        assert!(text.contains("Terminal Capabilities:"));
        assert!(text.contains("Config Paths:"));
    }
}
