//! Code formatter registry, availability detection, and sandboxed file formatting.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use resec_config::{FormatterConfig, FormatterEntryConfig};
use resec_perm::{real_path, really_inside};
use resec_sandbox::process::{Process, StdinMode};
use resec_sandbox::which::which;

const FORMAT_TIMEOUT: Duration = Duration::from_secs(15);
const FORMAT_STDOUT_CAP: usize = 256 * 1024;
const FORMAT_STDERR_CAP: usize = 256 * 1024;

const BLOCKED_ENV_VARS: [&str; 6] = [
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "IFS",
];

/// Failures raised while inspecting configuration or formatting a workspace file.
#[derive(Debug, thiserror::Error)]
pub enum FormatterError {
    #[error("path is outside workspace: {0}")]
    OutsideWorkspace(PathBuf),
    #[error("target file not found: {0}")]
    NotFound(PathBuf),
    #[error("invalid formatter input: {0}")]
    InvalidInput(String),
    #[error("formatter `{name}` failed (exit {code:?}): {detail}")]
    ExecutionFailed {
        name: String,
        code: Option<i32>,
        detail: String,
    },
    #[error("formatter I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Public availability and enablement snapshot for a registered formatter.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FormatterStatus {
    pub name: String,
    pub extensions: Vec<String>,
    pub enabled: bool,
    pub available: bool,
    pub custom: bool,
}

/// Outcome returned by [`FormatterRegistry::format_file`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FormatOutcome {
    pub formatted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub formatter: Option<String>,
    pub changed: bool,
    pub duration_ms: u64,
}

#[derive(Debug, Clone)]
struct FormatterSpec {
    name: String,
    command: Vec<String>,
    extensions: Vec<String>,
    environment: BTreeMap<String, String>,
    enabled: bool,
    custom: bool,
    priority: usize,
}

struct BuiltinDef {
    name: &'static str,
    extensions: &'static [&'static str],
    command: &'static [&'static str],
}

const BUILTINS: [BuiltinDef; 10] = [
    BuiltinDef {
        name: "rustfmt",
        extensions: &[".rs"],
        command: &["rustfmt", "$FILE"],
    },
    BuiltinDef {
        name: "gofmt",
        extensions: &[".go"],
        command: &["gofmt", "-w", "$FILE"],
    },
    BuiltinDef {
        name: "ruff",
        extensions: &[".py", ".pyi"],
        command: &["ruff", "format", "$FILE"],
    },
    BuiltinDef {
        name: "black",
        extensions: &[".py", ".pyi"],
        command: &["black", "$FILE"],
    },
    BuiltinDef {
        name: "biome",
        extensions: &[
            ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".json", ".jsonc", ".css",
        ],
        command: &["biome", "format", "--write", "$FILE"],
    },
    BuiltinDef {
        name: "prettier",
        extensions: &[
            ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".json", ".jsonc", ".md", ".yaml",
            ".yml", ".css", ".scss", ".html",
        ],
        command: &["prettier", "--write", "$FILE"],
    },
    BuiltinDef {
        name: "clang-format",
        extensions: &[".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".hh"],
        command: &["clang-format", "-i", "$FILE"],
    },
    BuiltinDef {
        name: "shfmt",
        extensions: &[".sh", ".bash", ".zsh"],
        command: &["shfmt", "-w", "$FILE"],
    },
    BuiltinDef {
        name: "taplo",
        extensions: &[".toml"],
        command: &["taplo", "fmt", "$FILE"],
    },
    BuiltinDef {
        name: "zig",
        extensions: &[".zig", ".zon"],
        command: &["zig", "fmt", "$FILE"],
    },
];

/// Merged built-in and user-configured formatter registry bound to one workspace.
#[derive(Debug, Clone)]
pub struct FormatterRegistry {
    workspace_cwd: PathBuf,
    globally_disabled: bool,
    specs: Vec<FormatterSpec>,
}

impl FormatterRegistry {
    /// Build a registry from `workspace_cwd` and optional `resec.json` formatter config.
    #[must_use]
    pub fn from_config(workspace_cwd: PathBuf, cfg: Option<&FormatterConfig>) -> Self {
        let mut map: BTreeMap<String, FormatterSpec> = BTreeMap::new();
        let globally_disabled = matches!(cfg, Some(FormatterConfig::Enabled(false)));

        for (idx, builtin) in BUILTINS.iter().enumerate() {
            map.insert(
                builtin.name.to_string(),
                FormatterSpec {
                    name: builtin.name.to_string(),
                    command: builtin.command.iter().map(|s| (*s).to_string()).collect(),
                    extensions: normalize_extensions(builtin.extensions.iter().copied()),
                    environment: BTreeMap::new(),
                    enabled: !globally_disabled,
                    custom: false,
                    priority: 100 + idx,
                },
            );
        }

        if let Some(FormatterConfig::Formatters(entries)) = cfg {
            for (custom_idx, (name, entry)) in entries.iter().enumerate() {
                apply_override(&mut map, name, entry, custom_idx);
            }
        }

        let mut specs: Vec<FormatterSpec> = map.into_values().collect();
        specs.sort_by(|a, b| {
            a.priority
                .cmp(&b.priority)
                .then_with(|| a.name.cmp(&b.name))
        });

        Self {
            workspace_cwd,
            globally_disabled,
            specs,
        }
    }

    /// Report configured formatters alongside binary availability on `PATH` / workspace.
    #[must_use]
    pub fn status(&self) -> Vec<FormatterStatus> {
        let mut items: Vec<FormatterStatus> = self
            .specs
            .iter()
            .map(|spec| FormatterStatus {
                name: spec.name.clone(),
                extensions: spec.extensions.clone(),
                enabled: !self.globally_disabled && spec.enabled,
                available: self.is_available(spec),
                custom: spec.custom,
            })
            .collect();
        items.sort_by(|a, b| a.name.cmp(&b.name));
        items
    }

    /// Format a workspace file using the highest-priority enabled and available formatter matching its extension.
    ///
    /// # Errors
    ///
    /// Returns [`FormatterError`] if the file lies outside the workspace, does not exist,
    /// the configured formatter command is invalid, or the formatter process fails.
    pub async fn format_file(&self, raw_path: &Path) -> Result<FormatOutcome, FormatterError> {
        let started = Instant::now();
        let resolved = self.resolve_workspace_file(raw_path)?;

        if self.globally_disabled {
            return Ok(FormatOutcome {
                formatted: false,
                formatter: None,
                changed: false,
                duration_ms: elapsed_ms(started),
            });
        }

        let Some(ext) = resolved
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| format!(".{}", e.to_ascii_lowercase()))
        else {
            return Ok(FormatOutcome {
                formatted: false,
                formatter: None,
                changed: false,
                duration_ms: elapsed_ms(started),
            });
        };

        let Some(spec) = self.specs.iter().find(|spec| {
            spec.enabled
                && spec.extensions.iter().any(|item| item == &ext)
                && self.is_available(spec)
        }) else {
            return Ok(FormatOutcome {
                formatted: false,
                formatter: None,
                changed: false,
                duration_ms: elapsed_ms(started),
            });
        };

        validate_spec_for_run(spec)?;
        let (program, args) = build_command_argv(&spec.command, &resolved, &self.workspace_cwd)?;
        let env = spec.environment.clone();
        let cwd = self.workspace_cwd.clone();
        let formatter_name = spec.name.clone();
        let target_file = resolved.clone();

        let before = std::fs::read(&target_file)?;
        let output = tokio::task::spawn_blocking(move || {
            let mut proc_builder = Process::new(&program)
                .args(&args)
                .cwd(&cwd)
                .stdin(StdinMode::Closed)
                .timeout(FORMAT_TIMEOUT)
                .stdout_cap(FORMAT_STDOUT_CAP)
                .stderr_cap(FORMAT_STDERR_CAP)
                .label(format!("formatter:{formatter_name}"));
            for (k, v) in &env {
                proc_builder = proc_builder.env(k, v);
            }
            proc_builder.run()
        })
        .await
        .map_err(|err| FormatterError::ExecutionFailed {
            name: spec.name.clone(),
            code: None,
            detail: format!("formatter join error: {err}"),
        })?
        .map_err(|err| FormatterError::ExecutionFailed {
            name: spec.name.clone(),
            code: None,
            detail: err.to_string(),
        })?;

        if !output.success {
            let stderr = output.stderr_text();
            let detail = if stderr.trim().is_empty() {
                output.stdout_text().trim().to_string()
            } else {
                stderr.trim().to_string()
            };
            return Err(FormatterError::ExecutionFailed {
                name: spec.name.clone(),
                code: output.code,
                detail,
            });
        }

        let after = std::fs::read(&resolved)?;
        Ok(FormatOutcome {
            formatted: true,
            formatter: Some(spec.name.clone()),
            changed: before != after,
            duration_ms: elapsed_ms(started),
        })
    }

    fn resolve_workspace_file(&self, raw_path: &Path) -> Result<PathBuf, FormatterError> {
        if raw_path.as_os_str().is_empty() || raw_path.to_string_lossy().contains('\0') {
            return Err(FormatterError::InvalidInput(
                "file path cannot be empty or contain NUL bytes".to_string(),
            ));
        }
        let candidate = if raw_path.is_absolute() {
            raw_path.to_path_buf()
        } else {
            self.workspace_cwd.join(raw_path)
        };
        if !really_inside(&self.workspace_cwd, &candidate) {
            return Err(FormatterError::OutsideWorkspace(candidate));
        }
        let resolved = real_path(&candidate).unwrap_or(candidate);
        if !resolved.exists() {
            return Err(FormatterError::NotFound(resolved));
        }
        if !resolved.is_file() {
            return Err(FormatterError::InvalidInput(format!(
                "target path is not a regular file: {}",
                resolved.display()
            )));
        }
        Ok(resolved)
    }

    fn is_available(&self, spec: &FormatterSpec) -> bool {
        let Some(program) = spec
            .command
            .first()
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        else {
            return false;
        };
        let prog_path = Path::new(program);
        if prog_path.is_absolute() || program.contains('/') || program.contains('\\') {
            let resolved = if prog_path.is_absolute() {
                prog_path.to_path_buf()
            } else {
                self.workspace_cwd.join(prog_path)
            };
            resolved.is_file()
        } else {
            which(program).is_some()
        }
    }
}

fn apply_override(
    map: &mut BTreeMap<String, FormatterSpec>,
    name: &str,
    entry: &FormatterEntryConfig,
    custom_idx: usize,
) {
    let trimmed_name = name.trim();
    if trimmed_name.is_empty() {
        return;
    }
    if let Some(existing) = map.get_mut(trimmed_name) {
        if let Some(disabled) = entry.disabled {
            existing.enabled = !disabled;
        }
        if !entry.command.is_empty() {
            existing.command.clone_from(&entry.command);
        }
        if !entry.extensions.is_empty() {
            existing.extensions = normalize_extensions(entry.extensions.iter().map(String::as_str));
        }
        for (k, v) in &entry.environment {
            existing.environment.insert(k.clone(), v.clone());
        }
        existing.custom = true;
        existing.priority = custom_idx;
    } else {
        map.insert(
            trimmed_name.to_string(),
            FormatterSpec {
                name: trimmed_name.to_string(),
                command: entry.command.clone(),
                extensions: normalize_extensions(entry.extensions.iter().map(String::as_str)),
                environment: entry.environment.clone(),
                enabled: !entry.disabled.unwrap_or(false),
                custom: true,
                priority: custom_idx,
            },
        );
    }
}

fn normalize_extensions<'a>(exts: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let mut unique = BTreeSet::new();
    for raw in exts {
        let trimmed = raw.trim().to_ascii_lowercase();
        if trimmed.is_empty() || trimmed.contains('\0') {
            continue;
        }
        let normalized = if trimmed.starts_with('.') {
            trimmed
        } else {
            format!(".{trimmed}")
        };
        unique.insert(normalized);
    }
    unique.into_iter().collect()
}

fn validate_spec_for_run(spec: &FormatterSpec) -> Result<(), FormatterError> {
    if spec.command.is_empty() || spec.command[0].trim().is_empty() {
        return Err(FormatterError::InvalidInput(format!(
            "formatter `{}` command cannot be empty",
            spec.name
        )));
    }
    if spec.command.iter().any(|part| part.contains('\0')) {
        return Err(FormatterError::InvalidInput(format!(
            "formatter `{}` command cannot contain NUL bytes",
            spec.name
        )));
    }
    for (k, v) in &spec.environment {
        if k.is_empty() || k.contains('\0') || k.contains('=') || v.contains('\0') {
            return Err(FormatterError::InvalidInput(format!(
                "invalid environment entry `{k}` in formatter `{}`",
                spec.name
            )));
        }
        if BLOCKED_ENV_VARS
            .iter()
            .any(|blocked| k.eq_ignore_ascii_case(blocked))
        {
            return Err(FormatterError::InvalidInput(format!(
                "environment variable `{k}` is blocked for sandbox safety"
            )));
        }
    }
    Ok(())
}

fn build_command_argv(
    command: &[String],
    file_path: &Path,
    workspace_cwd: &Path,
) -> Result<(OsString, Vec<OsString>), FormatterError> {
    let Some((raw_program, raw_args)) = command.split_first() else {
        return Err(FormatterError::InvalidInput(
            "formatter command cannot be empty".to_string(),
        ));
    };
    let prog_path = Path::new(raw_program);
    let program =
        if !prog_path.is_absolute() && (raw_program.contains('/') || raw_program.contains('\\')) {
            workspace_cwd.join(prog_path).into_os_string()
        } else {
            OsString::from(raw_program)
        };
    let file_str = file_path.to_string_lossy();
    let mut args = Vec::with_capacity(raw_args.len() + 1);
    let mut substituted = false;

    for token in raw_args {
        if token == "$FILE" {
            args.push(file_path.as_os_str().to_os_string());
            substituted = true;
        } else if token.contains("$FILE") {
            args.push(OsString::from(token.replace("$FILE", &file_str)));
            substituted = true;
        } else {
            args.push(OsString::from(token));
        }
    }

    if !substituted {
        args.push(file_path.as_os_str().to_os_string());
    }

    Ok((program, args))
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}
