//! Built-in and custom markdown slash-command registry, template argument substitution,
//! sandboxed shell injection (`` !`cmd` ``), and workspace-bounded `@file` expansion.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use resec_config::{
    load_commands_from_dir, CommandConfig, DiscoveredConfig, MarkdownConfigError, ModelSelection,
};
use resec_sandbox::{CancelToken, ErrorCode as SandboxErrorCode, Process};
use resec_tools::shell::select::{resolve_shell, shell_args, ResolvePriority};
use resec_types::slash_commands::{
    parse_slash_command, BuiltinSlashCommand, SlashCommandExecution, SlashCommandRegistry,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::session_engine::slash_commands::{parse_session_command, SessionSlashCommand};
use crate::skills::parse_command_args;

/// Prompt template for the built-in `/init` slash command (`${path}` replaced with repo root).
pub const PROMPT_INIT: &str = "\
Create or update `AGENTS.md` for `${path}`.

The goal is a compact instruction file that helps future ReSec sessions avoid mistakes and ramp up quickly. Every line should answer: \"Would an agent likely miss this without help?\" If not, leave it out.

User-provided focus or constraints (honor these):
$ARGUMENTS

## How to investigate
- Read `README*`, root manifests, workspace config, and lockfiles first.
- Inspect build, test, lint, formatter, and CI configs.
- Check existing instruction files (`AGENTS.md`, `CLAUDE.md`, `resec.json`, `opencode.json`).
- Prefer executable sources of truth over prose and keep only verified commands, layout boundaries, and operational quirks.

If `AGENTS.md` already exists at `${path}`, improve it in place rather than rewriting blindly.";

/// Prompt template for the built-in `/review` slash command.
pub const PROMPT_REVIEW: &str = "\
You are a code reviewer. Review the requested changes in `${path}` and provide actionable, verified feedback.

---

Input: $ARGUMENTS

---

Focus on concrete bugs, edge cases, security issues, and unintended behavior changes backed by the files and diffs you read directly. Skip style nitpicks when code follows project conventions.";

/// Prompt template for the built-in `/schedule` slash command.
pub const PROMPT_SCHEDULE: &str = "\
Manage scheduled prompts for this session.

Request: $ARGUMENTS

Use `schedule_create`, `schedule_list`, `schedule_pause`, `schedule_resume`, and `schedule_delete` (session-scoped schedules only). If the request is empty, call `schedule_list` and summarize status, cadence, and next run time.";

/// Default wall-clock limit for a single `` !`cmd` `` template injection.
pub const DEFAULT_CMD_INJECTION_TIMEOUT: Duration = Duration::from_secs(30);
/// Default output byte cap for `` !`cmd` `` stdout/stderr capture (`64 KiB`).
pub const DEFAULT_CMD_INJECTION_MAX_BYTES: usize = 64 * 1024;
/// Default maximum bytes read when expanding an inline `@file` reference (`128 KiB`).
pub const DEFAULT_AT_FILE_MAX_BYTES: usize = 128 * 1024;

/// Execution classification of a registered slash command.
#[derive(Debug, Clone, PartialEq)]
pub enum CommandKind {
    /// Prompt template sent as a user/agent turn (built-ins `/init`, `/review`, `/schedule`,
    /// markdown commands, `resec.json` `command.*`, MCP prompts).
    PromptTemplate,
    /// Built-in session-engine command (`/compact`, `/refine`, `/goal`, `/autonomous`).
    SessionBuiltin(BuiltinSlashCommand),
    /// Built-in client/TUI command (`/new`, `/model`, `/clear`, etc.).
    ClientBuiltin(BuiltinSlashCommand),
}

/// Complete metadata for a registered slash command.
#[derive(Debug, Clone, PartialEq)]
pub struct CommandInfo {
    pub name: String,
    pub description: Option<String>,
    pub kind: CommandKind,
    pub template: Option<String>,
    pub agent: Option<String>,
    pub model: Option<ModelSelection>,
    pub subagent: bool,
    pub aliases: Vec<String>,
    pub source_path: Option<PathBuf>,
}

/// Registry unifying built-in client/session slash commands and custom prompt-template commands.
#[derive(Debug, Clone)]
pub struct CommandRegistry {
    order: Vec<String>,
    commands: HashMap<String, CommandInfo>,
    aliases: HashMap<String, String>,
}

impl Default for CommandRegistry {
    fn default() -> Self {
        Self::with_builtins(Path::new("."))
    }
}

impl CommandRegistry {
    /// Build a [`CommandRegistry`] preloaded with ReSec built-in client/session commands
    /// and built-in prompt commands (`/init`, `/review`, `/schedule`).
    #[must_use]
    pub fn with_builtins(project_dir: &Path) -> Self {
        let mut reg = Self {
            order: Vec::new(),
            commands: HashMap::new(),
            aliases: HashMap::new(),
        };
        reg.seed_builtins(project_dir);
        reg
    }

    /// Build a [`CommandRegistry`] from [`DiscoveredConfig`]:
    /// built-ins -> markdown commands in `discovered.roots.resec_dirs` -> `config.command` entries.
    ///
    /// # Errors
    ///
    /// Returns [`MarkdownConfigError`] if any markdown command file fails parsing.
    pub fn from_discovered(
        discovered: &DiscoveredConfig,
        project_dir: &Path,
    ) -> Result<Self, MarkdownConfigError> {
        let mut reg = Self::with_builtins(project_dir);

        for root in &discovered.roots.resec_dirs {
            let loaded = load_commands_from_dir(root)?;
            for (name, def) in loaded {
                reg.register_config_command(&name, &def.config, def.path);
            }
        }

        for (name, cfg) in &discovered.config.command {
            reg.register_config_command(name, cfg, None);
        }

        Ok(reg)
    }

    /// Register or replace a command entry, indexing its aliases.
    pub fn register(&mut self, info: CommandInfo) {
        let canonical = info.name.clone();
        self.aliases.remove(&canonical);
        if !self.commands.contains_key(&canonical) {
            self.order.push(canonical.clone());
        }
        for alias in &info.aliases {
            self.aliases.insert(alias.clone(), canonical.clone());
        }
        self.commands.insert(canonical, info);
    }

    /// Register or update a configured/markdown prompt command (`CommandConfig`).
    pub fn register_config_command(
        &mut self,
        name: &str,
        cfg: &CommandConfig,
        source_path: Option<PathBuf>,
    ) {
        let subagent = cfg.subagent.or(cfg.subtask).unwrap_or(false);
        self.register(CommandInfo {
            name: name.to_string(),
            description: cfg.description.clone(),
            kind: CommandKind::PromptTemplate,
            template: Some(cfg.template.clone()),
            agent: cfg.agent.clone(),
            model: cfg.model.clone(),
            subagent,
            aliases: Vec::new(),
            source_path,
        });
    }

    /// Resolve a command by name or alias (stripping an optional leading `'/'`).
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&CommandInfo> {
        let clean = name.strip_prefix('/').unwrap_or(name);
        if let Some(info) = self.commands.get(clean) {
            return Some(info);
        }
        let canonical = self.aliases.get(clean)?;
        self.commands.get(canonical)
    }

    /// List all registered commands in registration order.
    #[must_use]
    pub fn list(&self) -> Vec<&CommandInfo> {
        self.order
            .iter()
            .filter_map(|name| self.commands.get(name))
            .collect()
    }

    /// Parse a user input line starting with `/<name>[ <args>]` against registered commands/aliases.
    #[must_use]
    pub fn parse_invocation<'a>(&self, input: &'a str) -> Option<(&CommandInfo, &'a str)> {
        let trimmed = input.trim();
        let (name, _parsed_args) = parse_slash_command(trimmed)?;
        let info = self.get(&name)?;
        let after_slash = trimmed.strip_prefix('/')?;
        let token_len = after_slash
            .find(char::is_whitespace)
            .unwrap_or(after_slash.len());
        let raw_args = after_slash[token_len..].trim_start();
        Some((info, raw_args))
    }

    /// Parse a built-in session command (`/compact`, `/refine`, `/goal`, `/autonomous`).
    #[must_use]
    pub fn parse_session_builtin(&self, input: &str) -> Option<SessionSlashCommand> {
        parse_session_command(SlashCommandRegistry::builtin_cached(), input)
    }

    fn seed_builtins(&mut self, project_dir: &Path) {
        let project_str = project_dir.to_string_lossy();
        for builtin in SlashCommandRegistry::builtin_cached().all() {
            let kind = match builtin.execution {
                SlashCommandExecution::Session => CommandKind::SessionBuiltin(builtin.clone()),
                SlashCommandExecution::Client => CommandKind::ClientBuiltin(builtin.clone()),
            };
            self.register(CommandInfo {
                name: builtin.name.to_string(),
                description: Some(builtin.description.to_string()),
                kind,
                template: None,
                agent: None,
                model: None,
                subagent: false,
                aliases: builtin.aliases.iter().map(|s| (*s).to_string()).collect(),
                source_path: None,
            });
        }

        self.register(CommandInfo {
            name: String::from("init"),
            description: Some(String::from("guided AGENTS.md setup")),
            kind: CommandKind::PromptTemplate,
            template: Some(PROMPT_INIT.replace("${path}", &project_str)),
            agent: None,
            model: None,
            subagent: false,
            aliases: Vec::new(),
            source_path: None,
        });
        self.register(CommandInfo {
            name: String::from("review"),
            description: Some(String::from(
                "review changes [commit|branch|pr], defaults to uncommitted",
            )),
            kind: CommandKind::PromptTemplate,
            template: Some(PROMPT_REVIEW.replace("${path}", &project_str)),
            agent: None,
            model: None,
            subagent: false,
            aliases: Vec::new(),
            source_path: None,
        });
        self.register(CommandInfo {
            name: String::from("schedule"),
            description: Some(String::from("manage scheduled prompts for this session")),
            kind: CommandKind::PromptTemplate,
            template: Some(String::from(PROMPT_SCHEDULE)),
            agent: None,
            model: None,
            subagent: false,
            aliases: Vec::new(),
            source_path: None,
        });
        self.register(CommandInfo {
            name: String::from("mode"),
            description: Some(String::from(
                "show or switch execution mode (classic or rlm)",
            )),
            kind: CommandKind::ClientBuiltin(BuiltinSlashCommand {
                name: "mode",
                description: "show or switch execution mode (classic or rlm)",
                execution: SlashCommandExecution::Client,
                argument_hint: Some("[classic|rlm]"),
                aliases: &[],
                takes_argument: true,
            }),
            template: None,
            agent: None,
            model: None,
            subagent: false,
            aliases: Vec::new(),
            source_path: None,
        });
    }
}

/// Options controlling template evaluation (`` !`cmd` `` execution & `@file` expansion).
#[derive(Debug, Clone)]
pub struct CommandEvalOptions {
    pub cwd: PathBuf,
    pub configured_shell: Option<String>,
    pub allow_shell_injection: bool,
    pub shell_timeout: Duration,
    pub max_file_bytes: usize,
    pub cancel: CancelToken,
}

impl CommandEvalOptions {
    /// Build default evaluation options rooted at `cwd`.
    #[must_use]
    pub fn new(cwd: impl AsRef<Path>) -> Self {
        Self {
            cwd: cwd.as_ref().to_path_buf(),
            configured_shell: None,
            allow_shell_injection: true,
            shell_timeout: DEFAULT_CMD_INJECTION_TIMEOUT,
            max_file_bytes: DEFAULT_AT_FILE_MAX_BYTES,
            cancel: CancelToken::new(),
        }
    }

    /// Override shell executable used for `` !`cmd` `` evaluation.
    #[must_use]
    pub fn with_shell(mut self, shell: impl Into<String>) -> Self {
        self.configured_shell = Some(shell.into());
        self
    }

    /// Toggle whether `` !`cmd` `` execution is allowed.
    #[must_use]
    pub const fn with_allow_shell_injection(mut self, allow: bool) -> Self {
        self.allow_shell_injection = allow;
        self
    }

    /// Attach a cooperative cancellation token.
    #[must_use]
    pub fn with_cancel(mut self, cancel: CancelToken) -> Self {
        self.cancel = cancel;
        self
    }
}

/// Output produced by evaluating a prompt-template slash command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluatedCommand {
    pub name: String,
    pub prompt: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<ModelSelection>,
    pub subagent: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub expanded_files: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shell_injections: Vec<String>,
}

/// Failure during slash command template evaluation.
#[derive(Debug, Error)]
pub enum CommandEvalError {
    #[error("Command '/{0}' is a built-in UI/session command rather than a prompt template")]
    NotATemplate(String),
    #[error("Shell command injection is disabled for command expression `{0}`")]
    ShellDisabled(String),
    #[error("Shell interpolation failed for `{command}`: {message}")]
    ShellFailed { command: String, message: String },
    #[error("Command evaluation cancelled")]
    Cancelled,
}

/// Substitute `$ARGUMENTS` and positional `$1..$N` placeholders in `template`
/// matching `OpenCode` rules: the highest positional placeholder `$K` captures any
/// trailing arguments, and templates without `$ARGUMENTS`/`$N` append non-empty `args_input`.
#[must_use]
pub fn substitute_template_arguments(template: &str, args_input: &str) -> String {
    const ARGUMENTS_TOKEN: &[char] = &['$', 'A', 'R', 'G', 'U', 'M', 'E', 'N', 'T', 'S'];

    let args = parse_command_args(args_input);
    let max_pos = highest_positional_placeholder(template);
    let mut has_placeholder = false;
    let mut out = String::with_capacity(template.len());
    let chars: Vec<char> = template.chars().collect();
    let mut idx = 0usize;

    while idx < chars.len() {
        if chars[idx] == '$' {
            if chars[idx..].starts_with(ARGUMENTS_TOKEN) {
                has_placeholder = true;
                out.push_str(args_input.trim());
                idx += ARGUMENTS_TOKEN.len();
                continue;
            }
            if let Some((digits_len, pos)) = parse_positional_placeholder(&chars[idx + 1..]) {
                has_placeholder = true;
                let arg_index = pos - 1;
                if arg_index < args.len() {
                    if pos == max_pos {
                        out.push_str(&args[arg_index..].join(" "));
                    } else {
                        out.push_str(&args[arg_index]);
                    }
                }
                idx += 1 + digits_len;
                continue;
            }
        }
        out.push(chars[idx]);
        idx += 1;
    }

    let trimmed_input = args_input.trim();
    if !has_placeholder && !trimmed_input.is_empty() {
        let base = out.trim();
        if base.is_empty() {
            trimmed_input.to_string()
        } else {
            format!("{base}\n\n{trimmed_input}")
        }
    } else {
        out.trim().to_string()
    }
}

/// Evaluate a [`CommandInfo`] prompt template: argument substitution (`$ARGUMENTS`, `$1..`),
/// sandboxed `` !`cmd` `` shell output injection, and workspace-confined `@file` expansion.
///
/// # Errors
///
/// Returns [`CommandEvalError`] if the command has no prompt template, shell injection is
/// disabled or fails, or execution is cancelled.
pub async fn evaluate_command(
    cmd: &CommandInfo,
    args_input: &str,
    opts: &CommandEvalOptions,
) -> Result<EvaluatedCommand, CommandEvalError> {
    if opts.cancel.is_cancelled() {
        return Err(CommandEvalError::Cancelled);
    }

    let Some(ref raw_template) = cmd.template else {
        return Err(CommandEvalError::NotATemplate(cmd.name.clone()));
    };

    let with_args = substitute_template_arguments(raw_template, args_input);
    let (with_shell, shell_injections) = evaluate_shell_injections(&with_args, opts).await?;
    let (final_prompt, expanded_files) =
        expand_file_mentions(&with_shell, &opts.cwd, opts.max_file_bytes);

    Ok(EvaluatedCommand {
        name: cmd.name.clone(),
        prompt: final_prompt.trim().to_string(),
        agent: cmd.agent.clone(),
        model: cmd.model.clone(),
        subagent: cmd.subagent,
        expanded_files,
        shell_injections,
    })
}

async fn evaluate_shell_injections(
    text: &str,
    opts: &CommandEvalOptions,
) -> Result<(String, Vec<String>), CommandEvalError> {
    let mut out = String::with_capacity(text.len());
    let mut executed = Vec::new();
    let mut cursor = 0usize;

    while let Some(rel_start) = text[cursor..].find("!`") {
        let start = cursor + rel_start;
        out.push_str(&text[cursor..start]);

        let after_open = &text[start + 2..];
        let Some(close_rel) = after_open.find('`') else {
            out.push_str(&text[start..]);
            return Ok((out, executed));
        };
        if close_rel == 0 {
            out.push_str("!`");
            out.push('`');
            cursor = start + 3;
            continue;
        }

        let command_src = &after_open[..close_rel];
        cursor = start + 2 + close_rel + 1;

        if opts.cancel.is_cancelled() {
            return Err(CommandEvalError::Cancelled);
        }
        if !opts.allow_shell_injection {
            return Err(CommandEvalError::ShellDisabled(command_src.to_string()));
        }

        let output = run_sandboxed_shell_snippet(command_src, opts).await?;
        executed.push(command_src.to_string());
        out.push_str(output.trim());
    }

    out.push_str(&text[cursor..]);
    Ok((out, executed))
}

async fn run_sandboxed_shell_snippet(
    command: &str,
    opts: &CommandEvalOptions,
) -> Result<String, CommandEvalError> {
    let shell = resolve_shell(opts.configured_shell.as_deref(), ResolvePriority::Config);
    let argv = shell_args(&shell, command);
    let cwd = opts.cwd.clone();
    let timeout = opts.shell_timeout;
    let cancel = opts.cancel.clone();
    let cmd_label = command.to_string();

    let result = tokio::task::spawn_blocking(move || {
        Process::new(&shell)
            .args(argv)
            .cwd(cwd)
            .timeout(timeout)
            .stdout_cap(DEFAULT_CMD_INJECTION_MAX_BYTES)
            .stderr_cap(DEFAULT_CMD_INJECTION_MAX_BYTES)
            .cancel(cancel)
            .run()
    })
    .await
    .map_err(|join_err| CommandEvalError::ShellFailed {
        command: cmd_label.clone(),
        message: format!("shell task panicked or aborted: {join_err}"),
    })?;

    match result {
        Ok(out) => {
            let mut combined = out.stdout_text();
            let err_txt = out.stderr_text();
            if !err_txt.is_empty() {
                if !combined.is_empty() && !combined.ends_with('\n') {
                    combined.push('\n');
                }
                combined.push_str(&err_txt);
            }
            if out.success {
                Ok(combined)
            } else {
                Err(CommandEvalError::ShellFailed {
                    command: cmd_label,
                    message: format!("exited with code {:?}: {}", out.code, combined.trim()),
                })
            }
        }
        Err(proc_err) => {
            if proc_err.code == SandboxErrorCode::Cancelled {
                Err(CommandEvalError::Cancelled)
            } else {
                Err(CommandEvalError::ShellFailed {
                    command: cmd_label,
                    message: proc_err.to_string(),
                })
            }
        }
    }
}

/// Expand `@file` tokens referencing existing regular UTF-8 files strictly inside `cwd`.
/// Leaves non-file tokens (such as `@explore` agent mentions or emails) untouched.
#[must_use]
pub fn expand_file_mentions(
    text: &str,
    cwd: &Path,
    max_file_bytes: usize,
) -> (String, Vec<PathBuf>) {
    let Ok(canon_root) = fs::canonicalize(cwd) else {
        return (text.to_string(), Vec::new());
    };

    let mut out = String::with_capacity(text.len());
    let mut expanded = Vec::new();
    let mut cursor = 0usize;

    while let Some(rel_at) = text[cursor..].find('@') {
        let at_idx = cursor + rel_at;
        let preceded_by_boundary = at_idx == 0
            || text[..at_idx]
                .chars()
                .next_back()
                .is_some_and(char::is_whitespace);
        if !preceded_by_boundary {
            out.push_str(&text[cursor..=at_idx]);
            cursor = at_idx + 1;
            continue;
        }

        let Some((raw_token_len, candidate_rel)) = extract_at_token(&text[at_idx + 1..]) else {
            out.push_str(&text[cursor..=at_idx]);
            cursor = at_idx + 1;
            continue;
        };

        out.push_str(&text[cursor..at_idx]);
        let token_end = at_idx + 1 + raw_token_len;
        if let Some((canon_path, content)) =
            read_workspace_text_file(&canon_root, candidate_rel, max_file_bytes)
        {
            let trimmed_body = content.trim_end();
            let _ = write!(
                out,
                "<file path=\"{candidate_rel}\">\n{trimmed_body}\n</file>"
            );
            expanded.push(canon_path);
        } else {
            out.push_str(&text[at_idx..token_end]);
        }
        cursor = token_end;
    }

    out.push_str(&text[cursor..]);
    (out, expanded)
}

fn extract_at_token(after_at: &str) -> Option<(usize, &str)> {
    if let Some(after_quote) = after_at.strip_prefix('"') {
        let end_quote = after_quote.find('"')?;
        let path = &after_quote[..end_quote];
        if path.is_empty() || path.contains(['\n', '\r']) {
            return None;
        }
        return Some((1 + end_quote + 1, path));
    }

    let len = after_at.find(char::is_whitespace).unwrap_or(after_at.len());
    if len == 0 {
        return None;
    }
    Some((len, &after_at[..len]))
}

fn read_workspace_text_file(
    canon_root: &Path,
    candidate_rel: &str,
    max_file_bytes: usize,
) -> Option<(PathBuf, String)> {
    let raw_path = Path::new(candidate_rel);
    if raw_path.is_absolute() {
        return None;
    }
    let joined = canon_root.join(raw_path);
    let canon_target = fs::canonicalize(joined).ok()?;
    if !canon_target.starts_with(canon_root) || !canon_target.is_file() {
        return None;
    }
    let meta = fs::metadata(&canon_target).ok()?;
    if meta.len() > u64::try_from(max_file_bytes).unwrap_or(u64::MAX) {
        return None;
    }
    let bytes = fs::read(&canon_target).ok()?;
    if bytes.contains(&0) {
        return None;
    }
    let text = String::from_utf8(bytes).ok()?;
    Some((canon_target, text))
}

fn highest_positional_placeholder(template: &str) -> usize {
    let chars: Vec<char> = template.chars().collect();
    let mut best = 0usize;
    let mut idx = 0usize;
    while idx < chars.len() {
        if chars[idx] == '$' {
            if let Some((len, num)) = parse_positional_placeholder(&chars[idx + 1..]) {
                best = best.max(num);
                idx += 1 + len;
                continue;
            }
        }
        idx += 1;
    }
    best
}

fn parse_positional_placeholder(after_dollar: &[char]) -> Option<(usize, usize)> {
    let first = *after_dollar.first()?;
    if !matches!(first, '1'..='9') {
        return None;
    }
    let mut len = 1usize;
    while let Some(c) = after_dollar.get(len) {
        if c.is_ascii_digit() {
            len += 1;
        } else {
            break;
        }
    }
    let digits: String = after_dollar[..len].iter().collect();
    let val = digits.parse::<usize>().ok()?;
    Some((len, val))
}

#[cfg(test)]
mod tests {
    use resec_config::{discover_and_load, DiscoveryOptions};
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn builtin_registry_contains_opencode_and_session_commands_with_aliases() {
        let reg = CommandRegistry::with_builtins(Path::new("/repo"));

        for required in [
            "init",
            "review",
            "schedule",
            "compact",
            "refine",
            "goal",
            "autonomous",
        ] {
            assert!(
                reg.get(required).is_some(),
                "missing builtin command '/{required}'"
            );
        }

        let clear = reg.get("/clear").expect("alias clear -> new");
        assert_eq!(clear.name, "new");
        let usage = reg.get("usage").expect("alias usage -> context");
        assert_eq!(usage.name, "context");

        let (invoked, rest) = reg
            .parse_invocation("/goal   --budget 50000 Ship P03")
            .expect("parse /goal");
        assert_eq!(invoked.name, "goal");
        assert_eq!(rest, "--budget 50000 Ship P03");
        assert!(matches!(invoked.kind, CommandKind::SessionBuiltin(_)));

        let sess_cmd = reg
            .parse_session_builtin("/compact focus on auth")
            .expect("session builtin");
        assert_eq!(sess_cmd.name, "compact");
        assert_eq!(sess_cmd.args, "focus on auth");

        let init = reg.get("init").expect("init prompt");
        assert!(init
            .template
            .as_deref()
            .is_some_and(|t| t.contains("/repo")));
    }

    #[test]
    fn argument_substitution_positional_quotes_and_append() {
        assert_eq!(
            substitute_template_arguments("Check $1 and $2", "\"my file.rs\" extra rest args"),
            "Check my file.rs and extra rest args"
        );
        assert_eq!(
            substitute_template_arguments("Review: $ARGUMENTS", "commit abc123"),
            "Review: commit abc123"
        );
        assert_eq!(
            substitute_template_arguments("Static prompt", "focus here"),
            "Static prompt\n\nfocus here"
        );
    }

    #[tokio::test]
    async fn evaluates_sandboxed_shell_injection_and_respects_cancel_or_disabled() {
        let dir = tempdir().expect("tempdir");
        let cmd = CommandInfo {
            name: String::from("status"),
            description: None,
            kind: CommandKind::PromptTemplate,
            template: Some(String::from("Result: !`echo hello-sandbox` ($ARGUMENTS)")),
            agent: Some(String::from("build")),
            model: None,
            subagent: false,
            aliases: Vec::new(),
            source_path: None,
        };

        let opts = CommandEvalOptions::new(dir.path());
        let ok = evaluate_command(&cmd, "fast", &opts)
            .await
            .expect("shell injection succeeds");
        assert_eq!(ok.prompt, "Result: hello-sandbox (fast)");
        assert_eq!(ok.shell_injections, vec!["echo hello-sandbox"]);

        let disabled = evaluate_command(
            &cmd,
            "fast",
            &opts.clone().with_allow_shell_injection(false),
        )
        .await
        .expect_err("disabled shell rejected");
        assert!(matches!(disabled, CommandEvalError::ShellDisabled(_)));

        let cancel = CancelToken::new();
        cancel.cancel();
        let cancelled = evaluate_command(&cmd, "fast", &opts.with_cancel(cancel))
            .await
            .expect_err("cancel token respected");
        assert!(matches!(cancelled, CommandEvalError::Cancelled));
    }

    #[tokio::test]
    async fn expands_workspace_files_safely_without_reinjecting_shell_or_escaping() {
        let parent = tempdir().expect("parent");
        let work = parent.path().join("work");
        fs::create_dir_all(&work).expect("work");
        fs::write(parent.path().join("secret.txt"), "TOP SECRET").expect("outside");
        // Note: `@notes.txt` intentionally precedes `` !`...` ``; file body containing !`cmd`
        // must NOT run because shell injection runs before @file expansion.
        fs::write(work.join("notes.txt"), "Spec: !`echo should_not_execute`").expect("notes");
        fs::write(work.join("with space.txt"), "spaced content").expect("spaced");

        let cmd = CommandInfo {
            name: String::from("check"),
            description: None,
            kind: CommandKind::PromptTemplate,
            template: Some(String::from(
                "Ask @explore about @notes.txt and @\"with space.txt\" plus @../secret.txt and user@example.com",
            )),
            agent: None,
            model: None,
            subagent: false,
            aliases: Vec::new(),
            source_path: None,
        };

        let opts = CommandEvalOptions::new(&work);
        let evaluated = evaluate_command(&cmd, "", &opts)
            .await
            .expect("evaluate file mentions");

        assert!(evaluated.shell_injections.is_empty());
        assert!(evaluated.prompt.contains("Ask @explore about <file path=\"notes.txt\">\nSpec: !`echo should_not_execute`\n</file>"));
        assert!(evaluated
            .prompt
            .contains("<file path=\"with space.txt\">\nspaced content\n</file>"));
        assert!(evaluated.prompt.contains("@../secret.txt"));
        assert!(!evaluated.prompt.contains("TOP SECRET"));
        assert!(evaluated.prompt.contains("user@example.com"));
        assert_eq!(evaluated.expanded_files.len(), 2);
    }

    #[tokio::test]
    async fn loads_markdown_and_config_commands_preserving_agent_model_and_subagent() {
        let dir = tempdir().expect("tempdir");
        let proj = dir.path().join("proj");
        fs::create_dir_all(proj.join(".git")).expect(".git");
        fs::create_dir_all(proj.join(".resec").join("commands")).expect("commands dir");
        fs::write(
            proj.join(".resec").join("commands").join("deploy.md"),
            "---\ndescription: Deploy helper\nagent: devops-agent\nmodel: anthropic/claude-sonnet-4\nsubagent: true\n---\nDeploy $1 safely.\n",
        )
        .expect("write deploy.md");
        fs::write(
            proj.join("resec.json"),
            r#"{"command":{"lint":{"template":"Run clippy: !`echo clippy-ok`","agent":"build","model":"openai/gpt-5"}}}"#,
        )
        .expect("write resec.json");

        let opts = DiscoveryOptions::new(&proj)
            .with_include_system(false)
            .with_include_global(false);
        let discovered = discover_and_load(&opts).expect("discover");
        let reg = CommandRegistry::from_discovered(&discovered, &proj).expect("load commands");

        let deploy = reg.get("deploy").expect("deploy command");
        assert!(deploy.subagent);
        assert_eq!(deploy.agent.as_deref(), Some("devops-agent"));
        assert_eq!(
            deploy
                .model
                .as_ref()
                .map(ModelSelection::to_short_string)
                .as_deref(),
            Some("anthropic/claude-sonnet-4")
        );

        let lint = reg.get("lint").expect("lint command");
        let eval_opts = CommandEvalOptions::new(&proj);
        let res = evaluate_command(lint, "", &eval_opts)
            .await
            .expect("eval lint");
        assert_eq!(res.prompt, "Run clippy: clippy-ok");
        assert_eq!(res.agent.as_deref(), Some("build"));
        assert_eq!(
            res.model
                .as_ref()
                .map(ModelSelection::to_short_string)
                .as_deref(),
            Some("openai/gpt-5")
        );
    }

    #[tokio::test]
    async fn custom_command_overrides_builtin_alias_leading_whitespace_and_empty_shell_literal() {
        let mut reg = CommandRegistry::with_builtins(Path::new("/repo"));
        assert_eq!(reg.get("clear").expect("builtin alias").name, "new");

        reg.register_config_command(
            "clear",
            &CommandConfig {
                template: String::from("Custom clear !`` with arg $1"),
                description: Some(String::from("override clear alias")),
                agent: None,
                model: None,
                subagent: None,
                subtask: None,
                unknown: std::collections::BTreeMap::new(),
            },
            None,
        );

        let cleared = reg.get("clear").expect("exact match beats alias");
        assert_eq!(cleared.name, "clear");
        assert_eq!(
            cleared.template.as_deref(),
            Some("Custom clear !`` with arg $1")
        );

        let (invoked, raw_args) = reg
            .parse_invocation("   /goal   ship milestone")
            .expect("leading whitespace invocation");
        assert_eq!(invoked.name, "goal");
        assert_eq!(raw_args, "ship milestone");

        let dir = tempdir().expect("tempdir");
        let eval = evaluate_command(cleared, "fast", &CommandEvalOptions::new(dir.path()))
            .await
            .expect("empty !`` must not execute");
        assert!(eval.shell_injections.is_empty());
        assert_eq!(eval.prompt, "Custom clear !`` with arg fast");
    }
}
