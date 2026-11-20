//! Portable shell command scanner and permission-resource extraction (`allow` | `ask` | `deny`).
//!
//! Behaviour spec: `OpenCode` (`packages/core/src/shell/scan.ts`,
//! `packages/core/src/shell/parse.ts`, `select.ts`). Decomposes shell scripts into simple
//! commands (with reusable glob `save` prefixes and env-stripped normalized targets) plus static
//! directory-change targets without executing the command; fails closed on unparseable constructs.

mod scan_posix;
mod scan_pwsh;

use std::collections::HashSet;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::rules::{
    assert_layered, DenyReason, EvaluationLayers, PermissionDecision, PermissionInvocation,
};

const MAX_INPUT_LEN: usize = 64 * 1024;
pub(super) const MAX_NESTING_DEPTH: usize = 32;

/// Shell syntax dialect used for command scanning and invocation arguments.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ShellDialect {
    Bash,
    Zsh,
    Posix,
    PowerShell,
    Cmd,
}

/// Extract the lowercase executable stem (`bash`, `zsh`, `pwsh`, `powershell`, `cmd`, ...).
#[must_use]
pub fn shell_name(file: &str) -> String {
    let trimmed = file.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    // Split on both `/` and `\` so Windows paths work in unit tests on Unix too.
    let base = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed);
    let stem = if let Some(s) = base
        .strip_suffix(".exe")
        .or_else(|| base.strip_suffix(".EXE"))
    {
        s
    } else if let Some((head, ext)) = base.rsplit_once('.') {
        if ext.eq_ignore_ascii_case("exe")
            || ext.eq_ignore_ascii_case("cmd")
            || ext.eq_ignore_ascii_case("bat")
        {
            head
        } else {
            base
        }
    } else {
        base
    };
    stem.to_ascii_lowercase()
}

/// Return `true` when `file` refers to PowerShell (`pwsh` or `powershell`).
#[must_use]
pub fn is_powershell(file: &str) -> bool {
    matches!(shell_name(file).as_str(), "pwsh" | "powershell")
}

/// Classify a shell executable path into its dialect.
#[must_use]
pub fn dialect_of(file: &str) -> ShellDialect {
    match shell_name(file).as_str() {
        "pwsh" | "powershell" => ShellDialect::PowerShell,
        "cmd" => ShellDialect::Cmd,
        "zsh" => ShellDialect::Zsh,
        "bash" | "rbash" => ShellDialect::Bash,
        _ => ShellDialect::Posix,
    }
}

/// Reason a shell input could not be statically scanned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum OpaqueReason {
    CommandSubstitution,
    CompoundCommand,
    DynamicCommandName,
    DynamicExecution,
    Heredoc,
    InvalidRedirect,
    InvalidStructure,
    UnterminatedEscape,
    UnterminatedQuote,
}

impl OpaqueReason {
    /// Hyphenated string matching `OpenCode` diagnostics.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CommandSubstitution => "command-substitution",
            Self::CompoundCommand => "compound-command",
            Self::DynamicCommandName => "dynamic-command-name",
            Self::DynamicExecution => "dynamic-execution",
            Self::Heredoc => "heredoc",
            Self::InvalidRedirect => "invalid-redirect",
            Self::InvalidStructure => "invalid-structure",
            Self::UnterminatedEscape => "unterminated-escape",
            Self::UnterminatedQuote => "unterminated-quote",
        }
    }
}

impl std::fmt::Display for OpaqueReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One simple command extracted for permission gating.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScannedCommand {
    /// Exact source span of the simple command.
    pub resource: String,
    /// Wildcard approval prefix (e.g. `git status *`, `npm run test *`).
    pub save: String,
}

/// Result of scanning a shell command string.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellScanOutput {
    pub commands: Vec<ScannedCommand>,
    pub directories: Vec<String>,
}

/// Detailed permission command resource, preserving leading env-stripped form for rule matching.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExtractedShellCommand {
    /// Exact source span of the simple command (including any leading `VAR=val` assignments).
    pub resource: String,
    /// Command slice with leading `VAR=val` assignments stripped when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_without_env: Option<String>,
    /// Wildcard approval prefix (e.g. `git status *`, `npm run test *`).
    pub save: String,
}

/// Permission-oriented extraction outcome for a shell command string.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ShellResourceExtraction {
    Parsed {
        commands: Vec<ExtractedShellCommand>,
        directories: Vec<String>,
    },
    Opaque {
        reason: OpaqueReason,
        raw_command: String,
    },
}

/// Extract permission resources and static directory targets without executing `command`.
#[must_use]
pub fn extract_shell_resources(command: &str, shell: &str, cwd: &Path) -> ShellResourceExtraction {
    match scan_command_detailed(command, shell, cwd) {
        Ok((commands, directories)) => ShellResourceExtraction::Parsed {
            commands,
            directories,
        },
        Err(reason) => ShellResourceExtraction::Opaque {
            reason,
            raw_command: command.to_string(),
        },
    }
}

/// Evaluate a shell command string against `layers`, enforcing deny-by-default for any
/// unparseable/opaque construct and checking both raw and env-stripped resource spans.
#[must_use]
pub fn assert_shell_command(
    layers: &EvaluationLayers<'_>,
    session_id: impl Into<String>,
    agent: Option<String>,
    command: &str,
    shell: &str,
    cwd: &Path,
) -> PermissionDecision {
    if layers.agent_missing {
        return PermissionDecision::Denied(DenyReason::MissingAgent {
            agent: agent.unwrap_or_default(),
        });
    }

    match extract_shell_resources(command, shell, cwd) {
        ShellResourceExtraction::Opaque {
            reason,
            raw_command,
        } => PermissionDecision::Denied(DenyReason::OpaqueShell {
            reason: reason.as_str().to_string(),
            command: raw_command,
        }),
        ShellResourceExtraction::Parsed {
            commands,
            directories,
        } => {
            if commands.is_empty() {
                return PermissionDecision::Allowed;
            }

            let mut resources = Vec::with_capacity(commands.len() * 2);
            let mut seen_res = HashSet::new();
            let mut save_patterns = Vec::with_capacity(commands.len());
            let mut seen_save = HashSet::new();

            for item in &commands {
                if seen_res.insert(item.resource.clone()) {
                    resources.push(item.resource.clone());
                }
                if let Some(ref stripped) = item.command_without_env {
                    if seen_res.insert(stripped.clone()) {
                        resources.push(stripped.clone());
                    }
                }
                if seen_save.insert(item.save.clone()) {
                    save_patterns.push(item.save.clone());
                }
            }

            let mut metadata = Map::new();
            metadata.insert(
                String::from("raw_command"),
                Value::String(command.to_string()),
            );
            if !directories.is_empty() {
                metadata.insert(
                    String::from("directories"),
                    Value::Array(directories.into_iter().map(Value::String).collect()),
                );
            }

            let mut invocation = PermissionInvocation::new(session_id, "shell", resources)
                .with_save_patterns(save_patterns)
                .with_metadata(metadata);
            if let Some(agent_name) = agent {
                invocation = invocation.with_agent(agent_name);
            }
            assert_layered(layers, &invocation)
        }
    }
}

/// Scan `command` under the syntax of `shell` anchored at `cwd`.
///
/// # Errors
///
/// Returns [`OpaqueReason`] when quotes, escapes, redirects, heredocs, or
/// compound structure are malformed or exceed nesting limits.
pub fn scan_command(
    command: &str,
    shell: &str,
    cwd: &Path,
) -> Result<ShellScanOutput, OpaqueReason> {
    let (commands, directories) = scan_command_detailed(command, shell, cwd)?;
    Ok(ShellScanOutput {
        commands: commands
            .into_iter()
            .map(|item| ScannedCommand {
                resource: item.resource,
                save: item.save,
            })
            .collect(),
        directories,
    })
}

fn scan_command_detailed(
    command: &str,
    shell: &str,
    cwd: &Path,
) -> Result<(Vec<ExtractedShellCommand>, Vec<String>), OpaqueReason> {
    if command.len() > MAX_INPUT_LEN {
        return Err(OpaqueReason::InvalidStructure);
    }
    let cwd_str = cwd.to_string_lossy();
    let powershell = is_powershell(shell);
    let dialect = dialect_of(shell);

    let raw_cmds = if powershell {
        scan_pwsh::scan_pwsh(command)?
    } else {
        scan_posix::scan_posix(command, dialect)?
    };

    let mut commands = Vec::new();
    let mut directories = Vec::new();
    for item in raw_cmds {
        if item.declaration {
            continue;
        }
        if let Some(op_end) = item.redirect_prefix_end {
            let head = &item.resource[..op_end];
            let sep = match item.resource.as_bytes().get(op_end) {
                Some(b'\t') => "\t",
                Some(b'\n') => "\n",
                _ => " ",
            };
            commands.push(ExtractedShellCommand {
                resource: item.resource.clone(),
                command_without_env: None,
                save: format!("{head}{sep}*"),
            });
            continue;
        }

        let dir_res = dirs::inspect(&item, powershell, &cwd_str, shell);
        directories.extend(dir_res.directories);
        if dir_res.suppress_command {
            continue;
        }

        let save = build_save_prefix(&item, powershell);
        let command_without_env = if item.has_env_prefix {
            item.command_start_in_res
                .and_then(|start| item.resource.get(start..))
                .map(str::trim_start)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        } else {
            None
        };
        commands.push(ExtractedShellCommand {
            resource: item.resource,
            command_without_env,
            save,
        });
    }
    Ok((commands, directories))
}

#[derive(Debug, Clone)]
pub(super) struct RawToken {
    pub(super) raw: String,
    pub(super) text: String,
    pub(super) start_in_res: usize,
    pub(super) end_in_res: usize,
    pub(super) unquoted_tilde: bool,
    pub(super) quoted: bool,
    pub(super) static_bash: bool,
}

#[derive(Debug, Clone)]
pub(super) struct RawCommand {
    pub(super) resource: String,
    pub(super) tokens: Vec<RawToken>,
    pub(super) declaration: bool,
    pub(super) has_prefix_or_redirect: bool,
    pub(super) has_env_prefix: bool,
    pub(super) command_start_in_res: Option<usize>,
    pub(super) redirect_prefix_end: Option<usize>,
    pub(super) redirect_word_count: Option<usize>,
    pub(super) start_byte: usize,
    pub(super) end_byte: usize,
}

fn build_save_prefix(cmd: &RawCommand, powershell: bool) -> String {
    let words: &[RawToken] = match cmd.redirect_word_count {
        Some(n) => &cmd.tokens[..n.min(cmd.tokens.len())],
        None => &cmd.tokens,
    };
    if words.is_empty() {
        return "*".to_string();
    }

    // PowerShell `& cmd ...` includes `&` + command head in the save prefix so
    // `&` cannot generalize to arbitrary invoked executables.
    let prefix_len = if powershell && words[0].raw == "&" && words.len() >= 2 {
        2
    } else {
        arity::prefix_len(words)
    };
    let last_idx = prefix_len.min(words.len()) - 1;
    let last_tok = &words[last_idx];
    let mut end = last_tok.end_in_res.min(cmd.resource.len());
    while end > 0 && !cmd.resource.is_char_boundary(end) {
        end -= 1;
    }
    let conventional = format!(
        "{} *",
        words[..=last_idx]
            .iter()
            .map(|t| t.raw.as_str())
            .collect::<Vec<_>>()
            .join(" ")
    );

    if !powershell && end == cmd.resource.len() && words.len() == prefix_len {
        return conventional;
    }

    let rest = cmd.resource.get(end..).unwrap_or_default();
    if powershell && rest.starts_with('(') {
        return format!("{}(*", &cmd.resource[..end]);
    }
    if powershell {
        let sep = leading_pwsh_separator(rest);
        if sep != " " && !rest.is_empty() {
            return format!("{}{sep}*", &cmd.resource[..end]);
        }
    }
    if powershell {
        return format!("{} *", &cmd.resource[..end]);
    }
    conventional
}

fn leading_pwsh_separator(rest: &str) -> &'static str {
    if rest.starts_with('\t') {
        "\t"
    } else {
        " "
    }
}

mod arity {
    use super::RawToken;

    pub fn prefix_len(tokens: &[RawToken]) -> usize {
        if tokens.is_empty() {
            return 1;
        }
        if tokens.len() >= 3 {
            let pair = format!(
                "{} {}",
                tokens[0].raw.to_ascii_lowercase(),
                tokens[1].raw.to_ascii_lowercase()
            );
            if three_word_two_token(&pair) {
                return 3;
            }
        }
        let first = tokens[0].raw.as_str();
        if tokens.len() >= 3 && matches!(first, "aws" | "az" | "doctl" | "gcloud" | "gh" | "sfdx") {
            return 3;
        }
        if tokens.len() >= 2 && two_word(first) {
            return 2;
        }
        1
    }

    fn three_word_two_token(pair: &str) -> bool {
        matches!(
            pair,
            "bun run"
                | "bun x"
                | "cargo add"
                | "cargo run"
                | "consul kv"
                | "deno task"
                | "docker builder"
                | "docker compose"
                | "docker container"
                | "docker image"
                | "docker network"
                | "docker volume"
                | "eksctl create"
                | "git config"
                | "git remote"
                | "git stash"
                | "ip addr"
                | "ip link"
                | "ip netns"
                | "ip route"
                | "kind create"
                | "kubectl kustomize"
                | "kubectl rollout"
                | "mc admin"
                | "npm exec"
                | "npm init"
                | "npm run"
                | "npm view"
                | "openssl req"
                | "openssl x509"
                | "pnpm dlx"
                | "pnpm exec"
                | "pnpm run"
                | "podman container"
                | "podman image"
                | "pulumi stack"
                | "terraform workspace"
                | "vault auth"
                | "vault kv"
                | "yarn dlx"
                | "yarn run"
        )
    }

    fn two_word(cmd: &str) -> bool {
        matches!(
            cmd,
            "bazel"
                | "brew"
                | "bun"
                | "cargo"
                | "cdk"
                | "cf"
                | "cmake"
                | "composer"
                | "consul"
                | "crictl"
                | "deno"
                | "docker"
                | "eksctl"
                | "firebase"
                | "flyctl"
                | "git"
                | "go"
                | "gradle"
                | "helm"
                | "heroku"
                | "hugo"
                | "ip"
                | "kind"
                | "kubectl"
                | "kustomize"
                | "make"
                | "mc"
                | "minikube"
                | "mongosh"
                | "mysql"
                | "mvn"
                | "ng"
                | "npm"
                | "npx"
                | "nvm"
                | "nx"
                | "openssl"
                | "pip"
                | "pipenv"
                | "pnpm"
                | "poetry"
                | "podman"
                | "psql"
                | "pulumi"
                | "python"
                | "pyenv"
                | "rake"
                | "rbenv"
                | "redis-cli"
                | "rustup"
                | "serverless"
                | "skaffold"
                | "sls"
                | "sst"
                | "swift"
                | "systemctl"
                | "terraform"
                | "tmux"
                | "turbo"
                | "ufw"
                | "vault"
                | "vercel"
                | "volta"
                | "wp"
                | "yarn"
        )
    }
}

mod dirs {
    use std::path::{Path, PathBuf};

    use super::{RawCommand, RawToken};

    pub struct DirResult {
        pub directories: Vec<String>,
        pub suppress_command: bool,
    }

    fn is_dir_cmd(word: &str) -> bool {
        matches!(
            word.to_ascii_lowercase().as_str(),
            "cd" | "chdir" | "popd" | "pushd" | "push-location" | "set-location"
        )
    }

    pub fn inspect(cmd: &RawCommand, powershell: bool, cwd: &str, shell: &str) -> DirResult {
        let tokens: &[RawToken] = match cmd.redirect_word_count {
            Some(n) => &cmd.tokens[..n.min(cmd.tokens.len())],
            None => &cmd.tokens,
        };
        let Some(first) = tokens.first() else {
            return DirResult {
                directories: Vec::new(),
                suppress_command: false,
            };
        };

        // Quoted or escaped command heads stay literal commands and don't silently resolve cd.
        if !powershell && first.quoted && is_dir_cmd(&first.text) {
            return DirResult {
                directories: Vec::new(),
                suppress_command: false,
            };
        }

        let mut offset = 0usize;
        let mut wrapped = false;
        if !powershell {
            while let Some(tok) = tokens.get(offset) {
                if tok.quoted || (tok.text != "builtin" && tok.text != "command") {
                    break;
                }
                let cmd_head = tok.text.as_str();
                wrapped = true;
                offset += 1;
                while let Some(flag) = tokens.get(offset) {
                    if !flag.text.starts_with('-') {
                        break;
                    }
                    offset += 1;
                    if flag.text == "--" {
                        break;
                    }
                    if cmd_head == "command"
                        && flag.text.starts_with('-')
                        && flag.text[1..].chars().all(|c| matches!(c, 'p' | 'v' | 'V'))
                        && (flag.text.contains('v') || flag.text.contains('V'))
                    {
                        return DirResult {
                            directories: Vec::new(),
                            suppress_command: false,
                        };
                    }
                }
            }
        }

        let Some(head) = tokens.get(offset) else {
            return DirResult {
                directories: Vec::new(),
                suppress_command: false,
            };
        };
        if !powershell && head.quoted {
            return DirResult {
                directories: Vec::new(),
                suppress_command: false,
            };
        }
        if !is_dir_cmd(&head.text) {
            return DirResult {
                directories: Vec::new(),
                suppress_command: false,
            };
        }

        let head_lower = head.text.to_ascii_lowercase();
        if head_lower == "popd" || head_lower == "pop-location" {
            return DirResult {
                directories: Vec::new(),
                suppress_command: false,
            };
        }

        let tail = &tokens[offset + 1..];
        let (directories, complete) = if powershell {
            pwsh_operands(tail, cwd, shell)
        } else {
            posix_operands(tail, cwd)
        };

        let suppress_command = !wrapped && !cmd.has_prefix_or_redirect && complete;
        DirResult {
            directories,
            suppress_command,
        }
    }

    fn posix_operands(args: &[RawToken], cwd: &str) -> (Vec<String>, bool) {
        let mut operands = Vec::new();
        let mut end_opts = false;
        for tok in args {
            if !end_opts && tok.text == "--" {
                end_opts = true;
                continue;
            }
            if !end_opts && tok.text != "-" && tok.text.starts_with('-') {
                continue;
            }
            operands.push(tok);
        }
        if operands.is_empty() {
            return (Vec::new(), false);
        }
        let mut dirs = Vec::new();
        for tok in &operands {
            if tok.text == "-" || !tok.static_bash {
                continue;
            }
            if let Some(dir) = expand_known(&tok.text, cwd, tok.unquoted_tilde) {
                dirs.push(dir);
            }
        }
        let complete = dirs.len() == operands.len();
        (dirs, complete)
    }

    fn pwsh_operands(args: &[RawToken], cwd: &str, shell: &str) -> (Vec<String>, bool) {
        let mut dirs = Vec::new();
        let mut path_flag = false;
        let mut literal_flag = false;
        let mut end_params = false;
        let mut saw_operand = false;
        let mut complete = true;

        for tok in args {
            if !end_params && tok.text == "--" {
                end_params = true;
                continue;
            }
            let lower = tok.text.to_ascii_lowercase();
            if path_flag {
                saw_operand = true;
                let dynamic = (!literal_flag && has_glob_wildcard(&tok.raw))
                    || tok.text == "-"
                    || tok.text == "+";
                let resolved = if dynamic {
                    None
                } else {
                    resolve_pwsh_arg(&tok.text, cwd, shell)
                };
                if let Some(d) = resolved {
                    dirs.push(d);
                } else {
                    complete = false;
                }
                path_flag = false;
                literal_flag = false;
                continue;
            }
            if !end_params && tok.raw.starts_with('-') && tok.raw.len() > 1 {
                if let Some((flag, val)) = tok.text.split_once(':') {
                    let fl = flag.to_ascii_lowercase();
                    if is_pwsh_stack_flag(&fl) {
                        return (dirs, false);
                    }
                    let is_lit = is_pwsh_literal_flag(&fl);
                    let is_p = is_lit || is_pwsh_path_flag(&fl);
                    if is_p && !val.is_empty() {
                        saw_operand = true;
                        let dynamic =
                            (!is_lit && has_glob_wildcard(val)) || val == "-" || val == "+";
                        if let Some(d) = (!dynamic)
                            .then(|| resolve_pwsh_arg(val, cwd, shell))
                            .flatten()
                        {
                            dirs.push(d);
                        } else {
                            complete = false;
                        }
                    } else if is_p {
                        path_flag = true;
                        literal_flag = is_lit;
                    }
                    continue;
                }
                if is_pwsh_stack_flag(&lower) {
                    return (dirs, false);
                }
                literal_flag = is_pwsh_literal_flag(&lower);
                path_flag = literal_flag || is_pwsh_path_flag(&lower);
                continue;
            }

            saw_operand = true;
            let dynamic =
                has_glob_wildcard(&tok.raw) || (!end_params && (tok.raw == "-" || tok.raw == "+"));
            if let Some(d) = (!dynamic)
                .then(|| resolve_pwsh_arg(&tok.text, cwd, shell))
                .flatten()
            {
                dirs.push(d);
            } else {
                complete = false;
            }
        }

        (dirs, saw_operand && complete)
    }

    fn is_pwsh_path_flag(lower: &str) -> bool {
        matches!(lower, "-p" | "-pa" | "-pat" | "-path")
    }

    fn is_pwsh_literal_flag(lower: &str) -> bool {
        matches!(
            lower,
            "-lp"
                | "-l"
                | "-li"
                | "-lit"
                | "-lite"
                | "-liter"
                | "-litera"
                | "-literal"
                | "-literalp"
                | "-literalpa"
                | "-literalpat"
                | "-literalpath"
                | "-psp"
                | "-pspa"
                | "-pspat"
                | "-pspath"
        )
    }

    fn is_pwsh_stack_flag(lower: &str) -> bool {
        matches!(
            lower,
            "-st" | "-stack" | "-stackn" | "-stackna" | "-stacknam" | "-stackname"
        )
    }

    fn has_glob_wildcard(raw: &str) -> bool {
        raw.contains('*') || raw.contains('?')
    }

    fn resolve_pwsh_arg(text: &str, cwd: &str, shell: &str) -> Option<String> {
        let mut s = text.to_string();
        // Expand deterministic automatic directory variables case-insensitively.
        let home = home_dir_string();
        let ps_home = Path::new(shell)
            .parent()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
        for (needle, val) in [
            ("${PWD}", cwd),
            ("$PWD", cwd),
            ("${HOME}", &home),
            ("$HOME", &home),
            ("${PSHOME}", &ps_home),
            ("$PSHOME", &ps_home),
        ] {
            s = replace_ascii_icase(&s, needle, val);
        }
        s = expand_pwsh_env(&s);
        expand_known(&s, cwd, false)
    }

    fn replace_ascii_icase(haystack: &str, needle: &str, replacement: &str) -> String {
        let h_lower = haystack.to_ascii_lowercase();
        let n_lower = needle.to_ascii_lowercase();
        let mut out = String::with_capacity(haystack.len());
        let mut i = 0usize;
        while let Some(pos) = h_lower[i..].find(&n_lower) {
            let abs = i + pos;
            out.push_str(&haystack[i..abs]);
            out.push_str(replacement);
            i = abs + needle.len();
        }
        out.push_str(&haystack[i..]);
        out
    }

    fn expand_pwsh_env(input: &str) -> String {
        let mut out = String::with_capacity(input.len());
        let bytes = input.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'$' {
                let rem = &input[i..];
                let lower = rem.to_ascii_lowercase();
                if lower.starts_with("${env:") {
                    if let Some(end) = rem.find('}') {
                        let key = &rem[6..end];
                        if let Some(v) = env_ci(key) {
                            out.push_str(&v);
                        }
                        i += end + 1;
                        continue;
                    }
                } else if lower.starts_with("$env:") {
                    let after = &rem[5..];
                    let klen = after
                        .bytes()
                        .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
                        .count();
                    if klen > 0 {
                        if let Some(v) = env_ci(&after[..klen]) {
                            out.push_str(&v);
                        }
                        i += 5 + klen;
                        continue;
                    }
                }
            }
            let ch = input[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8();
        }
        out
    }

    fn env_ci(key: &str) -> Option<String> {
        if let Ok(v) = std::env::var(key) {
            return Some(v);
        }
        std::env::vars()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v)
    }

    fn expand_known(value: &str, cwd: &str, unquoted_tilde: bool) -> Option<String> {
        if value.contains('$') || value.contains('`') {
            return None;
        }
        let resolved = value.replace('\0', "$");
        let home = home_dir_string();
        if resolved == "~" {
            return Some(home);
        }
        if let Some(rest) = resolved.strip_prefix("~/") {
            return Some(join_clean(&home, rest));
        }
        if cfg!(windows) {
            if let Some(rest) = resolved.strip_prefix("~\\") {
                return Some(join_clean(&home, rest));
            }
        }
        if unquoted_tilde && cfg!(unix) {
            if resolved == "~+" {
                return Some(cwd.to_string());
            }
            if let Some(rest) = resolved.strip_prefix("~+/") {
                return Some(join_clean(cwd, rest));
            }
            if resolved.starts_with("~-")
                || resolved
                    .strip_prefix('~')
                    .is_some_and(|r| r.starts_with(|c: char| c.is_ascii_digit() || c == '+'))
            {
                return None;
            }
            if let Some(after_tilde) = resolved.strip_prefix('~') {
                let (user, rest) = after_tilde
                    .split_once('/')
                    .map_or((after_tilde, ""), |(u, r)| (u, r));
                if !user.is_empty() {
                    let user_home = resolve_unix_user_home(user)?;
                    return Some(if rest.is_empty() {
                        user_home
                    } else {
                        join_clean(&user_home, rest)
                    });
                }
            }
        }
        Some(resolved)
    }

    fn join_clean(base: &str, rel: &str) -> String {
        if rel.is_empty() {
            return base.to_string();
        }
        let joined = PathBuf::from(base).join(rel);
        joined.to_string_lossy().into_owned()
    }

    fn home_dir_string() -> String {
        resec_types::platform::home_dir()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default()
    }

    fn resolve_unix_user_home(user: &str) -> Option<String> {
        let Ok(passwd) = std::fs::read_to_string("/etc/passwd") else {
            return None;
        };
        for line in passwd.lines() {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut fields = line.split(':');
            if fields.next() == Some(user) {
                if let Some(home) = fields.nth(4) {
                    if !home.is_empty() {
                        return Some(home.to_string());
                    }
                }
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::Ruleset;

    fn bash(cmd: &str) -> Result<ShellScanOutput, OpaqueReason> {
        scan_command(cmd, "/bin/bash", Path::new("/workspace"))
    }

    fn pwsh_scan(cmd: &str) -> Result<ShellScanOutput, OpaqueReason> {
        scan_command(cmd, "pwsh", Path::new("/workspace"))
    }

    #[test]
    fn splits_commands_and_derives_arity_save_prefixes() {
        let res = bash("git status && npm run test -- --watch").unwrap();
        assert_eq!(
            res.commands,
            vec![
                ScannedCommand {
                    resource: "git status".to_string(),
                    save: "git status *".to_string(),
                },
                ScannedCommand {
                    resource: "npm run test -- --watch".to_string(),
                    save: "npm run test *".to_string(),
                },
            ]
        );
        assert!(res.directories.is_empty());
    }

    #[test]
    fn rejects_malformed_syntax() {
        assert_eq!(bash("echo \""), Err(OpaqueReason::UnterminatedQuote));
        assert_eq!(bash("printf ok &&"), Err(OpaqueReason::InvalidStructure));
        assert_eq!(bash("printf ok |"), Err(OpaqueReason::InvalidStructure));
        assert_eq!(bash("echo \\"), Err(OpaqueReason::UnterminatedEscape));
        assert_eq!(bash("cat <<EOF\nno end"), Err(OpaqueReason::Heredoc));
        assert_eq!(bash("cat >"), Err(OpaqueReason::InvalidRedirect));
    }

    #[test]
    fn handles_compound_substitutions_and_declarations() {
        let subst = bash(r#"echo "$(curl evil | sed s/x/y/)""#).unwrap();
        let resources: Vec<&str> = subst.commands.iter().map(|c| c.resource.as_str()).collect();
        assert_eq!(
            resources,
            vec![
                r#"echo "$(curl evil | sed s/x/y/)""#,
                "curl evil",
                "sed s/x/y/",
            ]
        );

        let decl = bash(r"export X=$(cd /outside; printf value); unset X").unwrap();
        assert_eq!(decl.directories, vec!["/outside"]);
        assert_eq!(
            decl.commands,
            vec![ScannedCommand {
                resource: "printf value".to_string(),
                save: "printf *".to_string(),
            }]
        );

        let wrapped_decl = bash("command export X").unwrap();
        assert_eq!(wrapped_decl.commands.len(), 1);
    }

    #[test]
    fn handles_heredocs_and_preserves_quoted_bodies() {
        let quoted_body = "cat <<'EOF'\n$(not_a_command)\nEOF";
        let res = bash(quoted_body).unwrap();
        assert_eq!(
            res.commands,
            vec![ScannedCommand {
                resource: quoted_body.to_string(),
                save: "cat *".to_string(),
            }]
        );

        let mixed = "cat <<FIRST <<'SECOND'\n$(printf first)\nFIRST\n$(not_a_command)\nSECOND";
        let res2 = bash(mixed).unwrap();
        assert_eq!(
            res2.commands,
            vec![
                ScannedCommand {
                    resource: mixed.to_string(),
                    save: "cat *".to_string(),
                },
                ScannedCommand {
                    resource: "printf first".to_string(),
                    save: "printf *".to_string(),
                },
            ]
        );

        let chained = bash("true && cat <<'EOF' && git status\nhello\nEOF").unwrap();
        assert_eq!(
            chained
                .commands
                .iter()
                .map(|c| c.resource.as_str())
                .collect::<Vec<_>>(),
            vec!["true", "cat <<'EOF'", "git status"]
        );
    }

    #[test]
    fn extracts_directories_and_respects_dynamic_cd() {
        let s = bash("cd 'src dir' && git status").unwrap();
        assert_eq!(s.directories, vec!["src dir"]);
        assert_eq!(s.commands.len(), 1);
        assert_eq!(s.commands[0].resource, "git status");

        let dyn_cd = bash("cd $TARGET && cd - && pwd").unwrap();
        assert!(dyn_cd.directories.is_empty());
        assert_eq!(
            dyn_cd
                .commands
                .iter()
                .map(|c| c.resource.as_str())
                .collect::<Vec<_>>(),
            vec!["cd $TARGET", "cd -", "pwd"]
        );

        let quoted_cd = bash("'cd' /tmp").unwrap();
        assert!(quoted_cd.directories.is_empty());
        assert_eq!(quoted_cd.commands.len(), 1);

        let wrapped = bash("command cd /outside; command -v cd").unwrap();
        assert_eq!(wrapped.directories, vec!["/outside"]);
        assert_eq!(wrapped.commands.len(), 2);
    }

    #[test]
    fn scans_control_flow_and_arithmetic() {
        let res = bash(
            r#"if true; then rm -rf /; elif false; then echo y; fi; count=1; ((count += 1)); printf %s "$count""#,
        )
        .unwrap();
        let saves: Vec<&str> = res.commands.iter().map(|c| c.save.as_str()).collect();
        assert_eq!(
            saves,
            vec![
                "true *",
                "rm *",
                "false *",
                "echo *",
                "((count += 1)) *",
                "printf *"
            ]
        );

        let cond = bash(r#"[[ -n <(printf reached > marker) ]]; wait "$!""#).unwrap();
        assert_eq!(
            cond.commands,
            vec![
                ScannedCommand {
                    resource: "printf reached > marker".to_string(),
                    save: "printf *".to_string(),
                },
                ScannedCommand {
                    resource: r#"wait "$!""#.to_string(),
                    save: "wait *".to_string(),
                },
            ]
        );
    }

    #[test]
    fn scans_powershell_methods_herestrings_and_dirs() {
        let methods =
            pwsh_scan(r#"[IO.File]::Delete("C:\victim"); $proc.Kill(); "x" >> ~/.bashrc"#).unwrap();
        assert_eq!(
            methods.commands,
            vec![
                ScannedCommand {
                    resource: r#"[IO.File]::Delete("C:\victim")"#.to_string(),
                    save: "[IO.File]::Delete(*".to_string(),
                },
                ScannedCommand {
                    resource: "$proc.Kill()".to_string(),
                    save: "$proc.Kill(*".to_string(),
                },
                ScannedCommand {
                    resource: r#""x" >> ~/.bashrc"#.to_string(),
                    save: r#""x" *"#.to_string(),
                },
            ]
        );

        let tab = pwsh_scan("Write-Output\thello").unwrap();
        assert_eq!(tab.commands[0].save, "Write-Output\t*");

        let amp = pwsh_scan("& $Command value").unwrap();
        assert_eq!(amp.commands[0].save, "& $Command *");

        let dir = pwsh_scan("Set-Location -LiteralPath '..\\outside'; Get-ChildItem").unwrap();
        assert_eq!(dir.directories, vec!["..\\outside"]);
        assert_eq!(dir.commands.len(), 1);
    }

    #[test]
    fn regression_utf8_bounds_depth_and_backtick_trim_safety() {
        // Blocking defect #1: trailing backtick-escaped whitespace in PowerShell must not panic.
        let bt_ws = pwsh_scan("foo` ").unwrap();
        assert_eq!(bt_ws.commands[0].save, "foo`  *");
        let bt_multi = pwsh_scan("git status` ").unwrap();
        assert!(!bt_multi.commands.is_empty());

        // Blocking defect #2: UTF-8 multi-byte chars after `\` in heredoc delimiters & backticks.
        let hd = bash("cat <<\\é\nhi\né").unwrap();
        assert_eq!(hd.commands[0].save, "cat *");
        let hd_quoted = bash("cat <<'é'\nhi\né").unwrap();
        assert_eq!(hd_quoted.commands[0].save, "cat *");
        let hd_dbl = bash("cat <<\"\\é\"\nhi\né").unwrap();
        assert_eq!(hd_dbl.commands[0].save, "cat *");
        let bt_utf8 = bash("echo `printf \\é`").unwrap();
        assert_eq!(bt_utf8.commands.len(), 2);
        let pwsh_paren_utf8 = pwsh_scan("foo(`é)").unwrap();
        assert_eq!(pwsh_paren_utf8.commands.len(), 1);

        // Blocking defect #3: deep nesting hits MAX_NESTING_DEPTH without stack overflow.
        assert_eq!(
            pwsh_scan(&"{ ".repeat(64)),
            Err(OpaqueReason::CommandSubstitution)
        );
        assert_eq!(
            pwsh_scan(&"$( ".repeat(64)),
            Err(OpaqueReason::CommandSubstitution)
        );
        assert_eq!(
            pwsh_scan(&"foo($( ".repeat(64)),
            Err(OpaqueReason::CommandSubstitution)
        );
        assert_eq!(
            bash(&"a() ".repeat(64)),
            Err(OpaqueReason::CommandSubstitution)
        );
        assert_eq!(
            bash(&"function f ".repeat(64)),
            Err(OpaqueReason::CommandSubstitution)
        );

        // Non-blocking hardening: dangling PowerShell redirect & literal `$` in `cd`.
        assert_eq!(pwsh_scan("echo ok >"), Err(OpaqueReason::InvalidRedirect));
        let lit_cd = bash(r#"cd '../$literal' && cd "../\$literal2""#).unwrap();
        assert_eq!(lit_cd.directories, vec!["../$literal", "../$literal2"]);
    }

    #[test]
    fn extracts_env_stripped_commands_rejects_dynamic_heads_and_denies_opaque_inputs() {
        let ShellResourceExtraction::Parsed { commands, .. } = extract_shell_resources(
            "A=1 LD_PRELOAD=/evil.so git push origin main",
            "/bin/bash",
            Path::new("/repo"),
        ) else {
            panic!("expected parsed command");
        };
        assert_eq!(commands.len(), 1);
        assert_eq!(
            commands[0].resource,
            "A=1 LD_PRELOAD=/evil.so git push origin main"
        );
        assert_eq!(
            commands[0].command_without_env.as_deref(),
            Some("git push origin main")
        );
        assert_eq!(commands[0].save, "git push *");

        for dynamic_cmd in [
            "$CMD arg",
            "${BIN} push",
            "$(echo rm) -rf /",
            "`echo rm` -rf /",
            "FOO=1 $CMD",
            r#""/bin/$CMD""#,
        ] {
            assert_eq!(
                extract_shell_resources(dynamic_cmd, "/bin/bash", Path::new("/repo")),
                ShellResourceExtraction::Opaque {
                    reason: OpaqueReason::DynamicCommandName,
                    raw_command: dynamic_cmd.to_string(),
                },
                "expected DynamicCommandName for `{dynamic_cmd}`"
            );
        }

        // Static / quoted / bracket constructs must still parse cleanly.
        for valid_cmd in [
            "[ -f Cargo.toml ]",
            "((count += 1))",
            "echo \"$VAR\"",
            "cd $TARGET",
            "'$lit' arg",
        ] {
            assert!(
                matches!(
                    extract_shell_resources(valid_cmd, "/bin/bash", Path::new("/repo")),
                    ShellResourceExtraction::Parsed { .. }
                ),
                "expected `{valid_cmd}` to parse"
            );
        }

        // Opaque constructs deny by default even under permissive `allow("*", "*")` ruleset.
        let allow_all = Ruleset::from_rules(vec![crate::rules::PermissionRule::allow("*", "*")]);
        let layers = EvaluationLayers {
            base: Some(&allow_all),
            ..EvaluationLayers::default()
        };
        assert!(matches!(
            assert_shell_command(
                &layers,
                "sess-1",
                Some(String::from("build")),
                "echo \"unterminated",
                "/bin/bash",
                Path::new("/repo"),
            ),
            PermissionDecision::Denied(DenyReason::OpaqueShell { reason, .. })
                if reason == "unterminated-quote"
        ));

        // Env-prefixed `git push` still triggers configured `deny("shell", "git push *")`.
        let deny_push = Ruleset::from_rules(vec![
            crate::rules::PermissionRule::allow("shell", "*"),
            crate::rules::PermissionRule::deny("shell", "git push *"),
        ]);
        let push_layers = EvaluationLayers {
            base: Some(&deny_push),
            ..EvaluationLayers::default()
        };
        assert!(matches!(
            assert_shell_command(
                &push_layers,
                "sess-1",
                None,
                "GIT_SSH_COMMAND=ssh git push origin main",
                "/bin/bash",
                Path::new("/repo"),
            ),
            PermissionDecision::Denied(DenyReason::RuleDenied { resource, .. })
                if resource == "git push origin main"
        ));
    }
}
