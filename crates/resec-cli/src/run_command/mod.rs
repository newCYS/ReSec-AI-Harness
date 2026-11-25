//! `resec run`: headless prompt execution against a local session or an attached `resec-server`.

mod attach;

use std::path::{Path, PathBuf};

use resec_core::session_engine::context::{assemble_session_context_sync, SessionContextRequest};
use resec_types::ai::ModelThinkingLevel;

use crate::args::parse_thinking_level;
use crate::mode::{AppMode, RunOptions, Runtime, RuntimeConfig, SessionOptions};

/// Output format for `resec run`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum RunFormat {
    #[default]
    Default,
    Json,
}

/// Parsed options for `resec run`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)] // Mirrors CLI boolean flags directly.
pub struct RunCommandArgs {
    pub messages: Vec<String>,
    pub continue_recent: bool,
    pub session: Option<String>,
    pub fork: bool,
    pub format: RunFormat,
    pub agent: Option<String>,
    pub model: Option<String>,
    pub provider: Option<String>,
    pub thinking: Option<ModelThinkingLevel>,
    pub files: Vec<String>,
    pub title: Option<String>,
    pub attach: Option<String>,
    pub username: Option<String>,
    pub password: Option<String>,
    pub cwd: Option<PathBuf>,
    pub session_dir: Option<PathBuf>,
    pub daemon_socket: Option<String>,
    pub system_prompt: Option<String>,
    pub append_system_prompt: Vec<String>,
    pub no_session: bool,
    pub autonomous: bool,
    pub offline: bool,
    pub help: bool,
}

fn split_flag(arg: &str) -> (&str, Option<&str>) {
    let has_short_eq = ["-m=", "-s=", "-f=", "-c="]
        .iter()
        .any(|prefix| arg.starts_with(prefix));
    if arg.starts_with("--") || has_short_eq {
        if let Some((flag, value)) = arg.split_once('=') {
            return (flag, Some(value));
        }
    }
    (arg, None)
}

fn take_value(
    args: &[String],
    index: &mut usize,
    eq_value: Option<&str>,
    flag: &str,
) -> Result<String, String> {
    if let Some(value) = eq_value {
        return Ok(value.to_string());
    }
    *index += 1;
    args.get(*index)
        .cloned()
        .ok_or_else(|| format!("{flag} requires a value"))
}

fn reject_inline_value(flag: &str, eq_value: Option<&str>) -> Result<(), String> {
    if eq_value.is_some() {
        return Err(format!("{flag} does not accept a value"));
    }
    Ok(())
}

/// Split an explicit `--model provider/id` selector when `--provider` was omitted.
#[must_use]
pub fn split_model_selector(
    provider: Option<&str>,
    model: Option<&str>,
) -> (Option<String>, Option<String>) {
    let Some(model) = model.filter(|value| !value.is_empty()) else {
        return (provider.map(str::to_string), None);
    };
    if let Some(provider) = provider.filter(|value| !value.is_empty()) {
        return (Some(provider.to_string()), Some(model.to_string()));
    }
    if let Some((prov, id)) = model.split_once('/') {
        if !prov.is_empty() && !id.is_empty() {
            return (Some(prov.to_string()), Some(id.to_string()));
        }
    }
    (None, Some(model.to_string()))
}

fn validate_run_args(parsed: &RunCommandArgs) -> Result<(), String> {
    if parsed.continue_recent && parsed.session.is_some() {
        return Err("--continue and --session cannot be used together".to_string());
    }
    if parsed.fork && !parsed.continue_recent && parsed.session.is_none() {
        return Err("--fork requires --continue or --session".to_string());
    }
    if parsed.no_session && (parsed.continue_recent || parsed.session.is_some() || parsed.fork) {
        return Err(
            "--no-session cannot be combined with --continue, --session, or --fork".to_string(),
        );
    }
    if let Some(url) = &parsed.attach {
        if !url.starts_with("http://") && !url.starts_with("https://") {
            return Err(format!(
                "--attach requires an http:// or https:// URL, got: {url}"
            ));
        }
        if parsed.no_session
            || parsed.session_dir.is_some()
            || parsed.daemon_socket.is_some()
            || parsed.autonomous
            || parsed.system_prompt.is_some()
            || !parsed.append_system_prompt.is_empty()
        {
            return Err(
                "--attach cannot be combined with --no-session, --session-dir, --daemon-socket, --autonomous, --system-prompt, or --append-system-prompt".to_string(),
            );
        }
    }
    Ok(())
}

/// Parse `resec run` CLI arguments.
///
/// # Errors
///
/// Returns a human-readable validation or parsing error when an option value is
/// missing, invalid, unknown, or combined incompatibly.
pub fn parse_run_args(args: &[String]) -> Result<RunCommandArgs, String> {
    let mut parsed = RunCommandArgs::default();
    let mut end_of_options = false;
    let mut index = 0;

    while index < args.len() {
        let arg = args[index].as_str();
        if end_of_options {
            parsed.messages.push(arg.to_string());
            index += 1;
            continue;
        }
        if arg == "--" {
            end_of_options = true;
            index += 1;
            continue;
        }
        if let Some(file_arg) = arg.strip_prefix('@') {
            if file_arg.is_empty() {
                return Err("Empty @file argument".to_string());
            }
            parsed.files.push(file_arg.to_string());
            index += 1;
            continue;
        }
        if !arg.starts_with('-') || arg == "-" {
            parsed.messages.push(arg.to_string());
            index += 1;
            continue;
        }

        let (flag, eq_value) = split_flag(arg);
        match flag {
            "--help" | "-h" => {
                reject_inline_value(flag, eq_value)?;
                parsed.help = true;
            }
            "--continue" | "-c" => {
                reject_inline_value(flag, eq_value)?;
                parsed.continue_recent = true;
            }
            "--session" | "-s" => {
                let value = take_value(args, &mut index, eq_value, flag)?;
                if value.trim().is_empty() {
                    return Err(format!("{flag} requires a non-empty session id or path"));
                }
                parsed.session = Some(value);
            }
            "--fork" => {
                parsed.fork = true;
                if let Some(selector) = eq_value {
                    if selector.trim().is_empty() {
                        return Err("--fork= requires a non-empty session selector".to_string());
                    }
                    if parsed.session.is_none() {
                        parsed.session = Some(selector.to_string());
                    }
                }
            }
            "--format" => {
                let raw = take_value(args, &mut index, eq_value, flag)?;
                parsed.format = match raw.as_str() {
                    "default" => RunFormat::Default,
                    "json" => RunFormat::Json,
                    other => {
                        return Err(format!(
                            "Invalid --format \"{other}\". Valid values: default, json"
                        ));
                    }
                };
            }
            "--json" => {
                reject_inline_value(flag, eq_value)?;
                parsed.format = RunFormat::Json;
            }
            "--agent" => {
                let value = take_value(args, &mut index, eq_value, flag)?;
                if value.trim().is_empty() {
                    return Err("--agent requires a non-empty agent id".to_string());
                }
                parsed.agent = Some(value);
            }
            "--model" | "-m" => {
                parsed.model = Some(take_value(args, &mut index, eq_value, flag)?);
            }
            "--provider" => {
                parsed.provider = Some(take_value(args, &mut index, eq_value, flag)?);
            }
            "--thinking" => {
                let raw = take_value(args, &mut index, eq_value, flag)?;
                let level = parse_thinking_level(&raw).ok_or_else(|| {
                    format!(
                        "Invalid --thinking \"{raw}\". Valid values: {}",
                        crate::args::THINKING_LEVELS.join(", ")
                    )
                })?;
                parsed.thinking = Some(level);
            }
            "--file" | "-f" => {
                parsed
                    .files
                    .push(take_value(args, &mut index, eq_value, flag)?);
            }
            "--title" => {
                parsed.title = Some(take_value(args, &mut index, eq_value, flag)?);
            }
            "--attach" => {
                parsed.attach = Some(take_value(args, &mut index, eq_value, flag)?);
            }
            "--username" => {
                parsed.username = Some(take_value(args, &mut index, eq_value, flag)?);
            }
            "--password" => {
                parsed.password = Some(take_value(args, &mut index, eq_value, flag)?);
            }
            "--cwd" => {
                parsed.cwd = Some(PathBuf::from(take_value(args, &mut index, eq_value, flag)?));
            }
            "--session-dir" => {
                parsed.session_dir =
                    Some(PathBuf::from(take_value(args, &mut index, eq_value, flag)?));
            }
            "--daemon-socket" => {
                parsed.daemon_socket = Some(take_value(args, &mut index, eq_value, flag)?);
            }
            "--system-prompt" => {
                parsed.system_prompt = Some(take_value(args, &mut index, eq_value, flag)?);
            }
            "--append-system-prompt" => {
                parsed
                    .append_system_prompt
                    .push(take_value(args, &mut index, eq_value, flag)?);
            }
            "--no-session" => {
                reject_inline_value(flag, eq_value)?;
                parsed.no_session = true;
            }
            "--autonomous" => {
                reject_inline_value(flag, eq_value)?;
                parsed.autonomous = true;
            }
            "--offline" => {
                reject_inline_value(flag, eq_value)?;
                parsed.offline = true;
            }
            other => return Err(format!("Unknown option for run: {other}")),
        }
        index += 1;
    }

    validate_run_args(&parsed)?;
    Ok(parsed)
}

fn resolve_cwd(explicit: Option<&Path>) -> Result<PathBuf, String> {
    match explicit {
        Some(path) => {
            let expanded = crate::config::expand_tilde_path(&path.to_string_lossy());
            let meta = std::fs::metadata(&expanded)
                .map_err(|error| format!("Cannot use cwd {}: {error}", expanded.display()))?;
            if !meta.is_dir() {
                return Err(format!(
                    "Cannot use cwd {}: not a directory",
                    expanded.display()
                ));
            }
            std::path::absolute(&expanded)
                .map_err(|error| format!("Cannot resolve cwd {}: {error}", expanded.display()))
        }
        None => std::env::current_dir().map_err(|error| error.to_string()),
    }
}

/// Execute `resec run`; returns the process exit code.
#[must_use]
pub fn run_command(args: &[String]) -> i32 {
    let parsed = match parse_run_args(args) {
        Ok(parsed) => parsed,
        Err(error) => {
            eprintln!("Error: {error}");
            return 1;
        }
    };
    if parsed.help {
        if let Some(help) = crate::command_registry::format_command_help(&["run"]) {
            println!("{help}");
        }
        return 0;
    }

    let cwd = match resolve_cwd(parsed.cwd.as_deref()) {
        Ok(cwd) => cwd,
        Err(error) => {
            eprintln!("Error: {error}");
            return 1;
        }
    };
    let agent_dir = crate::config::get_agent_dir();

    let stdin_content =
        crate::piped_stdin::read_piped_stdin(crate::piped_stdin::resolve_stdin_idle_timeout_ms(
            std::env::var(crate::piped_stdin::STDIN_IDLE_TIMEOUT_MS_ENV)
                .ok()
                .as_deref(),
        ));

    let (file_text, initial_images) = if parsed.files.is_empty() {
        (None, Vec::new())
    } else {
        let auto_resize =
            resec_core::settings::SettingsManager::create(&cwd, &agent_dir).get_image_auto_resize();
        match crate::file_processor::process_file_arguments(&parsed.files, &cwd, auto_resize) {
            Ok(processed) => (
                Some(processed.text).filter(|text| !text.is_empty()),
                processed.images,
            ),
            Err(error) => {
                eprintln!("{}", error.message);
                return 1;
            }
        }
    };

    let mut combined_messages = if parsed.messages.is_empty() {
        Vec::new()
    } else {
        vec![parsed.messages.join(" ")]
    };
    let initial_message = crate::initial_message::build_initial_message(
        &mut combined_messages,
        file_text.as_deref(),
        stdin_content.as_deref(),
    )
    .initial_message;

    if initial_message.is_none() && initial_images.is_empty() {
        eprintln!("Error: No prompt provided. Pass a message, --file, or piped stdin.");
        return 1;
    }

    if let Some(base_url) = &parsed.attach {
        let prompt_text = initial_message.as_deref().unwrap_or_default();
        let runtime = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(error) => {
                eprintln!("Error: failed to start async runtime: {error}");
                return 1;
            }
        };
        return match runtime.block_on(attach::run_attached(base_url, &parsed, &cwd, prompt_text)) {
            Ok(code) => code,
            Err(error) => {
                eprintln!("Error: {error:#}");
                1
            }
        };
    }

    let settings = resec_core::settings::SettingsManager::create(&cwd, &agent_dir);
    let telemetry_disabled = crate::mode::telemetry_disabled(&settings);
    let session_dir = parsed
        .session_dir
        .as_deref()
        .map(|path| crate::config::expand_tilde_path(&path.to_string_lossy()))
        .or_else(crate::config::get_session_dir_env_override)
        .or_else(|| settings.get_session_dir());
    let effective_session_dir = session_dir
        .clone()
        .unwrap_or_else(|| agent_dir.join("sessions"));

    let (mut provider, mut model) =
        split_model_selector(parsed.provider.as_deref(), parsed.model.as_deref());
    let mut system_prompt = parsed.system_prompt.clone();

    if let Some(agent_name) = parsed.agent.as_deref() {
        let mut request = SessionContextRequest::new(&cwd, &agent_dir);
        request.role.agent_id = Some(agent_name.to_string());
        request.role.can_spawn = true;
        request.model_selector.clone_from(&parsed.model);
        let assembled = match assemble_session_context_sync(&request, None) {
            Ok(assembled) => assembled,
            Err(error) => {
                eprintln!("Error: {error}");
                return 1;
            }
        };
        if system_prompt.is_none() {
            system_prompt = Some(assembled.system_prompt().to_string());
        }
        if model.is_none() {
            if let Some(agent_model) = &assembled.agent.model {
                if provider.is_none() && !agent_model.provider_id.is_empty() {
                    provider = Some(agent_model.provider_id.clone());
                }
                if !agent_model.model.is_empty() {
                    model = Some(agent_model.model.clone());
                }
            }
        }
    }

    let mut session = SessionOptions {
        no_session: parsed.no_session,
        session_dir,
        title: parsed.title.clone(),
        cwd_from_flag: parsed.cwd.is_some(),
        ..SessionOptions::default()
    };
    if parsed.fork {
        if let Some(selector) = &parsed.session {
            session.fork = Some(selector.clone());
        } else if let Some(path) = resec_core::session::discovery::find_most_recent_session_for_cwd(
            &effective_session_dir,
            &cwd,
        ) {
            session.fork = Some(path.display().to_string());
        } else {
            eprintln!(
                "Error: No recent session found for {} to fork",
                cwd.display()
            );
            return 1;
        }
    } else {
        session.continue_recent = parsed.continue_recent;
        session.resume.clone_from(&parsed.session);
    }

    let app_mode = match parsed.format {
        RunFormat::Default => AppMode::Print,
        RunFormat::Json => AppMode::Json,
    };
    let options = RunOptions {
        app_mode,
        config: RuntimeConfig {
            cwd,
            agent_dir,
            session_dir: session.session_dir.clone(),
            provider,
            model,
            system_prompt,
            append_system_prompt: parsed.append_system_prompt.clone(),
            thinking: parsed.thinking,
            autonomous: parsed
                .autonomous
                .then(crate::args::AutonomousConfig::default),
            execution_mode: Some(app_mode),
            telemetry_disabled,
            ..RuntimeConfig::default()
        },
        session,
        messages: combined_messages,
        file_args: parsed.files.clone(),
        daemon_socket: parsed.daemon_socket.clone(),
        list_models: None,
        initial_message,
        initial_images,
        verbose: false,
        offline: parsed.offline,
        agents_view_requested: false,
        attach_agent: None,
    };

    match crate::print_runtime::PrintRuntime.run(&options) {
        Ok(code) => code,
        Err(missing) => {
            eprintln!("Error: {}", missing.error_message());
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn parses_all_run_flags_short_aliases_equals_and_at_files() {
        let parsed = parse_run_args(&args(&[
            "-c",
            "--fork",
            "--format=json",
            "--agent",
            "explore",
            "-m",
            "anthropic/claude-sonnet-4-5",
            "-f",
            "first.txt",
            "@second.txt",
            "--title",
            "Check build",
            "--cwd",
            "/repo",
            "--",
            "--not-a-flag",
            "run",
        ]))
        .expect("valid run args");

        assert!(parsed.continue_recent);
        assert!(parsed.fork);
        assert_eq!(parsed.format, RunFormat::Json);
        assert_eq!(parsed.agent.as_deref(), Some("explore"));
        assert_eq!(parsed.model.as_deref(), Some("anthropic/claude-sonnet-4-5"));
        assert_eq!(parsed.files, vec!["first.txt", "second.txt"]);
        assert_eq!(parsed.title.as_deref(), Some("Check build"));
        assert_eq!(parsed.cwd, Some(PathBuf::from("/repo")));
        assert_eq!(parsed.messages, vec!["--not-a-flag", "run"]);
    }

    #[test]
    fn validates_attach_fork_and_conflicting_flags() {
        let no_target_fork = parse_run_args(&args(&["--fork", "hi"])).unwrap_err();
        assert!(
            no_target_fork.contains("--fork requires"),
            "{no_target_fork}"
        );

        let inline_fork = parse_run_args(&args(&["--fork=sess-1", "hi"])).expect("fork=id parses");
        assert!(inline_fork.fork);
        assert_eq!(inline_fork.session.as_deref(), Some("sess-1"));

        let both = parse_run_args(&args(&["--continue", "-s", "sess-1", "hi"])).unwrap_err();
        assert!(both.contains("--continue"), "{both}");

        let no_sess_conflict =
            parse_run_args(&args(&["--no-session", "--continue", "hi"])).unwrap_err();
        assert!(
            no_sess_conflict.contains("--no-session"),
            "{no_sess_conflict}"
        );

        let bad_url =
            parse_run_args(&args(&["--attach", "ftp://localhost:4096", "hi"])).unwrap_err();
        assert!(bad_url.contains("http://"), "{bad_url}");

        let attach_conflict = parse_run_args(&args(&[
            "--attach",
            "http://127.0.0.1:4096",
            "--no-session",
            "hi",
        ]))
        .unwrap_err();
        assert!(attach_conflict.contains("--attach"), "{attach_conflict}");

        let bad_format = parse_run_args(&args(&["--format", "yaml", "hi"])).unwrap_err();
        assert!(bad_format.contains("Invalid --format"), "{bad_format}");
    }

    #[test]
    fn split_model_selector_handles_provider_prefixed_and_bare_ids() {
        assert_eq!(
            split_model_selector(None, Some("anthropic/claude-sonnet-4-5")),
            (
                Some("anthropic".to_string()),
                Some("claude-sonnet-4-5".to_string())
            )
        );
        assert_eq!(
            split_model_selector(None, Some("openrouter/openai/gpt-4o")),
            (
                Some("openrouter".to_string()),
                Some("openai/gpt-4o".to_string())
            )
        );
        assert_eq!(
            split_model_selector(Some("openai"), Some("gpt-4o")),
            (Some("openai".to_string()), Some("gpt-4o".to_string()))
        );
        assert_eq!(
            split_model_selector(None, Some("gpt-4o")),
            (None, Some("gpt-4o".to_string()))
        );
        assert_eq!(
            split_model_selector(None, Some("/leading")),
            (None, Some("/leading".to_string()))
        );
    }
}
