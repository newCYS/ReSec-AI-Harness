//! `resec models [provider]`: list all available models, optionally filtered
//! by provider, or formatted as JSON.

use std::path::{Path, PathBuf};

use resec_core::auth::AuthStorage;
use resec_core::models::ModelRegistry;

/// The parsed arguments for `resec models`.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ModelsCommandArgs {
    pub provider: Option<String>,
    pub json: bool,
    pub available: bool,
    pub help: bool,
    pub agent_dir: Option<PathBuf>,
}

/// Parse command arguments for `resec models`.
#[must_use]
pub fn parse_models_args(args: &[String]) -> ModelsCommandArgs {
    let mut parsed = ModelsCommandArgs::default();
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--json" => parsed.json = true,
            "--available" => parsed.available = true,
            "--all" => {} // Default behavior is all catalog models unless --available is passed
            "--help" | "-h" => parsed.help = true,
            "--agent-dir" => {
                if let Some(dir) = iter.next() {
                    parsed.agent_dir = Some(PathBuf::from(dir));
                }
            }
            other if !other.starts_with('-') && parsed.provider.is_none() => {
                parsed.provider = Some(other.to_string());
            }
            _ => {}
        }
    }
    parsed
}

/// Help text for `resec models`.
#[must_use]
pub fn models_help_text() -> &'static str {
    "Usage:\n  resec models [provider] [--json] [--available]\n\nList all available models.\n\nOptions:\n  --json       Print models as JSON array\n  --available  Filter only models with configured authentication\n"
}

/// Run `resec models` with the global configuration.
#[must_use]
pub fn run_models_command(args: &[String]) -> i32 {
    let agent_dir = crate::config::get_agent_dir();
    let (code, output) = run_models_command_with_dir(args, &agent_dir);
    if !output.is_empty() {
        if code == 0 {
            print!("{output}");
        } else {
            eprint!("{output}");
        }
    }
    code
}

/// Run `resec models` against a specified agent directory.
#[must_use]
pub fn run_models_command_with_dir(args: &[String], agent_dir: &Path) -> (i32, String) {
    let parsed = parse_models_args(args);
    if parsed.help {
        return (0, models_help_text().to_string());
    }

    let effective_dir = parsed.agent_dir.as_deref().unwrap_or(agent_dir);
    let auth = AuthStorage::create(effective_dir);
    let registry = ModelRegistry::create(auth, effective_dir.join("models.json"));

    let models = if parsed.available {
        registry.get_available()
    } else {
        registry.get_all().iter().collect()
    };

    let mut formatted: Vec<String> = models
        .into_iter()
        .filter(|m| {
            parsed
                .provider
                .as_deref()
                .is_none_or(|p| m.provider.eq_ignore_ascii_case(p))
        })
        .map(|m| format!("{}/{}", m.provider, m.id))
        .collect();

    formatted.sort();
    formatted.dedup();

    if parsed.json {
        let json = serde_json::to_string_pretty(&formatted).unwrap_or_else(|_| "[]".to_string());
        (0, format!("{json}\n"))
    } else if formatted.is_empty() {
        (0, String::new())
    } else {
        let mut output = formatted.join("\n");
        output.push('\n');
        (0, output)
    }
}
