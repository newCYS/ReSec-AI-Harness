//! `resec auth <login|list|logout>`: manage integrations and credentials.

use std::collections::BTreeMap;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use resec_core::auth::{AuthCredential, AuthStorage};

/// An authenticated connection belonging to an integration.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthConnection {
    #[serde(rename = "type")]
    pub connection_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// An authenticated integration with its connections.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuthIntegration {
    pub id: String,
    pub name: String,
    pub connections: Vec<AuthConnection>,
}

struct DisplayRow {
    integration: String,
    source: String,
    conn_type: &'static str,
}

/// Returns the user-facing display name for a known provider identifier.
#[must_use]
pub fn provider_display_name(provider_id: &str) -> String {
    match provider_id {
        "anthropic" => "Anthropic".to_string(),
        "amazon-bedrock" => "Amazon Bedrock".to_string(),
        "azure-openai-responses" => "Azure OpenAI Responses".to_string(),
        "cerebras" => "Cerebras".to_string(),
        "cloudflare-ai-gateway" => "Cloudflare AI Gateway".to_string(),
        "cloudflare-workers-ai" => "Cloudflare Workers AI".to_string(),
        "deepseek" => "DeepSeek".to_string(),
        "fireworks" => "Fireworks".to_string(),
        "google" => "Google Gemini".to_string(),
        "google-vertex" => "Google Vertex AI".to_string(),
        "groq" => "Groq".to_string(),
        "huggingface" => "Hugging Face".to_string(),
        "kimi-coding" => "Kimi For Coding".to_string(),
        "mistral" => "Mistral".to_string(),
        "minimax" => "MiniMax".to_string(),
        "minimax-cn" => "MiniMax (China)".to_string(),
        "moonshotai" => "Moonshot AI".to_string(),
        "moonshotai-cn" => "Moonshot AI (China)".to_string(),
        "opencode" => "OpenCode Zen".to_string(),
        "opencode-go" => "OpenCode Go".to_string(),
        "openai" => "OpenAI".to_string(),
        "openrouter" => "OpenRouter".to_string(),
        "resec-traces" => "ReSec AI Traces".to_string(),
        "prime-inference" => "Prime Inference".to_string(),
        "vercel-ai-gateway" => "Vercel AI Gateway".to_string(),
        "xai" => "xAI (Grok)".to_string(),
        "zai" => "ZAI".to_string(),
        "xiaomi" => "Xiaomi MiMo".to_string(),
        "github-copilot" => "GitHub Copilot".to_string(),
        other => {
            let mut chars = other.chars();
            match chars.next() {
                None => String::new(),
                Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
            }
        }
    }
}

/// Normalize an integration/provider name or alias to canonical ID.
#[must_use]
pub fn resolve_provider_id(target: &str) -> String {
    let lower = target.to_ascii_lowercase().replace([' ', '_'], "-");
    match lower.as_str() {
        "google" | "google-gemini" | "gemini" => "google".to_string(),
        "anthropic" | "claude" => "anthropic".to_string(),
        "openai" | "chatgpt" | "gpt" => "openai".to_string(),
        "vertex" | "google-vertex" | "vertex-ai" => "google-vertex".to_string(),
        "copilot" | "github-copilot" => "github-copilot".to_string(),
        _ => lower,
    }
}

/// Gather all authenticated integrations from stored credentials and environment variables.
#[must_use]
pub fn gather_authenticated_integrations(agent_dir: &Path) -> Vec<AuthIntegration> {
    let auth = AuthStorage::create(agent_dir);
    let stored_data = auth.get_all();
    let mut map: BTreeMap<String, (String, Vec<AuthConnection>)> = BTreeMap::new();

    // 1. Stored credentials
    for provider_id in stored_data.keys() {
        let display = provider_display_name(&provider_id);
        let cred = stored_data.credential(&provider_id);
        let label = match cred {
            Some(AuthCredential::ApiKey { .. }) => "stored API key".to_string(),
            Some(AuthCredential::Oauth { .. }) => "OAuth token".to_string(),
            Some(AuthCredential::McpStaticToken { .. }) => "MCP static token".to_string(),
            None => "stored".to_string(),
        };
        let entry = map
            .entry(provider_id.clone())
            .or_insert_with(|| (display, Vec::new()));
        entry.1.push(AuthConnection {
            connection_type: "credential".to_string(),
            id: Some(provider_id.clone()),
            label: Some(label),
            name: None,
        });
    }

    // 2. Environment variables for known providers
    let known_providers = [
        "google",
        "anthropic",
        "openai",
        "github-copilot",
        "google-vertex",
        "groq",
        "mistral",
        "deepseek",
        "cerebras",
        "xai",
        "openrouter",
        "prime-inference",
        "cloudflare-ai-gateway",
        "cloudflare-workers-ai",
        "azure-openai-responses",
        "fireworks",
        "huggingface",
        "kimi-coding",
        "minimax",
        "minimax-cn",
        "moonshotai",
        "moonshotai-cn",
        "opencode",
        "opencode-go",
        "vercel-ai-gateway",
        "zai",
        "xiaomi",
    ];
    for provider_id in known_providers {
        if let Some(env_keys) = resec_ai::auth::find_env_keys(provider_id) {
            for env_var in env_keys {
                let display = provider_display_name(provider_id);
                let entry = map
                    .entry(provider_id.to_string())
                    .or_insert_with(|| (display, Vec::new()));
                if !entry.1.iter().any(|c| c.name.as_deref() == Some(&env_var)) {
                    entry.1.push(AuthConnection {
                        connection_type: "environment".to_string(),
                        id: None,
                        label: None,
                        name: Some(env_var),
                    });
                }
            }
        }
    }

    map.into_iter()
        .filter(|(_, (_, conns))| !conns.is_empty())
        .map(|(id, (name, connections))| AuthIntegration {
            id,
            name,
            connections,
        })
        .collect()
}

/// Help text for `resec auth`.
#[must_use]
pub fn auth_help_text() -> &'static str {
    "Usage:\n  resec auth <login|list|logout>\n\nManage integrations and credentials.\n\nCommands:\n  login   Connect an integration\n  list    List integrations and credentials\n  logout  Log out of a saved account\n"
}

/// Help text for `resec auth list`.
#[must_use]
pub fn auth_list_help_text() -> &'static str {
    "Usage:\n  resec auth list [--format default|json]\n\nList integrations and credentials.\n\nOptions:\n  --format <format>  Output format (default, json)\n"
}

/// Help text for `resec auth login`.
#[must_use]
pub fn auth_login_help_text() -> &'static str {
    "Usage:\n  resec auth login [target] [--method <method>] [--key <key>]\n\nConnect an integration.\n\nOptions:\n  --method <method>  Authentication method (key, oauth)\n  --key <key>        API key to save\n"
}

/// Help text for `resec auth logout`.
#[must_use]
pub fn auth_logout_help_text() -> &'static str {
    "Usage:\n  resec auth logout [target] [credential]\n\nLog out of a saved account.\n"
}

/// Run `resec auth` with global configuration.
#[must_use]
pub fn run_auth_command(args: &[String]) -> i32 {
    let agent_dir = crate::config::get_agent_dir();
    let (code, output) = run_auth_command_with_dir(args, &agent_dir);
    if !output.is_empty() {
        if code == 0 {
            print!("{output}");
        } else {
            eprint!("{output}");
        }
    }
    code
}

/// Run `resec auth` against a specified agent directory.
#[must_use]
pub fn run_auth_command_with_dir(args: &[String], agent_dir: &Path) -> (i32, String) {
    if args.is_empty() {
        return (0, auth_help_text().to_string());
    }

    let subcommand = args[0].as_str();
    let rest = &args[1..];

    match subcommand {
        "list" => run_auth_list(rest, agent_dir),
        "login" => run_auth_login(rest, agent_dir),
        "logout" => run_auth_logout(rest, agent_dir),
        "--help" | "-h" | "help" => (0, auth_help_text().to_string()),
        other => (
            1,
            format!("Error: Unknown auth command '{other}'. Run 'resec help auth' for usage.\n"),
        ),
    }
}

fn run_auth_list(args: &[String], agent_dir: &Path) -> (i32, String) {
    let mut json = false;
    let mut custom_dir: Option<PathBuf> = None;

    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--format" => {
                if let Some(format) = iter.next() {
                    if format == "json" {
                        json = true;
                    }
                }
            }
            "--json" => json = true,
            "--agent-dir" => {
                if let Some(dir) = iter.next() {
                    custom_dir = Some(PathBuf::from(dir));
                }
            }
            "--help" | "-h" => return (0, auth_list_help_text().to_string()),
            _ => {}
        }
    }

    let effective_dir = custom_dir.as_deref().unwrap_or(agent_dir);
    let integrations = gather_authenticated_integrations(effective_dir);

    if json {
        let text = serde_json::to_string_pretty(&integrations).unwrap_or_else(|_| "[]".to_string());
        return (0, format!("{text}\n"));
    }

    let mut rows = Vec::new();
    for integration in &integrations {
        for conn in &integration.connections {
            let (source, conn_type) = if conn.connection_type == "credential" {
                (
                    conn.label
                        .clone()
                        .unwrap_or_else(|| "stored API key".to_string()),
                    "stored",
                )
            } else {
                (
                    conn.name
                        .clone()
                        .unwrap_or_else(|| "environment".to_string()),
                    "environment",
                )
            };
            rows.push(DisplayRow {
                integration: integration.name.clone(),
                source,
                conn_type,
            });
        }
    }

    if rows.is_empty() {
        return (0, "No authenticated integrations\n".to_string());
    }

    let max_integration_len = rows.iter().map(|r| r.integration.len()).max().unwrap_or(0);
    let width = (max_integration_len + 2).max(18);

    let mut lines = Vec::new();
    for row in &rows {
        let pad1 = " ".repeat(width.saturating_sub(row.integration.len()));
        let pad2 = " ".repeat(28usize.saturating_sub(row.source.len()));
        lines.push(format!(
            "{}{}{}{}{}",
            row.integration, pad1, row.source, pad2, row.conn_type
        ));
    }

    (0, format!("{}\n", lines.join("\n")))
}

fn run_auth_login(args: &[String], agent_dir: &Path) -> (i32, String) {
    let mut target: Option<String> = None;
    let mut method: Option<String> = None;
    let mut key: Option<String> = None;
    let mut custom_dir: Option<PathBuf> = None;

    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--method" => {
                if let Some(m) = iter.next() {
                    method = Some(m.clone());
                }
            }
            "--key" => {
                if let Some(k) = iter.next() {
                    key = Some(k.clone());
                }
            }
            "--answer" => {
                if let Some(ans) = iter.next() {
                    if let Some(k) = ans.strip_prefix("key=") {
                        key = Some(k.to_string());
                    } else if let Some(k) = ans.strip_prefix("api_key=") {
                        key = Some(k.to_string());
                    }
                }
            }
            "--agent-dir" => {
                if let Some(dir) = iter.next() {
                    custom_dir = Some(PathBuf::from(dir));
                }
            }
            "--help" | "-h" => return (0, auth_login_help_text().to_string()),
            other if !other.starts_with('-') && target.is_none() => {
                target = Some(other.to_string());
            }
            _ => {}
        }
    }

    let effective_dir = custom_dir.as_deref().unwrap_or(agent_dir);

    let Some(target) = target else {
        if !std::io::stdin().is_terminal() {
            return (
                1,
                "Error: Pass an integration ID or name when running without an interactive terminal\n"
                    .to_string(),
            );
        }
        return (
            1,
            "Error: Interactive account selection requires an interactive terminal.\n".to_string(),
        );
    };

    let target_id = resolve_provider_id(&target);
    let display = provider_display_name(&target_id);

    if let Some(api_key) = key {
        if api_key.trim().is_empty() {
            return (
                1,
                format!("Error: Failed to save API key for {display}: API key cannot be empty.\n"),
            );
        }

        let mut auth = AuthStorage::create(effective_dir);
        auth.set(
            &target_id,
            AuthCredential::ApiKey {
                key: api_key,
                prime_team: None,
            },
        );

        if let Some(err) = auth.drain_errors().pop() {
            return (1, format!("Error: Could not save the API key: {err}\n"));
        }

        let auth_path = effective_dir.join("auth.json");
        return (
            0,
            format!(
                "Saved API key for {display}. Credentials saved to {}\n",
                auth_path.display()
            ),
        );
    }

    if method.as_deref() == Some("oauth") {
        if target_id == "google" {
            return (
                1,
                "Error: Google OAuth requires client_id and client_secret configured in settings or environment.\n"
                    .to_string(),
            );
        }
        return (
            1,
            format!("Error: OAuth login for {display} is not supported from this command line.\n"),
        );
    }

    if !std::io::stdin().is_terminal() {
        return (
            1,
            "Error: Pass --key <API_KEY> or --answer key=<API_KEY> when running without an interactive terminal\n"
                .to_string(),
        );
    }

    (
        1,
        format!("Error: Please provide --key <API_KEY> to authenticate with {display}.\n"),
    )
}

fn run_auth_logout(args: &[String], agent_dir: &Path) -> (i32, String) {
    let mut target: Option<String> = None;
    let mut custom_dir: Option<PathBuf> = None;

    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--agent-dir" => {
                if let Some(dir) = iter.next() {
                    custom_dir = Some(PathBuf::from(dir));
                }
            }
            "--help" | "-h" => return (0, auth_logout_help_text().to_string()),
            other if !other.starts_with('-') && target.is_none() => {
                target = Some(other.to_string());
            }
            _ => {}
        }
    }

    let effective_dir = custom_dir.as_deref().unwrap_or(agent_dir);

    let Some(target) = target else {
        if !std::io::stdin().is_terminal() {
            return (
                1,
                "Error: Pass an integration ID or name when running without an interactive terminal\n"
                    .to_string(),
            );
        }
        return (
            1,
            "Error: Pass an integration ID or name to log out.\n".to_string(),
        );
    };

    let target_id = resolve_provider_id(&target);
    let display = provider_display_name(&target_id);

    let mut auth = AuthStorage::create(effective_dir);
    if auth.get_all().get(&target_id).is_none() {
        return (0, format!("{display} is not configured.\n"));
    }

    auth.logout(&target_id);
    if let Some(err) = auth.drain_errors().pop() {
        return (1, format!("Error: Logout failed: {err}\n"));
    }

    (
        0,
        format!(
            "Removed stored API key for {display}. Environment variables and models.json config are unchanged.\n"
        ),
    )
}
