//! Typed `resec.json` / `opencode.json` configuration schema, JSON Schema
//! generation, and unknown-key warning preservation.

pub mod model;
pub mod permission;
pub mod provider;
pub mod sections;

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::de;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use thiserror::Error;

pub use model::{ModelSelection, WebSearchConfig};
pub use permission::{
    PermissionConfig, PermissionEffect, PermissionEntryValue, PermissionOrderMap,
    PermissionRuleConfig, PolicyAction, PolicyConfig, PolicyEffect,
};
pub use provider::{
    ModelCapabilitiesConfig, ModelCostCache, ModelCostConfig, ModelCostEntry, ModelCostTier,
    ModelLimitConfig, ModelReasoningBudget, ModelReasoningConfig, ModelVariantConfig,
    ProviderConfig, ProviderModelConfig, ProviderRequestOverlay,
};
pub use sections::{
    AgentConfig, AgentModeConfig, CommandConfig, CompactionBuffer, CompactionConfig,
    CompactionKeepConfig, EnterpriseConfig, ExperimentalConfig, ExperimentalImageGenerate,
    FormatterConfig, FormatterEntryConfig, KeybindsConfig, LocationIdleTimeout, LspConfig,
    LspServerConfig, McpConfig, McpOAuthConfig, McpOAuthSettings, McpProtocol, McpServerConfig,
    McpTimeoutConfig, McpTimeoutInput, McpV2Config, MediaConfig, MediaImageConfig, PluginSpec,
    ReferenceEntry, ServerConfig, ToolOutputConfig, WarmingConfig, WatcherConfig, WorktreeConfig,
};

/// Session sharing policy. In ReSec AI (master plan D6), external sharing is always
/// disabled; non-disabled values parsed from imported `opencode.json` emit a warning and
/// clamp to [`ShareMode::Disabled`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ShareMode {
    Manual,
    Auto,
    #[default]
    Disabled,
}

/// Update-check policy (`"disable"`, `"notify"`, `"auto"`, or legacy `bool`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
#[schemars(with = "AutoupdateSchema")]
pub enum AutoupdateMode {
    Disable,
    Notify,
    Auto,
}

#[derive(JsonSchema)]
#[schemars(untagged)]
#[allow(dead_code)]
enum AutoupdateSchema {
    String(AutoupdateStringSchema),
    LegacyBool(bool),
}

#[derive(JsonSchema)]
#[allow(dead_code)]
enum AutoupdateStringSchema {
    #[schemars(rename = "disable")]
    Disable,
    #[schemars(rename = "notify")]
    Notify,
    #[schemars(rename = "auto")]
    Auto,
}

impl<'de> Deserialize<'de> for AutoupdateMode {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Helper {
            Bool(bool),
            Text(String),
        }

        match Helper::deserialize(deserializer)? {
            Helper::Bool(false) => Ok(Self::Disable),
            Helper::Bool(true) => Ok(Self::Auto),
            Helper::Text(s) => match s.as_str() {
                "disable" | "disabled" => Ok(Self::Disable),
                "notify" => Ok(Self::Notify),
                "auto" => Ok(Self::Auto),
                other => Err(de::Error::custom(format!(
                    "invalid autoupdate value '{other}': expected disable, notify, auto, or boolean"
                ))),
            },
        }
    }
}

/// Top-level `resec.json` / `opencode.json` configuration document.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, JsonSchema)]
pub struct ResecConfig {
    #[serde(default, rename = "$schema", skip_serializing_if = "Option::is_none")]
    pub schema_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shell: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<ModelSelection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub small_model: Option<ModelSelection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_agent: Option<String>,
    #[serde(
        default,
        alias = "providers",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub provider: BTreeMap<String, ProviderConfig>,
    #[serde(default, alias = "agents", skip_serializing_if = "BTreeMap::is_empty")]
    pub agent: BTreeMap<String, AgentConfig>,
    #[serde(
        default,
        alias = "commands",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub command: BTreeMap<String, CommandConfig>,
    #[serde(
        default,
        alias = "permissions",
        skip_serializing_if = "Option::is_none"
    )]
    pub permission: Option<PermissionConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub policies: Vec<PolicyConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp: Option<McpConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keybinds: Option<KeybindsConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub theme: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub formatter: Option<FormatterConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lsp: Option<LspConfig>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub instructions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub skills: Vec<String>,
    #[serde(default, alias = "plugins", skip_serializing_if = "Vec::is_empty")]
    pub plugin: Vec<PluginSpec>,
    #[serde(default)]
    pub share: ShareMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enterprise: Option<EnterpriseConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<ServerConfig>,
    #[serde(default, alias = "update", skip_serializing_if = "Option::is_none")]
    pub autoupdate: Option<AutoupdateMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub experimental: Option<ExperimentalConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,
    #[serde(default, alias = "snapshot", skip_serializing_if = "Option::is_none")]
    pub snapshots: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub watcher: Option<WatcherConfig>,
    #[serde(default, alias = "attachment", skip_serializing_if = "Option::is_none")]
    pub media: Option<MediaConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_output: Option<ToolOutputConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compaction: Option<CompactionConfig>,
    #[serde(
        default,
        alias = "reference",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub references: BTreeMap<String, ReferenceEntry>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub websearch: Option<WebSearchConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worktree: Option<WorktreeConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warming: Option<WarmingConfig>,
    #[serde(flatten, default, skip_serializing_if = "BTreeMap::is_empty")]
    pub unknown: BTreeMap<String, Value>,
}

/// Non-fatal diagnostic emitted while parsing a configuration document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigWarning {
    pub path: String,
    pub message: String,
}

/// Fatal configuration schema error.
#[derive(Debug, Error)]
pub enum ConfigSchemaError {
    #[error("Configuration root must be a JSON object")]
    RootNotObject,
    #[error("Invalid model selection reference '{0}' (expected providerID/modelID[#variant])")]
    InvalidModelRef(String),
    #[error("Failed to parse configuration JSON: {0}")]
    Json(#[from] serde_json::Error),
}

/// Generate the published JSON Schema document for [`ResecConfig`].
#[must_use]
pub fn config_json_schema() -> Value {
    let schema = schemars::schema_for!(ResecConfig);
    serde_json::to_value(schema).unwrap_or(Value::Null)
}

/// Parse a JSON configuration string into [`ResecConfig`], preserving unknown keys,
/// enforcing `share = "disabled"` (D6), and returning non-fatal [`ConfigWarning`]s.
///
/// # Errors
///
/// Returns [`ConfigSchemaError`] if JSON syntax fails, root is not an object, or typed
/// fields fail schema validation.
pub fn parse_config_str(raw: &str) -> Result<(ResecConfig, Vec<ConfigWarning>), ConfigSchemaError> {
    let value: Value = serde_json::from_str(raw)?;
    parse_config_value(value)
}

/// Parse a JSON [`Value`] into [`ResecConfig`], preserving unknown keys, enforcing
/// `share = "disabled"` (D6), and returning non-fatal [`ConfigWarning`]s.
///
/// # Errors
///
/// Returns [`ConfigSchemaError`] if `value` is not an object or typed fields fail validation.
pub fn parse_config_value(
    value: Value,
) -> Result<(ResecConfig, Vec<ConfigWarning>), ConfigSchemaError> {
    if !value.is_object() {
        return Err(ConfigSchemaError::RootNotObject);
    }

    let mut cfg: ResecConfig = serde_json::from_value(value)?;
    let mut warnings = Vec::new();

    if cfg.share != ShareMode::Disabled {
        warnings.push(ConfigWarning {
            path: String::from("$.share"),
            message: String::from(
                "Session sharing is disabled in ReSec AI; clamping `share` to \"disabled\"",
            ),
        });
        cfg.share = ShareMode::Disabled;
    }

    collect_unknown_warnings("$", &cfg.unknown, &mut warnings);
    for (name, prov) in &cfg.provider {
        let p_path = format!("$.provider.{name}");
        collect_unknown_warnings(&p_path, &prov.unknown, &mut warnings);
        for (model_id, model_cfg) in &prov.models {
            collect_unknown_warnings(
                &format!("{p_path}.models.{model_id}"),
                &model_cfg.unknown,
                &mut warnings,
            );
            for (idx, variant) in model_cfg.variants.iter().enumerate() {
                collect_unknown_warnings(
                    &format!("{p_path}.models.{model_id}.variants[{idx}]"),
                    &variant.unknown,
                    &mut warnings,
                );
            }
        }
    }
    for (name, agent) in &cfg.agent {
        let a_path = format!("$.agent.{name}");
        collect_unknown_warnings(&a_path, &agent.unknown, &mut warnings);
        if let Some(ref req) = agent.request {
            collect_unknown_warnings(&format!("{a_path}.request"), &req.unknown, &mut warnings);
        }
    }
    for (name, cmd) in &cfg.command {
        collect_unknown_warnings(&format!("$.command.{name}"), &cmd.unknown, &mut warnings);
    }
    if let Some(ref server) = cfg.server {
        collect_unknown_warnings("$.server", &server.unknown, &mut warnings);
    }
    if let Some(ref exp) = cfg.experimental {
        collect_unknown_warnings("$.experimental", &exp.unknown, &mut warnings);
    }
    if let Some(ref comp) = cfg.compaction {
        collect_unknown_warnings("$.compaction", &comp.unknown, &mut warnings);
    }
    if let Some(ref media) = cfg.media {
        collect_unknown_warnings("$.media", &media.unknown, &mut warnings);
    }
    if let Some(ref watcher) = cfg.watcher {
        collect_unknown_warnings("$.watcher", &watcher.unknown, &mut warnings);
    }
    if let Some(ref tool_output) = cfg.tool_output {
        collect_unknown_warnings("$.tool_output", &tool_output.unknown, &mut warnings);
    }

    for warn in &warnings {
        tracing::warn!(path = %warn.path, "{}", warn.message);
    }

    Ok((cfg, warnings))
}

fn collect_unknown_warnings(
    prefix: &str,
    unknown: &BTreeMap<String, Value>,
    warnings: &mut Vec<ConfigWarning>,
) {
    for key in unknown.keys() {
        warnings.push(ConfigWarning {
            path: format!("{prefix}.{key}"),
            message: format!("Unknown configuration key '{key}' preserved"),
        });
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn schema_generation_covers_all_required_sections() {
        let schema = config_json_schema();
        let props = schema
            .get("properties")
            .and_then(Value::as_object)
            .expect("root schema properties");

        for expected_key in [
            "$schema",
            "provider",
            "model",
            "small_model",
            "agent",
            "command",
            "permission",
            "mcp",
            "keybinds",
            "theme",
            "formatter",
            "lsp",
            "instructions",
            "plugin",
            "share",
            "server",
            "autoupdate",
            "experimental",
        ] {
            assert!(
                props.contains_key(expected_key),
                "missing property '{expected_key}' in config JSON Schema"
            );
        }
    }

    #[test]
    fn parses_full_opencode_and_resec_config_preserving_unknown_keys() {
        let raw = serde_json::to_string(&json!({
            "$schema": "https://resec.dev/schema.json",
            "model": "anthropic/claude-sonnet-4#high",
            "small_model": { "providerID": "openai", "model": "gpt-4o-mini" },
            "theme": "tokyo-night",
            "share": "auto",
            "autoupdate": "notify",
            "instructions": ["AGENTS.md", "docs/*.md"],
            "keybinds": { "leader": "ctrl+x", "app_exit": "ctrl+c" },
            "formatter": {
                "rustfmt": { "command": ["rustfmt"], "extensions": [".rs"] }
            },
            "plugin": [
                "@resec/sample-plugin",
                { "package": "@resec/opts", "options": { "strict": true } }
            ],
            "server": { "hostname": "127.0.0.1", "port": 4096, "mdns": true, "cors": ["http://localhost:3000"] },
            "experimental": { "schedules": true, "subagent_depth": 2 },
            "provider": {
                "anthropic": {
                    "baseURL": "https://api.anthropic.com",
                    "models": {
                        "claude-sonnet-4": { "limit": { "context": 200_000, "output": 8192 }, "futureModelOpt": 42 }
                    },
                    "futureProviderOpt": "kept"
                }
            },
            "agent": {
                "security": {
                    "mode": "subagent",
                    "model": "anthropic/claude-sonnet-4",
                    "color": "#FF5733",
                    "steps": 12,
                    "tools": { "shell": true },
                    "futureAgentFlag": true
                }
            },
            "command": {
                "review": { "template": "Review $ARGUMENTS", "subagent": true }
            },
            "mcp": {
                "local_fs": { "type": "local", "command": ["npx", "mcp-fs"] },
                "remote_api": { "type": "remote", "url": "https://mcp.example.com", "oauth": false }
            },
            "futureTopLevelKey": { "nested": [1, 2, 3] }
        }))
        .expect("serialize test config");

        let (cfg, warnings) = parse_config_str(&raw).expect("parse config");

        assert_eq!(
            cfg.model.as_ref().map(ModelSelection::to_short_string),
            Some(String::from("anthropic/claude-sonnet-4#high"))
        );
        assert_eq!(
            cfg.small_model.as_ref().map(|m| m.provider_id.as_str()),
            Some("openai")
        );
        assert_eq!(cfg.share, ShareMode::Disabled);
        assert_eq!(cfg.autoupdate, Some(AutoupdateMode::Notify));
        assert_eq!(cfg.theme.as_deref(), Some("tokyo-night"));
        assert_eq!(cfg.server.as_ref().and_then(|s| s.port), Some(4096));
        assert_eq!(
            cfg.experimental.as_ref().and_then(|e| e.subagent_depth),
            Some(2)
        );
        assert_eq!(cfg.plugin.len(), 2);
        assert_eq!(cfg.mcp.as_ref().map(|m| m.servers().len()), Some(2));

        let warning_paths: Vec<&str> = warnings.iter().map(|w| w.path.as_str()).collect();
        assert!(warning_paths.contains(&"$.share"));
        assert!(warning_paths.contains(&"$.futureTopLevelKey"));
        assert!(warning_paths.contains(&"$.provider.anthropic.futureProviderOpt"));
        assert!(
            warning_paths.contains(&"$.provider.anthropic.models.claude-sonnet-4.futureModelOpt")
        );
        assert!(warning_paths.contains(&"$.agent.security.futureAgentFlag"));

        let round_trip = serde_json::to_value(&cfg).expect("round-trip serialize");
        assert_eq!(
            round_trip.get("futureTopLevelKey"),
            Some(&json!({ "nested": [1, 2, 3] }))
        );
    }

    #[test]
    fn permission_rules_preserve_insertion_order_and_v1_aliases() {
        let raw = r#"{
            "permissions": {
                "read": "allow",
                "shell": {
                    "rm -rf *": "deny",
                    "git status": "allow",
                    "*": "ask"
                }
            },
            "mcp": {
                "legacy_srv": {
                    "type": "local",
                    "command": ["mcp-bin"],
                    "enabled": true,
                    "timeout": 5000
                },
                "remote_srv": {
                    "type": "remote",
                    "url": "https://mcp.example/sse",
                    "enabled": false,
                    "oauth": { "clientId": "cid-1", "callbackPort": 19876 }
                }
            },
            "autoupdate": false,
            "lsp": false,
            "snapshot": true
        }"#;

        let (cfg, _) = parse_config_str(raw).expect("parse v1 aliases");
        assert_eq!(cfg.share, ShareMode::Disabled);
        assert_eq!(cfg.autoupdate, Some(AutoupdateMode::Disable));
        assert_eq!(cfg.lsp, Some(LspConfig::Enabled(false)));
        assert_eq!(cfg.snapshots, Some(true));

        let mcp = cfg.mcp.expect("mcp");
        let servers = mcp.servers();
        assert!(!servers.get("legacy_srv").expect("legacy_srv").is_disabled());
        assert!(servers.get("remote_srv").expect("remote_srv").is_disabled());
        if let McpServerConfig::Local {
            timeout: Some(t), ..
        } = servers.get("legacy_srv").expect("local")
        {
            assert_eq!(t.resolve().execution, Some(5000));
        } else {
            panic!("expected local mcp server");
        }

        let rules = cfg.permission.expect("permission").to_rules();
        assert_eq!(rules.len(), 4);
        assert_eq!(rules[0].action, "read");
        assert_eq!(rules[1].resource, "rm -rf *");
        assert_eq!(rules[1].effect, PermissionEffect::Deny);
        assert_eq!(rules[2].resource, "git status");
        assert_eq!(rules[2].effect, PermissionEffect::Allow);
        assert_eq!(rules[3].resource, "*");
        assert_eq!(rules[3].effect, PermissionEffect::Ask);
    }

    #[test]
    fn rejects_invalid_action_only_permission_map_and_non_object_root() {
        let err = parse_config_str("[]").expect_err("array root must fail");
        assert!(matches!(err, ConfigSchemaError::RootNotObject));

        let action_only_err = parse_config_str(r#"{"permission": {"question": {"*": "allow"}}}"#)
            .expect_err("action-only permission cannot be glob map");
        assert!(matches!(action_only_err, ConfigSchemaError::Json(_)));
    }
}
