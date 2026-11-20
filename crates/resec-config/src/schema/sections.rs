//! Agent, command, MCP server, keybinds, formatter, LSP, plugin, server, and
//! experimental configuration sections.

use std::collections::BTreeMap;

use schemars::JsonSchema;
use serde::de;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use super::model::ModelSelection;
use super::permission::PermissionConfig;
use super::provider::ProviderRequestOverlay;

/// Agent invocation eligibility mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum AgentModeConfig {
    Primary,
    Subagent,
    All,
}

/// Built-in agent override or custom agent definition.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, JsonSchema)]
pub struct AgentConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<ModelSelection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variant: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<ProviderRequestOverlay>,
    #[serde(default, alias = "prompt", skip_serializing_if = "Option::is_none")]
    pub system: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<AgentModeConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hidden: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    #[serde(default, alias = "maxSteps", skip_serializing_if = "Option::is_none")]
    pub steps: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub temperature: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub top_p: Option<f64>,
    #[serde(default, alias = "disable", skip_serializing_if = "Option::is_none")]
    pub disabled: Option<bool>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub tools: BTreeMap<String, bool>,
    #[serde(
        default,
        alias = "permissions",
        skip_serializing_if = "Option::is_none"
    )]
    pub permission: Option<PermissionConfig>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub options: BTreeMap<String, Value>,
    #[serde(flatten, default, skip_serializing_if = "BTreeMap::is_empty")]
    pub unknown: BTreeMap<String, Value>,
}

/// Custom slash command configuration under `command.<name>`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct CommandConfig {
    pub template: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<ModelSelection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subagent: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subtask: Option<bool>,
    #[serde(flatten, default, skip_serializing_if = "BTreeMap::is_empty")]
    pub unknown: BTreeMap<String, Value>,
}

/// MCP timeout bounds in milliseconds.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct McpTimeoutConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub startup: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub catalog: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution: Option<u64>,
}

/// MCP protocol revision preference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum McpProtocol {
    #[serde(rename = "legacy")]
    Legacy,
    #[serde(rename = "auto")]
    Auto,
    #[serde(rename = "2026-07-28")]
    Rev2026_07_28,
}

/// OAuth settings for a remote MCP server.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct McpOAuthSettings {
    #[serde(default, alias = "clientId", skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(
        default,
        alias = "clientSecret",
        skip_serializing_if = "Option::is_none"
    )]
    pub client_secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(
        default,
        alias = "callbackPort",
        skip_serializing_if = "Option::is_none"
    )]
    pub callback_port: Option<u16>,
    #[serde(
        default,
        alias = "redirectUri",
        skip_serializing_if = "Option::is_none"
    )]
    pub redirect_uri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_server_metadata_url: Option<String>,
}

/// Per-server MCP timeout input (v2 phase object or v1 scalar millisecond bound).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum McpTimeoutInput {
    Millis(u64),
    Phases(McpTimeoutConfig),
}

impl McpTimeoutInput {
    /// Normalize v1 scalar timeout to uniform startup/catalog/execution bounds.
    #[must_use]
    pub const fn resolve(&self) -> McpTimeoutConfig {
        match self {
            Self::Millis(ms) => McpTimeoutConfig {
                startup: Some(*ms),
                catalog: Some(*ms),
                execution: Some(*ms),
            },
            Self::Phases(cfg) => McpTimeoutConfig {
                startup: cfg.startup,
                catalog: cfg.catalog,
                execution: cfg.execution,
            },
        }
    }
}

/// OAuth setting for remote MCP servers (`false` to disable or explicit OAuth settings).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[schemars(with = "McpOAuthSchema")]
pub enum McpOAuthConfig {
    Disabled,
    Settings(McpOAuthSettings),
}

#[derive(JsonSchema)]
#[schemars(untagged)]
#[allow(dead_code)]
enum McpOAuthSchema {
    Disabled(bool),
    Settings(McpOAuthSettings),
}

impl<'de> Deserialize<'de> for McpOAuthConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Helper {
            Bool(bool),
            Settings(McpOAuthSettings),
        }

        match Helper::deserialize(deserializer)? {
            Helper::Bool(false) => Ok(Self::Disabled),
            Helper::Bool(true) => Err(de::Error::custom(
                "mcp oauth must be `false` or an OAuth settings object",
            )),
            Helper::Settings(s) => Ok(Self::Settings(s)),
        }
    }
}

/// Configured MCP server entry (`local` command or `remote` HTTP/SSE endpoint).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum McpServerConfig {
    Local {
        command: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cwd: Option<String>,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        environment: BTreeMap<String, String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        disabled: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        enabled: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        codemode: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout: Option<McpTimeoutInput>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        protocol: Option<McpProtocol>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pool: Option<bool>,
    },
    Remote {
        url: String,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        headers: BTreeMap<String, String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        oauth: Option<McpOAuthConfig>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        disabled: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        enabled: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        codemode: Option<bool>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timeout: Option<McpTimeoutInput>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        protocol: Option<McpProtocol>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pool: Option<bool>,
    },
}

impl McpServerConfig {
    /// Return effective disabled state respecting both v2 `disabled` and v1 `enabled`.
    #[must_use]
    pub fn is_disabled(&self) -> bool {
        let (disabled, enabled) = match self {
            Self::Local {
                disabled, enabled, ..
            }
            | Self::Remote {
                disabled, enabled, ..
            } => (*disabled, *enabled),
        };
        disabled.unwrap_or_else(|| enabled == Some(false))
    }
}

/// Structured v2 MCP configuration (`{ timeout, servers }`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct McpV2Config {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<McpTimeoutConfig>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub servers: BTreeMap<String, McpServerConfig>,
}

/// MCP configuration supporting both v2 `{ timeout, servers }` and v1 flat server maps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(untagged)]
pub enum McpConfig {
    V2(McpV2Config),
    Flat(BTreeMap<String, McpServerConfig>),
}

impl McpConfig {
    /// Return configured timeout overrides if provided using v2 syntax.
    #[must_use]
    pub const fn timeout(&self) -> Option<&McpTimeoutConfig> {
        match self {
            Self::V2(v2) => v2.timeout.as_ref(),
            Self::Flat(_) => None,
        }
    }

    /// Return the server map regardless of whether v1 or v2 syntax was used.
    #[must_use]
    pub const fn servers(&self) -> &BTreeMap<String, McpServerConfig> {
        match self {
            Self::V2(v2) => &v2.servers,
            Self::Flat(flat) => flat,
        }
    }
}

impl<'de> Deserialize<'de> for McpConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let map = BTreeMap::<String, Value>::deserialize(deserializer)?;
        let looks_like_v2 = map.keys().all(|k| k == "timeout" || k == "servers")
            && (map.is_empty()
                || map.get("servers").is_some_and(Value::is_object)
                || map.get("timeout").is_some_and(Value::is_object));
        let val = Value::Object(map.into_iter().collect());
        if looks_like_v2 {
            serde_json::from_value::<McpV2Config>(val)
                .map(Self::V2)
                .map_err(de::Error::custom)
        } else {
            serde_json::from_value::<BTreeMap<String, McpServerConfig>>(val)
                .map(Self::Flat)
                .map_err(de::Error::custom)
        }
    }
}

/// Keybinding configuration (`leader` + named action-to-key bindings).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct KeybindsConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leader: Option<String>,
    #[serde(flatten, default, skip_serializing_if = "BTreeMap::is_empty")]
    pub binds: BTreeMap<String, String>,
}

/// Formatter override entry under `formatter.<name>`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct FormatterEntryConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub command: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub environment: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extensions: Vec<String>,
}

/// Formatter configuration (`false`/`true` toggle or per-formatter map).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum FormatterConfig {
    Enabled(bool),
    Formatters(BTreeMap<String, FormatterEntryConfig>),
}

/// Individual LSP server configuration.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, JsonSchema)]
pub struct LspServerConfig {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub command: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extensions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disabled: Option<bool>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub initialization: BTreeMap<String, Value>,
}

/// LSP configuration (`false`/`true` toggle or per-language server map).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum LspConfig {
    Enabled(bool),
    Servers(BTreeMap<String, LspServerConfig>),
}

/// Plugin specification entry (`"<package>"`, `{ "package": ..., "options": ... }`,
/// or legacy tuple `["<package>", { ... }]`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum PluginSpec {
    Package(String),
    Tuple(String, BTreeMap<String, Value>),
    Entry {
        package: String,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        options: BTreeMap<String, Value>,
    },
}

/// HTTP/daemon server configuration.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct ServerConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mdns: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cors: Vec<String>,
    #[serde(flatten, default, skip_serializing_if = "BTreeMap::is_empty")]
    pub unknown: BTreeMap<String, Value>,
}

/// Experimental image-generation setting (`bool` or `{ "model": ... }`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum ExperimentalImageGenerate {
    Enabled(bool),
    Model {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        model: Option<ModelSelection>,
    },
}

/// Location idle unload timeout (`false` to keep forever or human duration string).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum LocationIdleTimeout {
    Never(bool),
    Duration(String),
}

/// Feature flags and experimental toggles under `experimental`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, JsonSchema)]
pub struct ExperimentalConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub all_flags: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub todo: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub background_compaction: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_blob: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schedules: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifacts: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub console_watches: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mcp_events: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub part_rows: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_generate: Option<ExperimentalImageGenerate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subagent_depth: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location_idle_timeout: Option<LocationIdleTimeout>,
    #[serde(flatten, default, skip_serializing_if = "BTreeMap::is_empty")]
    pub unknown: BTreeMap<String, Value>,
}

/// Token retention settings for conversation compaction.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct CompactionKeepConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tokens: Option<u64>,
}

/// Free-headroom buffer threshold before automatic compaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum CompactionBuffer {
    Percent(String),
    Tokens(u64),
}

/// Automatic conversation compaction configuration.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct CompactionConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep: Option<CompactionKeepConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub buffer: Option<CompactionBuffer>,
    #[serde(flatten, default, skip_serializing_if = "BTreeMap::is_empty")]
    pub unknown: BTreeMap<String, Value>,
}

/// Image resize and base64 cap settings.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct MediaImageConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_resize: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_width: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_height: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_base64_bytes: Option<u64>,
}

/// Media handling configuration.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct MediaConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<MediaImageConfig>,
    #[serde(flatten, default, skip_serializing_if = "BTreeMap::is_empty")]
    pub unknown: BTreeMap<String, Value>,
}

/// Tool output truncation limits.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct ToolOutputConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_lines: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<u64>,
    #[serde(flatten, default, skip_serializing_if = "BTreeMap::is_empty")]
    pub unknown: BTreeMap<String, Value>,
}

/// Filesystem watcher configuration.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct WatcherConfig {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ignore: Vec<String>,
    #[serde(flatten, default, skip_serializing_if = "BTreeMap::is_empty")]
    pub unknown: BTreeMap<String, Value>,
}

/// Local git worktree defaults.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct WorktreeConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directory: Option<String>,
}

/// Session cache-warming configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum WarmingConfig {
    Enabled(bool),
    Settings {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        prompt: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        interval: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        duration: Option<String>,
    },
}

/// Named external context reference (string path/URL, local directory, or git repo).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum ReferenceEntry {
    Shorthand(String),
    Git {
        repository: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        branch: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        description: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hidden: Option<bool>,
    },
    Local {
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        description: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hidden: Option<bool>,
    },
}

/// Enterprise configuration settings.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct EnterpriseConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
}
