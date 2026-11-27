//! Plugin discovery, `resec-perm` permission gating, lifecycle hooks, and custom tools.

mod subprocess;

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use resec_config::{
    PermissionConfig, PermissionEffect as ConfigPermEffect, PluginSpec, ResecConfig,
};
use resec_perm::{
    PermissionDecision, PermissionEffect, PermissionInvocation, PermissionRule, Ruleset,
};

use crate::tools::tool_definition::{
    ExecuteFuture, ToolContentBlock, ToolDefinition, ToolExecutionResult,
};
use subprocess::{SubprocessPlugin, SubprocessPluginConfig};

const DEFAULT_HOOK_TIMEOUT_MS: u64 = 5_000;
const MIN_HOOK_TIMEOUT_MS: u64 = 50;
const MAX_HOOK_TIMEOUT_MS: u64 = 60_000;

const BLOCKED_ENV_VARS: [&str; 6] = [
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "IFS",
];

/// Pinned boxed future returned by [`Plugin`] hooks and tools.
pub type PluginFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, PluginError>> + Send + 'a>>;

/// Errors raised by plugin discovery, permission checks, or execution.
#[derive(Debug, thiserror::Error)]
pub enum PluginError {
    #[error("invalid plugin manifest or input: {0}")]
    InvalidManifest(String),
    #[error("plugin `{plugin}` blocked by permission rule: {reason}")]
    BlockedByPermission { plugin: String, reason: String },
    #[error("plugin timed out or failed: {0}")]
    ExecutionFailed(String),
    #[error("plugin protocol error: {0}")]
    Protocol(String),
    #[error("plugin tool not found: {0}")]
    ToolNotFound(String),
    #[error("plugin I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl From<String> for PluginError {
    fn from(value: String) -> Self {
        Self::ExecutionFailed(value)
    }
}

/// Supported lifecycle hook extension points dispatched through [`PluginHost`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PluginHookKind {
    #[serde(rename = "tool.execute.before")]
    ToolExecuteBefore,
    #[serde(rename = "tool.execute.after")]
    ToolExecuteAfter,
    #[serde(rename = "chat.params")]
    ChatParams,
    #[serde(rename = "permission.ask")]
    PermissionAsk,
    #[serde(rename = "session.event")]
    SessionEvent,
    #[serde(rename = "text.complete")]
    TextComplete,
    #[serde(rename = "command.execute.before")]
    CommandExecuteBefore,
}

impl PluginHookKind {
    /// Return `true` when this hook may short-circuit execution via `{ "cancel": true }`.
    #[must_use]
    pub const fn is_cancellable(self) -> bool {
        matches!(self, Self::ToolExecuteBefore | Self::CommandExecuteBefore)
    }
}

/// Custom tool declaration contributed by a plugin manifest.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginToolSpec {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "default_tool_schema")]
    pub parameters: Value,
}

fn default_tool_schema() -> Value {
    serde_json::json!({
        "type": "object",
        "properties": {},
    })
}

/// Static descriptor exposed by a registered plugin implementation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginMetadata {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default)]
    pub hooks: Vec<PluginHookKind>,
    #[serde(default)]
    pub tools: Vec<PluginToolSpec>,
}

/// Result returned by running a single hook or the full [`PluginHost::run_hook`] pipeline.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum HookOutcome {
    Proceed { payload: Value },
    Cancelled { plugin: String, reason: String },
}

/// Asynchronous extension interface implemented by in-process or subprocess plugins.
pub trait Plugin: Send + Sync {
    fn metadata(&self) -> &PluginMetadata;
    fn on_hook(&self, hook: PluginHookKind, payload: Value) -> PluginFuture<'_, HookOutcome>;
    fn call_tool<'a>(
        &'a self,
        tool_name: &'a str,
        arguments: Value,
    ) -> PluginFuture<'a, ToolExecutionResult>;
}

/// Discovery and load state surfaced per plugin in [`PluginHost::statuses`] and `GET /plugin`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum PluginLoadState {
    Loaded,
    BlockedByPermission { reason: String },
    UnconfiguredPackage { package: String },
    Invalid { reason: String },
}

/// Public snapshot of one discovered or registered plugin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PluginStatusInfo {
    pub name: String,
    pub source: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub state: PluginLoadState,
    pub hooks: Vec<PluginHookKind>,
    pub tools: Vec<String>,
    pub fault_count: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawPluginManifest {
    name: String,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    command: Vec<String>,
    #[serde(default)]
    hooks: Vec<PluginHookKind>,
    #[serde(default)]
    tools: Vec<PluginToolSpec>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    #[serde(default)]
    timeout_ms: Option<u64>,
}

struct PluginEntry {
    name: String,
    source: String,
    version: Option<String>,
    state: PluginLoadState,
    hooks: Vec<PluginHookKind>,
    tools: Vec<PluginToolSpec>,
    faults: Arc<AtomicU64>,
    last_error: Arc<Mutex<Option<String>>>,
    plugin: Option<Arc<dyn Plugin>>,
}

impl PluginEntry {
    fn status_info(&self) -> PluginStatusInfo {
        let last_error = self
            .last_error
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        PluginStatusInfo {
            name: self.name.clone(),
            source: self.source.clone(),
            version: self.version.clone(),
            state: self.state.clone(),
            hooks: self.hooks.clone(),
            tools: self.tools.iter().map(|t| t.name.clone()).collect(),
            fault_count: self.faults.load(Ordering::Relaxed),
            last_error,
        }
    }
}

/// Host managing permission-gated plugins, lifecycle hooks, fault isolation, and custom tools.
#[derive(Default)]
pub struct PluginHost {
    entries: Vec<PluginEntry>,
}

impl PluginHost {
    /// Create an empty host for programmatic / in-memory plugin registration.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Discover plugins from `config.plugin`, `<agent_dir>/plugins`, `.opencode/plugins`, and `.resec/plugins`,
    /// evaluating `plugin.use` permissions before instantiating subprocess handlers.
    #[must_use]
    pub fn discover(workspace_cwd: &Path, agent_dir: Option<&Path>, config: &ResecConfig) -> Self {
        let ruleset = build_plugin_ruleset(config.permission.as_ref());
        let mut host = Self::new();

        for root in manifest_search_roots(workspace_cwd, agent_dir) {
            load_manifests_from_dir(&root, workspace_cwd, &ruleset, &mut host);
        }

        for spec in &config.plugin {
            load_from_plugin_spec(spec, workspace_cwd, &ruleset, &mut host);
        }

        host
    }

    /// Register an in-process plugin implementation subject to an optional `plugin.use` [`Ruleset`].
    pub fn register_plugin(&mut self, plugin: Arc<dyn Plugin>, ruleset: Option<&Ruleset>) {
        let meta = plugin.metadata().clone();
        if let Err(err) = validate_plugin_name(&meta.name) {
            self.push_entry(PluginEntry {
                name: meta.name,
                source: "in-memory".to_string(),
                version: meta.version,
                state: PluginLoadState::Invalid {
                    reason: err.to_string(),
                },
                hooks: Vec::new(),
                tools: Vec::new(),
                faults: Arc::new(AtomicU64::new(0)),
                last_error: Arc::new(Mutex::new(None)),
                plugin: None,
            });
            return;
        }

        if let Some(rules) = ruleset {
            if let Err(reason) = check_plugin_permission(rules, &meta.name) {
                self.push_entry(PluginEntry {
                    name: meta.name,
                    source: "in-memory".to_string(),
                    version: meta.version,
                    state: PluginLoadState::BlockedByPermission { reason },
                    hooks: meta.hooks,
                    tools: meta.tools,
                    faults: Arc::new(AtomicU64::new(0)),
                    last_error: Arc::new(Mutex::new(None)),
                    plugin: None,
                });
                return;
            }
        }

        self.push_entry(PluginEntry {
            name: meta.name,
            source: "in-memory".to_string(),
            version: meta.version,
            state: PluginLoadState::Loaded,
            hooks: meta.hooks,
            tools: meta.tools,
            faults: Arc::new(AtomicU64::new(0)),
            last_error: Arc::new(Mutex::new(None)),
            plugin: Some(plugin),
        });
    }

    fn push_entry(&mut self, entry: PluginEntry) {
        if let Some(idx) = self.entries.iter().position(|e| e.name == entry.name) {
            self.entries[idx] = entry;
        } else {
            self.entries.push(entry);
        }
    }

    /// Return current status snapshots (including live fault counters) for all discovered plugins.
    #[must_use]
    pub fn statuses(&self) -> Vec<PluginStatusInfo> {
        self.entries.iter().map(PluginEntry::status_info).collect()
    }

    /// Invoke all loaded plugins subscribed to `hook`, threading mutations forward and isolating faults.
    pub async fn run_hook(&self, hook: PluginHookKind, initial_payload: Value) -> HookOutcome {
        let mut payload = initial_payload;
        for entry in &self.entries {
            let Some(plugin) = entry.plugin.as_ref() else {
                continue;
            };
            if !plugin.metadata().hooks.contains(&hook) {
                continue;
            }
            match plugin.on_hook(hook, payload.clone()).await {
                Ok(HookOutcome::Proceed { payload: updated }) => {
                    payload = updated;
                }
                Ok(HookOutcome::Cancelled { plugin: by, reason }) => {
                    if hook.is_cancellable() {
                        return HookOutcome::Cancelled { plugin: by, reason };
                    }
                }
                Err(err) => {
                    record_fault(entry, &err);
                }
            }
        }
        HookOutcome::Proceed { payload }
    }

    /// Expose custom tools contributed by all loaded plugins as [`ToolDefinition`] objects.
    #[must_use]
    pub fn tool_definitions(self: &Arc<Self>) -> Vec<ToolDefinition> {
        let mut seen = BTreeSet::new();
        let mut defs = Vec::new();
        for entry in &self.entries {
            if entry.plugin.is_none() {
                continue;
            }
            for tool in &entry.tools {
                if !seen.insert(tool.name.clone()) {
                    continue;
                }
                let host = Arc::clone(self);
                let tool_name = tool.name.clone();
                let desc = if tool.description.trim().is_empty() {
                    format!("Plugin tool `{}` from `{}`", tool.name, entry.name)
                } else {
                    tool.description.clone()
                };
                defs.push(ToolDefinition {
                    name: tool.name.clone(),
                    label: tool.name.clone(),
                    description: desc.clone(),
                    prompt_snippet: desc,
                    parameters: tool.parameters.clone(),
                    execution_mode: None,
                    prepare_arguments: None,
                    execute: Arc::new(move |_call_id, args, _abort, _on_update| -> ExecuteFuture {
                        let host_ref = Arc::clone(&host);
                        let name = tool_name.clone();
                        Box::pin(async move {
                            host_ref
                                .execute_tool(&name, args)
                                .await
                                .map_err(anyhow::Error::from)
                        })
                    }),
                });
            }
        }
        defs
    }

    /// Execute a custom tool contributed by a loaded plugin.
    ///
    /// # Errors
    ///
    /// Returns [`PluginError::ToolNotFound`] if no loaded plugin exposes `tool_name`, or the plugin's execution error.
    pub async fn execute_tool(
        &self,
        tool_name: &str,
        arguments: Value,
    ) -> Result<ToolExecutionResult, PluginError> {
        for entry in &self.entries {
            let Some(plugin) = entry.plugin.as_ref() else {
                continue;
            };
            if plugin
                .metadata()
                .tools
                .iter()
                .any(|tool| tool.name == tool_name)
            {
                match plugin.call_tool(tool_name, arguments).await {
                    Ok(res) => return Ok(res),
                    Err(err) => {
                        record_fault(entry, &err);
                        return Err(err);
                    }
                }
            }
        }
        Err(PluginError::ToolNotFound(tool_name.to_string()))
    }
}

fn record_fault(entry: &PluginEntry, err: &PluginError) {
    entry.faults.fetch_add(1, Ordering::Relaxed);
    let mut last = entry
        .last_error
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    *last = Some(err.to_string());
}

/// Convert `ResecConfig.permission` into a [`Ruleset`] allowing `plugin.use` unless restricted/denied.
#[must_use]
pub fn build_plugin_ruleset(permission: Option<&PermissionConfig>) -> Ruleset {
    let mut rules = vec![PermissionRule::allow("plugin.use", "*")];
    if let Some(cfg) = permission {
        for item in cfg.to_rules() {
            let effect = match item.effect {
                ConfigPermEffect::Allow => PermissionEffect::Allow,
                ConfigPermEffect::Ask => PermissionEffect::Ask,
                ConfigPermEffect::Deny => PermissionEffect::Deny,
            };
            rules.push(PermissionRule::new(item.action, item.resource, effect));
        }
    }
    Ruleset::from_rules(rules)
}

fn check_plugin_permission(ruleset: &Ruleset, plugin_name: &str) -> Result<(), String> {
    let invocation = PermissionInvocation::new(
        "plugin-discovery",
        "plugin.use",
        vec![plugin_name.to_string()],
    );
    match ruleset.assert(&invocation) {
        PermissionDecision::Allowed => Ok(()),
        PermissionDecision::Denied(reason) => Err(reason.to_string()),
        PermissionDecision::Ask(_) => Err(format!(
            "plugin `{plugin_name}` requires an explicit allow rule for `plugin.use`"
        )),
    }
}

fn manifest_search_roots(workspace_cwd: &Path, agent_dir: Option<&Path>) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Some(dir) = agent_dir {
        roots.push(dir.join("plugins"));
    }
    roots.push(workspace_cwd.join(".opencode").join("plugins"));
    roots.push(workspace_cwd.join(".resec").join("plugins"));
    roots
}

fn load_manifests_from_dir(
    plugins_root: &Path,
    workspace_cwd: &Path,
    ruleset: &Ruleset,
    host: &mut PluginHost,
) {
    let Ok(read_dir) = std::fs::read_dir(plugins_root) else {
        return;
    };
    let mut dirs: Vec<PathBuf> = read_dir
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.is_dir())
        .collect();
    dirs.sort();

    for plugin_dir in dirs {
        let manifest_path = ["plugin.json", "resec-plugin.json"]
            .into_iter()
            .map(|file| plugin_dir.join(file))
            .find(|path| path.is_file());
        if let Some(path) = manifest_path {
            let entry = load_manifest_file(&path, &plugin_dir, workspace_cwd, ruleset);
            host.push_entry(entry);
        }
    }
}

fn load_manifest_file(
    manifest_path: &Path,
    plugin_dir: &Path,
    workspace_cwd: &Path,
    ruleset: &Ruleset,
) -> PluginEntry {
    let source = manifest_path.to_string_lossy().into_owned();
    let fallback_name = plugin_dir.file_name().map_or_else(
        || "invalid-plugin".to_string(),
        |s| s.to_string_lossy().into_owned(),
    );
    let raw_bytes = match std::fs::read_to_string(manifest_path) {
        Ok(text) => text,
        Err(err) => {
            return invalid_entry(&fallback_name, &source, err.to_string());
        }
    };
    let parsed: RawPluginManifest = match serde_json::from_str(&raw_bytes) {
        Ok(parsed) => parsed,
        Err(err) => {
            return invalid_entry(&fallback_name, &source, format!("invalid JSON: {err}"));
        }
    };
    build_subprocess_entry(parsed, &source, plugin_dir, workspace_cwd, ruleset)
}

fn load_from_plugin_spec(
    spec: &PluginSpec,
    workspace_cwd: &Path,
    ruleset: &Ruleset,
    host: &mut PluginHost,
) {
    let (package, options) = match spec {
        PluginSpec::Package(pkg) => (pkg.as_str(), None),
        PluginSpec::Tuple(pkg, opts) => (pkg.as_str(), Some(opts)),
        PluginSpec::Entry { package, options } => (package.as_str(), Some(options)),
    };
    let name = derive_package_plugin_name(package, options);
    let source = format!("config:{package}");

    if let Some(opts) = options {
        if let Some(cmd_val) = opts.get("command") {
            let mut raw = serde_json::Map::new();
            raw.insert("name".to_string(), Value::String(name.clone()));
            raw.insert("command".to_string(), cmd_val.clone());
            for key in [
                "version",
                "description",
                "hooks",
                "tools",
                "env",
                "timeoutMs",
            ] {
                if let Some(val) = opts.get(key) {
                    raw.insert(key.to_string(), val.clone());
                }
            }
            match serde_json::from_value::<RawPluginManifest>(Value::Object(raw)) {
                Ok(manifest) => {
                    let entry = build_subprocess_entry(
                        manifest,
                        &source,
                        workspace_cwd,
                        workspace_cwd,
                        ruleset,
                    );
                    host.push_entry(entry);
                }
                Err(err) => host.push_entry(invalid_entry(&name, &source, err.to_string())),
            }
            return;
        }
    }

    if let Err(reason) = check_plugin_permission(ruleset, &name) {
        host.push_entry(PluginEntry {
            name,
            source,
            version: None,
            state: PluginLoadState::BlockedByPermission { reason },
            hooks: Vec::new(),
            tools: Vec::new(),
            faults: Arc::new(AtomicU64::new(0)),
            last_error: Arc::new(Mutex::new(None)),
            plugin: None,
        });
        return;
    }

    host.push_entry(PluginEntry {
        name,
        source,
        version: None,
        state: PluginLoadState::UnconfiguredPackage {
            package: package.to_string(),
        },
        hooks: Vec::new(),
        tools: Vec::new(),
        faults: Arc::new(AtomicU64::new(0)),
        last_error: Arc::new(Mutex::new(None)),
        plugin: None,
    });
}

fn build_subprocess_entry(
    raw: RawPluginManifest,
    source: &str,
    plugin_dir: &Path,
    workspace_cwd: &Path,
    ruleset: &Ruleset,
) -> PluginEntry {
    if let Err(err) = validate_manifest(&raw) {
        return invalid_entry(&raw.name, source, err.to_string());
    }

    if let Err(reason) = check_plugin_permission(ruleset, &raw.name) {
        return PluginEntry {
            name: raw.name,
            source: source.to_string(),
            version: raw.version,
            state: PluginLoadState::BlockedByPermission { reason },
            hooks: raw.hooks,
            tools: raw.tools,
            faults: Arc::new(AtomicU64::new(0)),
            last_error: Arc::new(Mutex::new(None)),
            plugin: None,
        };
    }

    let timeout_ms = raw
        .timeout_ms
        .unwrap_or(DEFAULT_HOOK_TIMEOUT_MS)
        .clamp(MIN_HOOK_TIMEOUT_MS, MAX_HOOK_TIMEOUT_MS);
    let metadata = PluginMetadata {
        name: raw.name.clone(),
        version: raw.version.clone(),
        description: raw.description,
        hooks: raw.hooks.clone(),
        tools: raw.tools.clone(),
    };
    let plugin = Arc::new(SubprocessPlugin::new(SubprocessPluginConfig {
        metadata,
        command: raw.command,
        plugin_dir: plugin_dir.to_path_buf(),
        workspace_cwd: workspace_cwd.to_path_buf(),
        env: raw.env,
        timeout: Duration::from_millis(timeout_ms),
    }));

    PluginEntry {
        name: raw.name,
        source: source.to_string(),
        version: raw.version,
        state: PluginLoadState::Loaded,
        hooks: raw.hooks,
        tools: raw.tools,
        faults: Arc::new(AtomicU64::new(0)),
        last_error: Arc::new(Mutex::new(None)),
        plugin: Some(plugin),
    }
}

fn invalid_entry(name: &str, source: &str, reason: String) -> PluginEntry {
    let safe_name = if name.trim().is_empty() {
        "invalid-plugin".to_string()
    } else {
        name.trim().to_string()
    };
    PluginEntry {
        name: safe_name,
        source: source.to_string(),
        version: None,
        state: PluginLoadState::Invalid { reason },
        hooks: Vec::new(),
        tools: Vec::new(),
        faults: Arc::new(AtomicU64::new(0)),
        last_error: Arc::new(Mutex::new(None)),
        plugin: None,
    }
}

fn derive_package_plugin_name(package: &str, options: Option<&BTreeMap<String, Value>>) -> String {
    if let Some(explicit) = options
        .and_then(|map| map.get("name"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return explicit.to_string();
    }
    let tail = package.rsplit('/').next().unwrap_or(package);
    let clean: String = tail
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = clean.trim_matches(['.', '-']);
    if trimmed.is_empty() {
        "plugin".to_string()
    } else {
        trimmed.chars().take(64).collect()
    }
}

fn validate_plugin_name(name: &str) -> Result<(), PluginError> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || trimmed.starts_with('.')
        || trimmed.starts_with('-')
        || trimmed.ends_with('.')
        || trimmed.contains("..")
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(PluginError::InvalidManifest(format!(
            "invalid plugin name `{name}`"
        )));
    }
    Ok(())
}

fn validate_manifest(raw: &RawPluginManifest) -> Result<(), PluginError> {
    validate_plugin_name(&raw.name)?;
    if raw.command.is_empty() || raw.command[0].trim().is_empty() {
        return Err(PluginError::InvalidManifest(format!(
            "plugin `{}` command cannot be empty",
            raw.name
        )));
    }
    if raw.command.iter().any(|part| part.contains('\0')) {
        return Err(PluginError::InvalidManifest(format!(
            "plugin `{}` command cannot contain NUL bytes",
            raw.name
        )));
    }
    for (k, v) in &raw.env {
        if k.is_empty() || k.contains('\0') || k.contains('=') || v.contains('\0') {
            return Err(PluginError::InvalidManifest(format!(
                "invalid environment entry `{k}` in plugin `{}`",
                raw.name
            )));
        }
        if BLOCKED_ENV_VARS
            .iter()
            .any(|blocked| k.eq_ignore_ascii_case(blocked))
        {
            return Err(PluginError::InvalidManifest(format!(
                "environment variable `{k}` is blocked for sandbox safety"
            )));
        }
    }
    for tool in &raw.tools {
        validate_plugin_name(&tool.name)?;
    }
    Ok(())
}
