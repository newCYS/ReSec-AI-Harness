//! Multi-server MCP client lifecycle manager with endpoint-bound credential
//! resolution and `resec_tools::McpResourceProvider` integration.

use std::collections::BTreeMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use resec_tools::{
    ErrorCode, McpResourceContent, McpResourceListing, McpResourceProvider, ToolError,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::{Mutex, RwLock};
use url::Url;

use crate::auth::manager::AuthStorage;
use crate::auth::types::AuthCredential;

use super::client::{
    McpClient, McpClientError, McpPromptInfo, McpPromptResult, McpToolCallResult, McpToolInfo,
    DEFAULT_CALL_TIMEOUT, DEFAULT_STARTUP_TIMEOUT,
};

const MAX_SERVER_NAME_LEN: usize = 64;

/// Runtime connection status of a configured MCP server (`OpenCode` `MCP.Status` parity).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum McpStatus {
    Connected,
    Disabled,
    Failed { error: String },
    NeedsAuth,
    NeedsClientRegistration { error: String },
}

/// Normalized runtime configuration for a managed local or remote MCP server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum McpServerSpec {
    Local {
        command: Vec<String>,
        cwd: Option<PathBuf>,
        env: BTreeMap<String, String>,
        enabled: bool,
        startup_timeout: Duration,
        call_timeout: Duration,
    },
    Remote {
        url: String,
        headers: BTreeMap<String, String>,
        bearer_token_env: Option<String>,
        oauth_enabled: bool,
        enabled: bool,
        startup_timeout: Duration,
        call_timeout: Duration,
    },
}

impl McpServerSpec {
    /// Convert a `resec-config` MCP server definition (with optional default timeouts).
    #[must_use]
    pub fn from_config(
        cfg: &resec_config::McpServerConfig,
        defaults: Option<&resec_config::McpTimeoutConfig>,
    ) -> Self {
        let default_startup = defaults
            .and_then(|d| d.startup)
            .unwrap_or(DEFAULT_STARTUP_TIMEOUT.as_millis() as u64);
        let default_exec = defaults
            .and_then(|d| d.execution)
            .unwrap_or(DEFAULT_CALL_TIMEOUT.as_millis() as u64);

        match cfg {
            resec_config::McpServerConfig::Local {
                command,
                cwd,
                environment,
                timeout,
                ..
            } => {
                let resolved = timeout.as_ref().map(resec_config::McpTimeoutInput::resolve);
                let startup_ms = resolved
                    .as_ref()
                    .and_then(|t| t.startup)
                    .unwrap_or(default_startup);
                let call_ms = resolved
                    .as_ref()
                    .and_then(|t| t.execution)
                    .unwrap_or(default_exec);
                Self::Local {
                    command: command.clone(),
                    cwd: cwd.as_deref().map(PathBuf::from),
                    env: environment.clone(),
                    enabled: !cfg.is_disabled(),
                    startup_timeout: Duration::from_millis(startup_ms),
                    call_timeout: Duration::from_millis(call_ms),
                }
            }
            resec_config::McpServerConfig::Remote {
                url,
                headers,
                oauth,
                timeout,
                ..
            } => {
                let resolved = timeout.as_ref().map(resec_config::McpTimeoutInput::resolve);
                let startup_ms = resolved
                    .as_ref()
                    .and_then(|t| t.startup)
                    .unwrap_or(default_startup);
                let call_ms = resolved
                    .as_ref()
                    .and_then(|t| t.execution)
                    .unwrap_or(default_exec);
                let oauth_enabled = !matches!(oauth, Some(resec_config::McpOAuthConfig::Disabled));
                Self::Remote {
                    url: url.clone(),
                    headers: headers.clone(),
                    bearer_token_env: None,
                    oauth_enabled,
                    enabled: !cfg.is_disabled(),
                    startup_timeout: Duration::from_millis(startup_ms),
                    call_timeout: Duration::from_millis(call_ms),
                }
            }
        }
    }

    /// Convert a legacy settings-format [`super::McpServerConfig`] entry.
    #[must_use]
    pub fn from_legacy_config(cfg: &super::McpServerConfig) -> Self {
        match cfg {
            super::McpServerConfig::Http {
                url,
                headers,
                bearer_token_env_var,
                oauth,
                enabled,
                startup_timeout_ms,
                call_timeout_ms,
                ..
            } => Self::Remote {
                url: url.clone(),
                headers: headers
                    .as_ref()
                    .map(|m| m.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
                    .unwrap_or_default(),
                bearer_token_env: bearer_token_env_var.clone(),
                oauth_enabled: oauth.unwrap_or(false),
                enabled: *enabled != Some(false),
                startup_timeout: startup_timeout_ms
                    .map_or(DEFAULT_STARTUP_TIMEOUT, Duration::from_millis),
                call_timeout: call_timeout_ms.map_or(DEFAULT_CALL_TIMEOUT, Duration::from_millis),
            },
            super::McpServerConfig::Stdio {
                command,
                args,
                cwd,
                env,
                enabled,
                startup_timeout_ms,
                call_timeout_ms,
                ..
            } => {
                let mut argv = vec![command.clone()];
                if let Some(extra) = args {
                    argv.extend(extra.iter().cloned());
                }
                let mut resolved_env = BTreeMap::new();
                if let Some(env_refs) = env {
                    for (k, env_ref) in env_refs {
                        if let Some(var) = &env_ref.env {
                            if let Ok(val) = std::env::var(var) {
                                resolved_env.insert(k.clone(), val);
                            }
                        }
                    }
                }
                Self::Local {
                    command: argv,
                    cwd: cwd.as_deref().map(PathBuf::from),
                    env: resolved_env,
                    enabled: *enabled != Some(false),
                    startup_timeout: startup_timeout_ms
                        .map_or(DEFAULT_STARTUP_TIMEOUT, Duration::from_millis),
                    call_timeout: call_timeout_ms
                        .map_or(DEFAULT_CALL_TIMEOUT, Duration::from_millis),
                }
            }
        }
    }

    #[must_use]
    pub fn is_enabled(&self) -> bool {
        match self {
            Self::Local { enabled, .. } | Self::Remote { enabled, .. } => *enabled,
        }
    }

    fn set_enabled(&mut self, next: bool) {
        match self {
            Self::Local { enabled, .. } | Self::Remote { enabled, .. } => *enabled = next,
        }
    }

    fn validate(&self, name: &str) -> Result<(), McpClientError> {
        match self {
            Self::Local { command, .. } => {
                let Some(program) = command.first() else {
                    return Err(McpClientError::InvalidConfig(format!(
                        "MCP local server `{name}` requires a non-empty command"
                    )));
                };
                if program.trim().is_empty() {
                    return Err(McpClientError::InvalidConfig(format!(
                        "MCP local server `{name}` executable cannot be blank"
                    )));
                }
                Ok(())
            }
            Self::Remote { url, headers, .. } => {
                let parsed = Url::parse(url).map_err(|err| {
                    McpClientError::InvalidConfig(format!(
                        "MCP remote server `{name}` invalid URL: {err}"
                    ))
                })?;
                if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
                    return Err(McpClientError::InvalidConfig(format!(
                        "MCP remote server `{name}` URL must use http:// or https://: `{url}`"
                    )));
                }
                for (k, v) in headers {
                    if k.chars().any(char::is_control) || v.chars().any(char::is_control) {
                        return Err(McpClientError::InvalidConfig(format!(
                            "MCP remote server `{name}` header `{k}` contains control characters"
                        )));
                    }
                }
                Ok(())
            }
        }
    }
}

/// True when `name` is a safe, valid MCP server identifier (`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`).
#[must_use]
pub fn is_valid_mcp_server_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_alphanumeric() {
        return false;
    }
    name.len() <= MAX_SERVER_NAME_LEN
        && chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-')
}

#[derive(Default)]
struct ManagerState {
    specs: BTreeMap<String, McpServerSpec>,
    clients: BTreeMap<String, Arc<McpClient>>,
    statuses: BTreeMap<String, McpStatus>,
}

/// Manages multiple configured MCP clients, credentials, tools, prompts, and resources.
pub struct McpClientManager {
    cwd: PathBuf,
    auth: Option<Arc<Mutex<AuthStorage>>>,
    state: RwLock<ManagerState>,
}

impl std::fmt::Debug for McpClientManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpClientManager")
            .field("cwd", &self.cwd)
            .finish_non_exhaustive()
    }
}

impl McpClientManager {
    /// Construct an empty manager rooted at `cwd` with optional `AuthStorage`.
    #[must_use]
    pub fn new(cwd: PathBuf, auth: Option<Arc<Mutex<AuthStorage>>>) -> Self {
        Self {
            cwd,
            auth,
            state: RwLock::new(ManagerState::default()),
        }
    }

    /// Construct a manager seeded from a discovered `resec_config::McpConfig`.
    #[must_use]
    pub fn from_config(
        cwd: PathBuf,
        config: &resec_config::McpConfig,
        auth: Option<Arc<Mutex<AuthStorage>>>,
    ) -> Self {
        let mut manager_state = ManagerState::default();
        let defaults = config.timeout();
        for (name, cfg) in config.servers() {
            if !is_valid_mcp_server_name(name) {
                continue;
            }
            let spec = McpServerSpec::from_config(cfg, defaults);
            let initial_status = if spec.is_enabled() {
                McpStatus::Failed {
                    error: "not connected yet".to_string(),
                }
            } else {
                McpStatus::Disabled
            };
            manager_state.specs.insert(name.clone(), spec);
            manager_state.statuses.insert(name.clone(), initial_status);
        }
        Self {
            cwd,
            auth,
            state: RwLock::new(manager_state),
        }
    }

    /// Register servers from `config` without connecting eagerly.
    pub async fn register_config(&self, config: &resec_config::McpConfig) {
        let defaults = config.timeout();
        let mut guard = self.state.write().await;
        for (name, cfg) in config.servers() {
            if !is_valid_mcp_server_name(name) {
                continue;
            }
            let spec = McpServerSpec::from_config(cfg, defaults);
            let initial_status = if spec.is_enabled() {
                McpStatus::Failed {
                    error: "not connected yet".to_string(),
                }
            } else {
                McpStatus::Disabled
            };
            guard.specs.insert(name.clone(), spec);
            guard.statuses.entry(name.clone()).or_insert(initial_status);
        }
    }

    async fn resolve_remote_bearer(
        &self,
        server: &str,
        url: &str,
        bearer_token_env: Option<&str>,
    ) -> Option<String> {
        if let Some(env_var) = bearer_token_env {
            if let Ok(val) = std::env::var(env_var) {
                if !val.trim().is_empty() {
                    return Some(val);
                }
            }
        }
        let storage_arc = self.auth.as_ref()?;
        let raw_entry = {
            let auth = storage_arc.lock().await;
            auth.get_all().get(&format!("mcp:{server}")).cloned()
        }?;
        let cred: AuthCredential = serde_json::from_value(raw_entry).ok()?;
        match cred {
            AuthCredential::McpStaticToken { bearer, endpoint } => endpoint
                .as_deref()
                .is_none_or(|bound| bound == url)
                .then_some(bearer),
            AuthCredential::Oauth {
                access, endpoint, ..
            } => endpoint
                .as_deref()
                .is_none_or(|bound| bound == url)
                .then_some(access),
            AuthCredential::ApiKey { key, .. } => Some(key),
        }
    }

    async fn establish_client(
        &self,
        name: &str,
        spec: &McpServerSpec,
    ) -> Result<Arc<McpClient>, McpClientError> {
        match spec {
            McpServerSpec::Local {
                command,
                cwd,
                env,
                startup_timeout,
                call_timeout,
                ..
            } => {
                let effective_cwd = cwd.clone().unwrap_or_else(|| self.cwd.clone());
                let client = McpClient::connect_stdio(
                    name,
                    command,
                    Some(&effective_cwd),
                    env,
                    *startup_timeout,
                    *call_timeout,
                )
                .await?;
                Ok(Arc::new(client))
            }
            McpServerSpec::Remote {
                url,
                headers,
                bearer_token_env,
                startup_timeout,
                call_timeout,
                ..
            } => {
                let bearer = self
                    .resolve_remote_bearer(name, url, bearer_token_env.as_deref())
                    .await;
                let client = McpClient::connect_http(
                    name,
                    url,
                    headers,
                    bearer,
                    *startup_timeout,
                    *call_timeout,
                )
                .await?;
                Ok(Arc::new(client))
            }
        }
    }

    async fn connect_and_store(&self, name: &str, spec: &McpServerSpec) -> McpStatus {
        match self.establish_client(name, spec).await {
            Ok(client) => {
                let mut guard = self.state.write().await;
                guard.clients.insert(name.to_string(), client);
                guard
                    .statuses
                    .insert(name.to_string(), McpStatus::Connected);
                McpStatus::Connected
            }
            Err(McpClientError::NeedsAuth { .. }) => {
                let mut guard = self.state.write().await;
                guard.clients.remove(name);
                guard
                    .statuses
                    .insert(name.to_string(), McpStatus::NeedsAuth);
                McpStatus::NeedsAuth
            }
            Err(err) => {
                let status = McpStatus::Failed {
                    error: err.to_string(),
                };
                let mut guard = self.state.write().await;
                guard.clients.remove(name);
                guard.statuses.insert(name.to_string(), status.clone());
                status
            }
        }
    }

    /// Add or replace an MCP server definition; connects immediately if enabled.
    ///
    /// # Errors
    ///
    /// Returns [`McpClientError::InvalidConfig`] if `name` or `spec` fails validation.
    pub async fn add_or_update(
        &self,
        name: impl Into<String>,
        spec: McpServerSpec,
    ) -> Result<McpStatus, McpClientError> {
        let name = name.into();
        if !is_valid_mcp_server_name(&name) {
            return Err(McpClientError::InvalidConfig(format!(
                "invalid MCP server name `{name}`"
            )));
        }
        spec.validate(&name)?;

        let old_client = {
            let mut guard = self.state.write().await;
            let removed = guard.clients.remove(&name);
            guard.specs.insert(name.clone(), spec.clone());
            if !spec.is_enabled() {
                guard.statuses.insert(name.clone(), McpStatus::Disabled);
            }
            removed
        };
        if let Some(prev) = old_client {
            prev.close().await;
        }

        if !spec.is_enabled() {
            return Ok(McpStatus::Disabled);
        }
        Ok(self.connect_and_store(&name, &spec).await)
    }

    /// Explicitly connect a configured server (enabling it if previously disabled).
    pub async fn connect(&self, name: &str) -> Option<McpStatus> {
        let (spec, old_client) = {
            let mut guard = self.state.write().await;
            let spec_mut = guard.specs.get_mut(name)?;
            spec_mut.set_enabled(true);
            let spec = spec_mut.clone();
            let prev = guard.clients.remove(name);
            (spec, prev)
        };
        if let Some(prev) = old_client {
            prev.close().await;
        }
        Some(self.connect_and_store(name, &spec).await)
    }

    /// Disconnect a configured server and mark it disabled without removing its config.
    pub async fn disconnect(&self, name: &str) -> Option<McpStatus> {
        let old_client = {
            let mut guard = self.state.write().await;
            let spec_mut = guard.specs.get_mut(name)?;
            spec_mut.set_enabled(false);
            guard.statuses.insert(name.to_string(), McpStatus::Disabled);
            guard.clients.remove(name)
        };
        if let Some(prev) = old_client {
            prev.close().await;
        }
        Some(McpStatus::Disabled)
    }

    /// Remove a server configuration and close any active client connection.
    pub async fn remove(&self, name: &str) -> bool {
        let (existed, old_client) = {
            let mut guard = self.state.write().await;
            let existed = guard.specs.remove(name).is_some();
            guard.statuses.remove(name);
            let prev = guard.clients.remove(name);
            (existed, prev)
        };
        if let Some(prev) = old_client {
            prev.close().await;
        }
        existed
    }

    /// Delete stored `mcp:{name}` credentials from [`AuthStorage`], if configured.
    pub async fn remove_auth(&self, name: &str) -> bool {
        let Some(storage) = &self.auth else {
            return false;
        };
        let key = format!("mcp:{name}");
        let mut auth = storage.lock().await;
        let existed = auth.get_all().get(&key).is_some();
        auth.remove(&key);
        existed && auth.drain_errors().is_empty()
    }

    /// Connect all currently enabled servers that are not yet connected.
    pub async fn connect_all(&self) -> BTreeMap<String, McpStatus> {
        let targets: Vec<(String, McpServerSpec)> = {
            let mut guard = self.state.write().await;
            let mut list = Vec::new();
            let entries: Vec<(String, McpServerSpec)> = guard
                .specs
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            for (name, spec) in entries {
                if !spec.is_enabled() {
                    guard.statuses.insert(name, McpStatus::Disabled);
                } else if !guard.clients.contains_key(&name) {
                    list.push((name, spec));
                }
            }
            list
        };

        for (name, spec) in targets {
            let _ = self.connect_and_store(&name, &spec).await;
        }
        self.status().await
    }

    /// Return current status map keyed by configured server name.
    pub async fn status(&self) -> BTreeMap<String, McpStatus> {
        self.state.read().await.statuses.clone()
    }

    /// Return the connected client handle for `server`, if currently connected.
    pub async fn get_client(&self, server: &str) -> Option<Arc<McpClient>> {
        self.state.read().await.clients.get(server).cloned()
    }

    /// List tools across all connected servers or one named `server`.
    ///
    /// # Errors
    ///
    /// Returns [`McpClientError::Closed`] if a specific `server` was requested and is not
    /// connected, or propagates any RPC/transport error.
    pub async fn list_tools(
        &self,
        server: Option<&str>,
    ) -> Result<Vec<McpToolInfo>, McpClientError> {
        let targets = self.target_clients(server).await?;
        let mut out = Vec::new();
        for client in targets {
            out.extend(client.list_tools().await?);
        }
        Ok(out)
    }

    /// Invoke `tool_name` on connected `server`.
    ///
    /// # Errors
    ///
    /// Returns [`McpClientError::Closed`] if `server` is not connected, or any RPC failure.
    pub async fn call_tool(
        &self,
        server: &str,
        tool_name: &str,
        arguments: Value,
    ) -> Result<McpToolCallResult, McpClientError> {
        let client = self.get_client(server).await.ok_or_else(|| {
            McpClientError::Closed(format!("MCP server `{server}` not connected"))
        })?;
        client.call_tool(tool_name, arguments).await
    }

    /// List prompts across connected servers or one named `server`.
    ///
    /// # Errors
    ///
    /// Returns [`McpClientError`] on missing server or RPC failure.
    pub async fn list_prompts(
        &self,
        server: Option<&str>,
    ) -> Result<Vec<McpPromptInfo>, McpClientError> {
        let targets = self.target_clients(server).await?;
        let mut out = Vec::new();
        for client in targets {
            out.extend(client.list_prompts().await?);
        }
        Ok(out)
    }

    /// Retrieve prompt `prompt_name` from connected `server`.
    ///
    /// # Errors
    ///
    /// Returns [`McpClientError`] if `server` is not connected or the RPC fails.
    pub async fn get_prompt(
        &self,
        server: &str,
        prompt_name: &str,
        arguments: Option<BTreeMap<String, String>>,
    ) -> Result<McpPromptResult, McpClientError> {
        let client = self.get_client(server).await.ok_or_else(|| {
            McpClientError::Closed(format!("MCP server `{server}` not connected"))
        })?;
        client.get_prompt(prompt_name, arguments).await
    }

    /// Close all active MCP clients and reap child processes.
    pub async fn shutdown(&self) {
        let clients: Vec<Arc<McpClient>> = {
            let mut guard = self.state.write().await;
            let active: Vec<Arc<McpClient>> = guard.clients.values().cloned().collect();
            guard.clients.clear();
            for status in guard.statuses.values_mut() {
                if *status == McpStatus::Connected {
                    *status = McpStatus::Disabled;
                }
            }
            active
        };
        for client in clients {
            client.close().await;
        }
    }

    async fn target_clients(
        &self,
        server: Option<&str>,
    ) -> Result<Vec<Arc<McpClient>>, McpClientError> {
        let guard = self.state.read().await;
        if let Some(name) = server {
            let client = guard.clients.get(name).cloned().ok_or_else(|| {
                McpClientError::Closed(format!("MCP server `{name}` is not connected"))
            })?;
            return Ok(vec![client]);
        }
        Ok(guard.clients.values().cloned().collect())
    }
}

fn client_err_to_tool_err(err: &McpClientError) -> ToolError {
    let code = match err {
        McpClientError::InvalidConfig(_) => ErrorCode::BadInput,
        McpClientError::Timeout { .. } => ErrorCode::TimedOut,
        McpClientError::NeedsAuth { .. } => ErrorCode::NoPermission,
        McpClientError::Spawn(_)
        | McpClientError::Transport(_)
        | McpClientError::Protocol(_)
        | McpClientError::Rpc { .. }
        | McpClientError::Closed(_) => ErrorCode::ProgramFailed,
    };
    ToolError::new(code, err.to_string())
}

impl McpResourceProvider for McpClientManager {
    fn list_resources<'a>(
        &'a self,
        server: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = Result<McpResourceListing, ToolError>> + Send + 'a>> {
        Box::pin(async move {
            let clients: Vec<Arc<McpClient>> = {
                let guard = self.state.read().await;
                if let Some(target) = server {
                    guard.clients.get(target).cloned().into_iter().collect()
                } else {
                    guard.clients.values().cloned().collect()
                }
            };
            let mut listing = McpResourceListing::default();
            for client in clients {
                let res = client
                    .list_resources()
                    .await
                    .map_err(|err| client_err_to_tool_err(&err))?;
                listing.resources.extend(res);
                match client.list_resource_templates().await {
                    Ok(templates) => listing.templates.extend(templates),
                    Err(McpClientError::Rpc { code: -32601, .. }) => {}
                    Err(err) => return Err(client_err_to_tool_err(&err)),
                }
            }
            Ok(listing)
        })
    }

    fn read_resource<'a>(
        &'a self,
        server: &'a str,
        uri: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<McpResourceContent>, ToolError>> + Send + 'a>>
    {
        Box::pin(async move {
            let Some(client) = self.get_client(server).await else {
                return Ok(None);
            };
            let content = client
                .read_resource(uri)
                .await
                .map_err(|err| client_err_to_tool_err(&err))?;
            Ok(Some(content))
        })
    }
}

/// Convenience helper checking whether `server` auth entry exists for `url`.
#[must_use]
pub fn is_same_endpoint(bound: Option<&str>, url: &str) -> bool {
    bound.is_none_or(|b| Path::new(b) == Path::new(url))
}
