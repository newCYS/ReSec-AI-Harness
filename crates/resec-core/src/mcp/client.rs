//! Native Rust MCP JSON-RPC 2.0 client supporting stdio (`resec-sandbox::process`)
//! and Streamable HTTP (`application/json` and `text/event-stream`) transports.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::PathBuf;
use std::process::ChildStdin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use reqwest::header::{HeaderMap, HeaderName, HeaderValue, ACCEPT, CONTENT_TYPE};
use resec_sandbox::process::{Process, RunningProcess, StdinMode};
use resec_tools::{McpResource, McpResourceContent, McpResourcePart, McpResourceTemplate};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::{oneshot, RwLock};
use url::Url;

/// Default MCP protocol revision advertised during `initialize`.
pub const DEFAULT_PROTOCOL_VERSION: &str = "2025-03-26";
/// Default startup (`initialize` + `notifications/initialized`) timeout.
pub const DEFAULT_STARTUP_TIMEOUT: Duration = Duration::from_secs(30);
/// Default per-call JSON-RPC request timeout.
pub const DEFAULT_CALL_TIMEOUT: Duration = Duration::from_secs(30);

const MAX_PAGINATION_PAGES: usize = 32;
const STDERR_TAIL_LIMIT: usize = 32;
const PROCESS_POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Metadata returned by a connected MCP server during `initialize`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpServerInfo {
    pub name: String,
    pub version: String,
    pub protocol_version: String,
}

/// Tool definition advertised by a connected MCP server via `tools/list`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpToolInfo {
    pub server: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub input_schema: Value,
}

/// Result returned by an MCP `tools/call` invocation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpToolCallResult {
    pub content: Vec<Value>,
    pub is_error: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub structured_content: Option<Value>,
}

/// Prompt metadata advertised by an MCP server via `prompts/list`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpPromptInfo {
    pub server: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub arguments: Vec<Value>,
}

/// Prompt payload returned by `prompts/get`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpPromptResult {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub messages: Vec<Value>,
}

/// Errors returned by [`McpClient`] and [`crate::mcp::McpClientManager`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum McpClientError {
    #[error("Invalid MCP server configuration: {0}")]
    InvalidConfig(String),
    #[error("Failed to start MCP server: {0}")]
    Spawn(String),
    #[error("MCP transport error: {0}")]
    Transport(String),
    #[error("MCP request `{method}` timed out after {timeout_ms}ms")]
    Timeout { method: String, timeout_ms: u64 },
    #[error("MCP protocol error: {0}")]
    Protocol(String),
    #[error("MCP RPC error ({code}): {message}")]
    Rpc { code: i64, message: String },
    #[error("MCP server requires authentication")]
    NeedsAuth { www_authenticate: Option<String> },
    #[error("MCP server connection closed: {0}")]
    Closed(String),
}

type PendingMap = Arc<Mutex<HashMap<u64, oneshot::Sender<Result<Value, McpClientError>>>>>;

struct StdioTransport {
    next_id: AtomicU64,
    pending: PendingMap,
    stdin: Arc<Mutex<Option<ChildStdin>>>,
    process: Arc<Mutex<Option<RunningProcess>>>,
    stderr_tail: Arc<Mutex<VecDeque<String>>>,
}

impl StdioTransport {
    fn spawn(
        server: &str,
        command: &[String],
        cwd: Option<&PathBuf>,
        env: &BTreeMap<String, String>,
    ) -> Result<Self, McpClientError> {
        let Some((program, args)) = command.split_first() else {
            return Err(McpClientError::InvalidConfig(format!(
                "MCP stdio server `{server}` command cannot be empty"
            )));
        };
        if program.trim().is_empty() {
            return Err(McpClientError::InvalidConfig(format!(
                "MCP stdio server `{server}` executable cannot be empty"
            )));
        }

        let pending: PendingMap = Arc::new(Mutex::new(HashMap::new()));
        let stderr_tail = Arc::new(Mutex::new(VecDeque::with_capacity(STDERR_TAIL_LIMIT)));

        let stdout_pending = Arc::clone(&pending);
        let stderr_capture = Arc::clone(&stderr_tail);

        let mut proc_builder = Process::new(program)
            .args(args)
            .stdin(StdinMode::Piped)
            .timeout(Duration::from_hours(24))
            .label(format!("mcp:{server}"))
            .on_stdout_line(move |line| {
                handle_stdio_stdout_line(line, &stdout_pending);
            })
            .on_stderr_line(move |line| {
                let mut tail = stderr_capture
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                if tail.len() >= STDERR_TAIL_LIMIT {
                    tail.pop_front();
                }
                tail.push_back(line.to_string());
            });

        if let Some(dir) = cwd {
            proc_builder = proc_builder.cwd(dir);
        }
        for (k, v) in env {
            proc_builder = proc_builder.env(k, v);
        }

        let mut running = proc_builder
            .spawn()
            .map_err(|err| McpClientError::Spawn(err.to_string()))?;
        let stdin = running.take_stdin();

        Ok(Self {
            next_id: AtomicU64::new(1),
            pending,
            stdin: Arc::new(Mutex::new(stdin)),
            process: Arc::new(Mutex::new(Some(running))),
            stderr_tail,
        })
    }

    fn stderr_summary(&self) -> String {
        let tail = self
            .stderr_tail
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if tail.is_empty() {
            "no stderr output".to_string()
        } else {
            tail.iter().cloned().collect::<Vec<_>>().join(" | ")
        }
    }

    async fn write_frame(&self, frame: &Value) -> Result<(), McpClientError> {
        let mut encoded = serde_json::to_vec(frame)
            .map_err(|err| McpClientError::Protocol(format!("serialize JSON-RPC frame: {err}")))?;
        encoded.push(b'\n');

        let stdin = Arc::clone(&self.stdin);
        let write_res = tokio::task::spawn_blocking(move || {
            use std::io::Write;
            let mut guard = stdin.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(pipe) = guard.as_mut() else {
                return Err("stdin closed".to_string());
            };
            pipe.write_all(&encoded)
                .map_err(|err| format!("stdin write failed: {err}"))?;
            pipe.flush()
                .map_err(|err| format!("stdin flush failed: {err}"))
        })
        .await
        .map_err(|err| McpClientError::Transport(format!("stdio write join failed: {err}")))?;

        if let Err(reason) = write_res {
            return Err(McpClientError::Closed(format!(
                "{reason} ({})",
                self.stderr_summary()
            )));
        }
        Ok(())
    }

    fn is_process_finished(&self) -> bool {
        let mut guard = self.process.lock().unwrap_or_else(PoisonError::into_inner);
        guard.as_mut().is_none_or(RunningProcess::is_finished)
    }

    async fn request(
        &self,
        method: &str,
        params: Option<Value>,
        timeout: Duration,
    ) -> Result<Value, McpClientError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, mut rx) = oneshot::channel();
        {
            let mut map = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
            map.insert(id, tx);
        }

        let mut payload = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
        });
        if let Some(params_val) = params {
            payload["params"] = params_val;
        }

        if let Err(err) = self.write_frame(&payload).await {
            let mut map = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
            map.remove(&id);
            return Err(err);
        }

        let deadline = tokio::time::Instant::now() + timeout;
        let mut ticker = tokio::time::interval(PROCESS_POLL_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                res = &mut rx => {
                    break match res {
                        Ok(inner) => inner,
                        Err(_) => Err(McpClientError::Closed(self.stderr_summary())),
                    };
                }
                () = tokio::time::sleep_until(deadline) => {
                    let mut map = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
                    map.remove(&id);
                    break Err(McpClientError::Timeout {
                        method: method.to_string(),
                        timeout_ms: timeout.as_millis() as u64,
                    });
                }
                _ = ticker.tick() => {
                    if let Ok(inner) = rx.try_recv() {
                        break inner;
                    }
                    if self.is_process_finished() {
                        let mut map = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
                        map.remove(&id);
                        break Err(McpClientError::Closed(format!(
                            "process exited before answering `{method}` ({})",
                            self.stderr_summary()
                        )));
                    }
                }
            }
        }
    }

    async fn notify(&self, method: &str, params: Option<Value>) -> Result<(), McpClientError> {
        let mut payload = json!({
            "jsonrpc": "2.0",
            "method": method,
        });
        if let Some(params_val) = params {
            payload["params"] = params_val;
        }
        self.write_frame(&payload).await
    }

    async fn close(&self) {
        {
            let mut stdin = self.stdin.lock().unwrap_or_else(PoisonError::into_inner);
            drop(stdin.take());
        }
        let proc_arc = Arc::clone(&self.process);
        let _ = tokio::task::spawn_blocking(move || {
            let mut guard = proc_arc.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(mut running) = guard.take() {
                running.kill_and_wait(Duration::from_millis(500));
            }
        })
        .await;

        let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        for (_, tx) in pending.drain() {
            let _ = tx.send(Err(McpClientError::Closed("client closed".to_string())));
        }
    }
}

impl Drop for StdioTransport {
    fn drop(&mut self) {
        if let Ok(mut stdin) = self.stdin.lock() {
            drop(stdin.take());
        }
        if let Ok(mut guard) = self.process.lock() {
            if let Some(mut running) = guard.take() {
                running.kill_and_wait(Duration::from_millis(200));
            }
        }
    }
}

fn handle_stdio_stdout_line(line: &str, pending: &PendingMap) {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return;
    }
    let Ok(value) = serde_json::from_str::<Value>(trimmed) else {
        return;
    };
    let Some(id) = value.get("id").and_then(Value::as_u64) else {
        return;
    };
    let parsed = parse_jsonrpc_response(&value);
    let tx = {
        let mut map = pending.lock().unwrap_or_else(PoisonError::into_inner);
        map.remove(&id)
    };
    if let Some(sender) = tx {
        let _ = sender.send(parsed);
    }
}

struct HttpTransport {
    url: String,
    client: reqwest::Client,
    headers: HeaderMap,
    bearer_token: Option<String>,
    session_id: RwLock<Option<String>>,
    next_id: AtomicU64,
}

impl HttpTransport {
    fn new(
        raw_url: &str,
        raw_headers: &BTreeMap<String, String>,
        bearer_token: Option<String>,
        call_timeout: Duration,
    ) -> Result<Self, McpClientError> {
        let parsed = Url::parse(raw_url)
            .map_err(|err| McpClientError::InvalidConfig(format!("invalid MCP URL: {err}")))?;
        if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
            return Err(McpClientError::InvalidConfig(format!(
                "MCP HTTP URL must use http:// or https://: `{raw_url}`"
            )));
        }

        let mut headers = HeaderMap::new();
        for (k, v) in raw_headers {
            if k.chars().any(char::is_control) || v.chars().any(char::is_control) {
                return Err(McpClientError::InvalidConfig(format!(
                    "MCP header `{k}` contains invalid control characters"
                )));
            }
            let name = HeaderName::from_bytes(k.as_bytes()).map_err(|err| {
                McpClientError::InvalidConfig(format!("invalid MCP header name `{k}`: {err}"))
            })?;
            let value = HeaderValue::from_str(v).map_err(|err| {
                McpClientError::InvalidConfig(format!("invalid MCP header value for `{k}`: {err}"))
            })?;
            headers.insert(name, value);
        }

        let client = reqwest::Client::builder()
            .timeout(call_timeout)
            .build()
            .map_err(|err| {
                McpClientError::Transport(format!("failed to build HTTP client: {err}"))
            })?;

        Ok(Self {
            url: parsed.to_string(),
            client,
            headers,
            bearer_token,
            session_id: RwLock::new(None),
            next_id: AtomicU64::new(1),
        })
    }

    fn build_request_headers(&self, session_id: Option<&str>) -> Result<HeaderMap, McpClientError> {
        let mut out = self.headers.clone();
        out.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        out.insert(
            ACCEPT,
            HeaderValue::from_static("application/json, text/event-stream"),
        );
        if let Some(sid) = session_id {
            if let Ok(val) = HeaderValue::from_str(sid) {
                out.insert(HeaderName::from_static("mcp-session-id"), val);
            }
        }
        let has_auth = out
            .keys()
            .any(|name| name.as_str().eq_ignore_ascii_case("authorization"));
        if !has_auth {
            if let Some(token) = &self.bearer_token {
                let auth_value = format!("Bearer {token}");
                let header_val = HeaderValue::from_str(&auth_value).map_err(|err| {
                    McpClientError::InvalidConfig(format!("invalid bearer token: {err}"))
                })?;
                out.insert(reqwest::header::AUTHORIZATION, header_val);
            }
        }
        Ok(out)
    }

    async fn send_payload(
        &self,
        method: &str,
        request_id: Option<u64>,
        payload: &Value,
        timeout: Duration,
    ) -> Result<Value, McpClientError> {
        let session_snapshot = self.session_id.read().await.clone();
        let headers = self.build_request_headers(session_snapshot.as_deref())?;

        let response = tokio::time::timeout(
            timeout,
            self.client
                .post(&self.url)
                .headers(headers)
                .json(payload)
                .send(),
        )
        .await
        .map_err(|_| McpClientError::Timeout {
            method: method.to_string(),
            timeout_ms: timeout.as_millis() as u64,
        })?
        .map_err(|err| McpClientError::Transport(err.to_string()))?;

        let status = response.status();
        if status == reqwest::StatusCode::UNAUTHORIZED {
            let www_authenticate = response
                .headers()
                .get(reqwest::header::WWW_AUTHENTICATE)
                .and_then(|val| val.to_str().ok())
                .map(str::to_string);
            return Err(McpClientError::NeedsAuth { www_authenticate });
        }

        if let Some(new_sid) = response
            .headers()
            .get("mcp-session-id")
            .and_then(|val| val.to_str().ok())
            .filter(|sid| !sid.is_empty())
        {
            *self.session_id.write().await = Some(new_sid.to_string());
        }

        if status == reqwest::StatusCode::ACCEPTED && request_id.is_none() {
            return Ok(Value::Null);
        }

        let content_type = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|val| val.to_str().ok())
            .unwrap_or_default()
            .to_ascii_lowercase();

        let body_text = response
            .text()
            .await
            .map_err(|err| McpClientError::Transport(err.to_string()))?;

        if !status.is_success() {
            return Err(McpClientError::Transport(format!(
                "HTTP {}: {}",
                status.as_u16(),
                body_text.trim()
            )));
        }

        if request_id.is_none() && body_text.trim().is_empty() {
            return Ok(Value::Null);
        }

        if content_type.contains("text/event-stream") {
            return parse_sse_jsonrpc_response(&body_text, request_id);
        }

        let value: Value = serde_json::from_str(&body_text).map_err(|err| {
            McpClientError::Protocol(format!("invalid JSON-RPC response body: {err}"))
        })?;
        parse_jsonrpc_response(&value)
    }

    async fn request(
        &self,
        method: &str,
        params: Option<Value>,
        timeout: Duration,
    ) -> Result<Value, McpClientError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut payload = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
        });
        if let Some(params_val) = params {
            payload["params"] = params_val;
        }
        self.send_payload(method, Some(id), &payload, timeout).await
    }

    async fn notify(&self, method: &str, params: Option<Value>, timeout: Duration) {
        let mut payload = json!({
            "jsonrpc": "2.0",
            "method": method,
        });
        if let Some(params_val) = params {
            payload["params"] = params_val;
        }
        let _ = self.send_payload(method, None, &payload, timeout).await;
    }
}

fn parse_sse_jsonrpc_response(
    raw_body: &str,
    expected_id: Option<u64>,
) -> Result<Value, McpClientError> {
    let normalized = raw_body.replace("\r\n", "\n");
    let mut fallback: Option<Value> = None;

    for block in normalized.split("\n\n") {
        let data_lines: Vec<&str> = block
            .lines()
            .filter_map(|line| {
                line.strip_prefix("data:")
                    .map(|rest| rest.strip_prefix(' ').unwrap_or(rest))
            })
            .collect();
        if data_lines.is_empty() {
            continue;
        }
        let joined = data_lines.join("\n");
        let trimmed = joined.trim();
        if trimmed.is_empty() || trimmed == "[DONE]" {
            continue;
        }
        let Ok(value) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let msg_id = value.get("id").and_then(Value::as_u64);
        if expected_id.is_some() && msg_id == expected_id {
            return parse_jsonrpc_response(&value);
        }
        if msg_id.is_some() && fallback.is_none() {
            fallback = Some(value);
        }
    }

    if let Some(value) = fallback {
        return parse_jsonrpc_response(&value);
    }

    Err(McpClientError::Protocol(
        "SSE stream ended without a JSON-RPC response".to_string(),
    ))
}

fn parse_jsonrpc_response(value: &Value) -> Result<Value, McpClientError> {
    if let Some(err_obj) = value.get("error").filter(|v| !v.is_null()) {
        let code = err_obj
            .get("code")
            .and_then(Value::as_i64)
            .unwrap_or(-32603);
        let message = err_obj
            .get("message")
            .and_then(Value::as_str)
            .unwrap_or("Unknown MCP RPC error")
            .to_string();
        return Err(McpClientError::Rpc { code, message });
    }
    Ok(value.get("result").cloned().unwrap_or(Value::Null))
}

enum ClientTransport {
    Stdio(StdioTransport),
    Http(HttpTransport),
}

impl ClientTransport {
    async fn request(
        &self,
        method: &str,
        params: Option<Value>,
        timeout: Duration,
    ) -> Result<Value, McpClientError> {
        match self {
            Self::Stdio(stdio) => stdio.request(method, params, timeout).await,
            Self::Http(http) => http.request(method, params, timeout).await,
        }
    }

    async fn notify(&self, method: &str, params: Option<Value>, timeout: Duration) {
        match self {
            Self::Stdio(stdio) => {
                let _ = stdio.notify(method, params).await;
            }
            Self::Http(http) => {
                http.notify(method, params, timeout).await;
            }
        }
    }

    async fn close(&self) {
        if let Self::Stdio(stdio) = self {
            stdio.close().await;
        }
    }
}

/// Connected MCP client session with negotiated server metadata and typed RPC helpers.
pub struct McpClient {
    server_name: String,
    server_info: McpServerInfo,
    call_timeout: Duration,
    transport: ClientTransport,
}

impl std::fmt::Debug for McpClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpClient")
            .field("server_name", &self.server_name)
            .field("server_info", &self.server_info)
            .finish_non_exhaustive()
    }
}

impl McpClient {
    /// Spawn a sandboxed stdio MCP server and complete `initialize` + `notifications/initialized`.
    ///
    /// # Errors
    ///
    /// Returns [`McpClientError`] if spawning fails, the handshake times out, or `initialize` fails.
    pub async fn connect_stdio(
        server: impl Into<String>,
        command: &[String],
        cwd: Option<&PathBuf>,
        env: &BTreeMap<String, String>,
        startup_timeout: Duration,
        call_timeout: Duration,
    ) -> Result<Self, McpClientError> {
        let server_name = server.into();
        let stdio = StdioTransport::spawn(&server_name, command, cwd, env)?;
        let transport = ClientTransport::Stdio(stdio);
        Self::handshake(server_name, transport, startup_timeout, call_timeout).await
    }

    /// Connect to a Streamable HTTP/SSE MCP endpoint and complete `initialize` + `notifications/initialized`.
    ///
    /// # Errors
    ///
    /// Returns [`McpClientError`] if the URL/headers are invalid, auth is required (`401`), or
    /// `initialize` fails.
    pub async fn connect_http(
        server: impl Into<String>,
        url: &str,
        headers: &BTreeMap<String, String>,
        bearer_token: Option<String>,
        startup_timeout: Duration,
        call_timeout: Duration,
    ) -> Result<Self, McpClientError> {
        let server_name = server.into();
        let http = HttpTransport::new(url, headers, bearer_token, call_timeout)?;
        let transport = ClientTransport::Http(http);
        Self::handshake(server_name, transport, startup_timeout, call_timeout).await
    }

    async fn handshake(
        server_name: String,
        transport: ClientTransport,
        startup_timeout: Duration,
        call_timeout: Duration,
    ) -> Result<Self, McpClientError> {
        let init_params = json!({
            "protocolVersion": DEFAULT_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {
                "name": "resec-ai",
                "version": env!("CARGO_PKG_VERSION"),
            }
        });

        let init_result = match transport
            .request("initialize", Some(init_params), startup_timeout)
            .await
        {
            Ok(res) => res,
            Err(err) => {
                transport.close().await;
                return Err(err);
            }
        };

        let server_info_val = init_result.get("serverInfo").unwrap_or(&Value::Null);
        let server_info = McpServerInfo {
            name: server_info_val
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or(&server_name)
                .to_string(),
            version: server_info_val
                .get("version")
                .and_then(Value::as_str)
                .unwrap_or("0.0.0")
                .to_string(),
            protocol_version: init_result
                .get("protocolVersion")
                .and_then(Value::as_str)
                .unwrap_or(DEFAULT_PROTOCOL_VERSION)
                .to_string(),
        };

        transport
            .notify("notifications/initialized", None, startup_timeout)
            .await;

        Ok(Self {
            server_name,
            server_info,
            call_timeout,
            transport,
        })
    }

    /// Logical server name from configuration.
    #[must_use]
    pub fn server_name(&self) -> &str {
        &self.server_name
    }

    /// Server identity and negotiated protocol version returned by `initialize`.
    #[must_use]
    pub fn server_info(&self) -> &McpServerInfo {
        &self.server_info
    }

    /// List all tools exposed by this server via `tools/list` (following `nextCursor` pagination).
    ///
    /// # Errors
    ///
    /// Returns [`McpClientError`] if the RPC fails, times out, or returns an unexpected shape.
    pub async fn list_tools(&self) -> Result<Vec<McpToolInfo>, McpClientError> {
        let mut cursor: Option<String> = None;
        let mut tools = Vec::new();
        for _ in 0..MAX_PAGINATION_PAGES {
            let params = cursor.as_ref().map(|c| json!({ "cursor": c }));
            let result = self
                .transport
                .request("tools/list", params, self.call_timeout)
                .await?;
            let items = result
                .get("tools")
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    McpClientError::Protocol("tools/list missing `tools` array".into())
                })?;
            for item in items {
                let Some(name) = item.get("name").and_then(Value::as_str) else {
                    continue;
                };
                tools.push(McpToolInfo {
                    server: self.server_name.clone(),
                    name: name.to_string(),
                    description: item
                        .get("description")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    input_schema: item
                        .get("inputSchema")
                        .cloned()
                        .unwrap_or_else(|| json!({ "type": "object" })),
                });
            }
            cursor = result
                .get("nextCursor")
                .and_then(Value::as_str)
                .filter(|c| !c.is_empty())
                .map(str::to_string);
            if cursor.is_none() {
                break;
            }
        }
        Ok(tools)
    }

    /// Invoke a tool via `tools/call`.
    ///
    /// # Errors
    ///
    /// Returns [`McpClientError`] if the RPC fails or times out.
    pub async fn call_tool(
        &self,
        name: &str,
        arguments: Value,
    ) -> Result<McpToolCallResult, McpClientError> {
        let params = json!({
            "name": name,
            "arguments": arguments,
        });
        let result = self
            .transport
            .request("tools/call", Some(params), self.call_timeout)
            .await?;
        let content = result
            .get("content")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let is_error = result
            .get("isError")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let structured_content = result.get("structuredContent").cloned();
        Ok(McpToolCallResult {
            content,
            is_error,
            structured_content,
        })
    }

    /// List concrete resources via `resources/list` (following pagination).
    ///
    /// # Errors
    ///
    /// Returns [`McpClientError`] if the RPC fails or returns an invalid payload.
    pub async fn list_resources(&self) -> Result<Vec<McpResource>, McpClientError> {
        let mut cursor: Option<String> = None;
        let mut resources = Vec::new();
        for _ in 0..MAX_PAGINATION_PAGES {
            let params = cursor.as_ref().map(|c| json!({ "cursor": c }));
            let result = self
                .transport
                .request("resources/list", params, self.call_timeout)
                .await?;
            let items = result
                .get("resources")
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    McpClientError::Protocol("resources/list missing `resources` array".into())
                })?;
            for item in items {
                let (Some(uri), Some(name)) = (
                    item.get("uri").and_then(Value::as_str),
                    item.get("name").and_then(Value::as_str),
                ) else {
                    continue;
                };
                resources.push(McpResource {
                    server: self.server_name.clone(),
                    uri: uri.to_string(),
                    name: name.to_string(),
                    description: item
                        .get("description")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    mime_type: item
                        .get("mimeType")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                });
            }
            cursor = result
                .get("nextCursor")
                .and_then(Value::as_str)
                .filter(|c| !c.is_empty())
                .map(str::to_string);
            if cursor.is_none() {
                break;
            }
        }
        Ok(resources)
    }

    /// List URI templates via `resources/templates/list`.
    ///
    /// # Errors
    ///
    /// Returns [`McpClientError`] if the RPC fails or returns an invalid payload.
    pub async fn list_resource_templates(
        &self,
    ) -> Result<Vec<McpResourceTemplate>, McpClientError> {
        let mut cursor: Option<String> = None;
        let mut templates = Vec::new();
        for _ in 0..MAX_PAGINATION_PAGES {
            let params = cursor.as_ref().map(|c| json!({ "cursor": c }));
            let result = self
                .transport
                .request("resources/templates/list", params, self.call_timeout)
                .await?;
            let items = result
                .get("resourceTemplates")
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    McpClientError::Protocol(
                        "resources/templates/list missing `resourceTemplates` array".into(),
                    )
                })?;
            for item in items {
                let (Some(uri_template), Some(name)) = (
                    item.get("uriTemplate").and_then(Value::as_str),
                    item.get("name").and_then(Value::as_str),
                ) else {
                    continue;
                };
                templates.push(McpResourceTemplate {
                    server: self.server_name.clone(),
                    uri_template: uri_template.to_string(),
                    name: name.to_string(),
                    description: item
                        .get("description")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    mime_type: item
                        .get("mimeType")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                });
            }
            cursor = result
                .get("nextCursor")
                .and_then(Value::as_str)
                .filter(|c| !c.is_empty())
                .map(str::to_string);
            if cursor.is_none() {
                break;
            }
        }
        Ok(templates)
    }

    /// Read resource contents for `uri` via `resources/read`.
    ///
    /// # Errors
    ///
    /// Returns [`McpClientError`] if the RPC fails or returns an invalid payload.
    pub async fn read_resource(&self, uri: &str) -> Result<McpResourceContent, McpClientError> {
        let result = self
            .transport
            .request(
                "resources/read",
                Some(json!({ "uri": uri })),
                self.call_timeout,
            )
            .await?;
        let items = result
            .get("contents")
            .and_then(Value::as_array)
            .ok_or_else(|| {
                McpClientError::Protocol("resources/read missing `contents` array".into())
            })?;
        let mut contents = Vec::new();
        for item in items {
            let item_uri = item
                .get("uri")
                .and_then(Value::as_str)
                .unwrap_or(uri)
                .to_string();
            let mime_type = item
                .get("mimeType")
                .and_then(Value::as_str)
                .map(str::to_string);
            if let Some(text) = item.get("text").and_then(Value::as_str) {
                contents.push(McpResourcePart::Text {
                    uri: item_uri,
                    text: text.to_string(),
                    mime_type,
                });
            } else if let Some(blob) = item.get("blob").and_then(Value::as_str) {
                contents.push(McpResourcePart::Blob {
                    uri: item_uri,
                    blob: blob.to_string(),
                    mime_type,
                });
            }
        }
        Ok(McpResourceContent { contents })
    }

    /// List prompts advertised by this server via `prompts/list`.
    ///
    /// # Errors
    ///
    /// Returns [`McpClientError`] if the RPC fails or returns an invalid payload.
    pub async fn list_prompts(&self) -> Result<Vec<McpPromptInfo>, McpClientError> {
        let mut cursor: Option<String> = None;
        let mut prompts = Vec::new();
        for _ in 0..MAX_PAGINATION_PAGES {
            let params = cursor.as_ref().map(|c| json!({ "cursor": c }));
            let result = self
                .transport
                .request("prompts/list", params, self.call_timeout)
                .await?;
            let items = result
                .get("prompts")
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    McpClientError::Protocol("prompts/list missing `prompts` array".into())
                })?;
            for item in items {
                let Some(name) = item.get("name").and_then(Value::as_str) else {
                    continue;
                };
                prompts.push(McpPromptInfo {
                    server: self.server_name.clone(),
                    name: name.to_string(),
                    description: item
                        .get("description")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    arguments: item
                        .get("arguments")
                        .and_then(Value::as_array)
                        .cloned()
                        .unwrap_or_default(),
                });
            }
            cursor = result
                .get("nextCursor")
                .and_then(Value::as_str)
                .filter(|c| !c.is_empty())
                .map(str::to_string);
            if cursor.is_none() {
                break;
            }
        }
        Ok(prompts)
    }

    /// Expand a named prompt template via `prompts/get`.
    ///
    /// # Errors
    ///
    /// Returns [`McpClientError`] if the RPC fails or times out.
    pub async fn get_prompt(
        &self,
        name: &str,
        arguments: Option<BTreeMap<String, String>>,
    ) -> Result<McpPromptResult, McpClientError> {
        let mut params = json!({ "name": name });
        if let Some(args) = arguments {
            params["arguments"] = json!(args);
        }
        let result = self
            .transport
            .request("prompts/get", Some(params), self.call_timeout)
            .await?;
        Ok(McpPromptResult {
            description: result
                .get("description")
                .and_then(Value::as_str)
                .map(str::to_string),
            messages: result
                .get("messages")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default(),
        })
    }

    /// Terminate any underlying child process and close the client transport.
    pub async fn close(&self) {
        self.transport.close().await;
    }
}
