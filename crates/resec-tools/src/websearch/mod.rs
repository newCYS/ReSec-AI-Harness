//! `OpenCode`-parity multi-provider web search tool with MCP/REST providers,
//! random affinity selection, HTTP 429 cooldown failover, and bounded responses.

pub mod mcp;
pub mod providers;

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use tokio::time::Instant;

use resec_sandbox::CancelToken;

use crate::error::{ErrorCode, ToolError};
use crate::tool_def::{schema_of, Tool, ToolContext, ToolFuture, ToolOutput};

use self::providers::{
    current_utc_year, ExaProvider, FirecrawlProvider, ParallelProvider, TavilyProvider,
    TinyFishProvider,
};

/// Default text output returned when a web search completes with zero hits.
pub const NO_RESULTS: &str = "No search results found. Please try a different query.";

const DEFAULT_COOLDOWN: Duration = Duration::from_secs(60);

/// Parameters accepted by [`WebSearchTool`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WebSearchParams {
    /// Search query string.
    pub query: String,
    /// Optional explicit provider identifier (`"exa"`, `"tavily"`, `"firecrawl"`,
    /// `"parallel"`, or `"tinyfish"`).
    #[serde(default, rename = "providerID")]
    pub provider_id: Option<String>,
}

/// Normalized single search hit returned by any [`WebSearchProvider`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct WebSearchResult {
    /// Target page URL.
    pub url: String,
    /// Optional result title.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Optional extracted snippet, highlight, or summary text.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    /// Optional publish timestamp in Unix epoch milliseconds.
    #[serde(skip_serializing_if = "Option::is_none", rename = "publishedMs")]
    pub published_ms: Option<i64>,
    /// Optional normalized ISO-8601 UTC publish timestamp.
    #[serde(skip_serializing_if = "Option::is_none", rename = "publishedIso")]
    pub published_iso: Option<String>,
}

/// Provider selection strategy configured on [`WebSearchTool`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum WebSearchSelection {
    /// Pin searches to a specific provider ID.
    Provider(String),
    /// Select a random available provider with per-session affinity and HTTP 429 failover.
    #[default]
    Random,
    /// Disable web searches globally.
    Disabled,
}

/// Error returned by a [`WebSearchProvider`] execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebSearchError {
    /// Provider identifier that produced this failure.
    pub provider_id: String,
    /// Optional HTTP status code (e.g. `401`, `429`).
    pub status: Option<u16>,
    /// Optional `Retry-After` duration in milliseconds for `429` responses.
    pub retry_after_ms: Option<u64>,
    /// Human-readable error detail.
    pub message: String,
    /// Whether execution was cancelled cooperatively.
    pub cancelled: bool,
}

impl WebSearchError {
    /// Create a generic message error for `provider_id`.
    #[must_use]
    pub fn message(provider_id: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            provider_id: provider_id.into(),
            status: None,
            retry_after_ms: None,
            message: message.into(),
            cancelled: false,
        }
    }

    /// Create an HTTP status error for `provider_id`.
    #[must_use]
    pub fn http(
        provider_id: impl Into<String>,
        status: u16,
        retry_after_ms: Option<u64>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            provider_id: provider_id.into(),
            status: Some(status),
            retry_after_ms,
            message: message.into(),
            cancelled: false,
        }
    }

    /// Create a cancellation error for `provider_id`.
    #[must_use]
    pub fn cancelled(provider_id: impl Into<String>) -> Self {
        Self {
            provider_id: provider_id.into(),
            status: None,
            retry_after_ms: None,
            message: String::from("Web search cancelled"),
            cancelled: true,
        }
    }

    /// Convert this provider error into a structured [`ToolError`].
    #[must_use]
    pub fn to_tool_error(&self, query: &str) -> ToolError {
        if self.cancelled {
            return ToolError::cancelled();
        }
        let details = serde_json::json!({
            "provider": self.provider_id,
            "status": self.status,
        });
        let err = match self.status {
            Some(401) => ToolError::no_permission("Web search authentication failed (HTTP 401)"),
            Some(429) => ToolError::new(ErrorCode::OverLimit, "Web search rate limited (HTTP 429)"),
            Some(code) => ToolError::new(
                ErrorCode::ProgramFailed,
                format!("Web search request failed (HTTP {code})"),
            ),
            None => ToolError::new(
                ErrorCode::ProgramFailed,
                format!("Unable to search the web for {query}: {}", self.message),
            ),
        };
        err.with_details(details)
    }
}

/// Async search integration backend used by [`WebSearchTool`].
pub trait WebSearchProvider: Send + Sync {
    /// Unique lowercase identifier (`"exa"`, `"tavily"`, `"firecrawl"`, etc.).
    fn id(&self) -> &str;
    /// Human-readable display name.
    fn name(&self) -> &str;
    /// Environment variable name holding an optional API key for this provider.
    fn env_var(&self) -> &str;
    /// Execute a web search query, returning normalized search hits.
    fn search<'a>(
        &'a self,
        query: &'a str,
        api_key: Option<&'a str>,
        cancel: &'a CancelToken,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<WebSearchResult>, WebSearchError>> + Send + 'a>>;
}

#[derive(Default)]
struct SearchState {
    selection: WebSearchSelection,
    cooldowns: HashMap<String, (Instant, WebSearchError)>,
    affinity: HashMap<Option<String>, String>,
}

/// Multi-provider web search tool supporting Exa, Firecrawl, Parallel, Tavily,
/// and `TinyFish` backends with `429` cooldown failover and session affinity.
pub struct WebSearchTool {
    providers: Vec<Arc<dyn WebSearchProvider>>,
    api_keys: HashMap<String, String>,
    state: Arc<Mutex<SearchState>>,
    rng_seq: AtomicU64,
}

impl Default for WebSearchTool {
    fn default() -> Self {
        Self::new()
    }
}

impl WebSearchTool {
    /// Build a [`WebSearchTool`] preloaded with all 5 default search providers
    /// and [`WebSearchSelection::Random`].
    #[must_use]
    pub fn new() -> Self {
        let providers: Vec<Arc<dyn WebSearchProvider>> = vec![
            Arc::new(ExaProvider::new()),
            Arc::new(FirecrawlProvider::new()),
            Arc::new(ParallelProvider::new()),
            Arc::new(TavilyProvider::new()),
            Arc::new(TinyFishProvider::new()),
        ];
        Self::with_providers(providers)
    }

    /// Build a [`WebSearchTool`] with a custom ordered provider list.
    #[must_use]
    pub fn with_providers(providers: Vec<Arc<dyn WebSearchProvider>>) -> Self {
        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(1, |d| u64::try_from(d.as_nanos()).unwrap_or(1));
        Self {
            providers,
            api_keys: HashMap::new(),
            state: Arc::new(Mutex::new(SearchState {
                selection: WebSearchSelection::Random,
                cooldowns: HashMap::new(),
                affinity: HashMap::new(),
            })),
            rng_seq: AtomicU64::new(seed | 1),
        }
    }

    /// Override the initial provider selection strategy.
    #[must_use]
    pub fn with_selection(self, selection: WebSearchSelection) -> Self {
        self.set_selection(selection);
        self
    }

    /// Set an explicit API key override for `provider_id`.
    #[must_use]
    pub fn with_api_key(mut self, provider_id: impl Into<String>, key: impl Into<String>) -> Self {
        self.api_keys.insert(provider_id.into(), key.into());
        self
    }

    /// Update the active provider selection strategy.
    pub fn set_selection(&self, selection: WebSearchSelection) {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.selection = selection;
    }

    /// Return metadata (`id`, `name`) of all registered providers.
    #[must_use]
    pub fn provider_ids(&self) -> Vec<&str> {
        self.providers.iter().map(|p| p.id()).collect()
    }

    fn find_provider(&self, id: &str) -> Option<Arc<dyn WebSearchProvider>> {
        self.providers.iter().find(|p| p.id() == id).cloned()
    }

    fn next_random_index(&self, len: usize) -> usize {
        if len <= 1 {
            return 0;
        }
        let prev = self
            .rng_seq
            .fetch_add(0x9E37_79B9_7F4A_7C15, Ordering::Relaxed);
        let mut z = prev;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^= z >> 31;
        #[allow(clippy::cast_possible_truncation)]
        {
            (z as usize) % len
        }
    }

    fn resolve_api_key(
        &self,
        provider: &dyn WebSearchProvider,
        ctx: &ToolContext,
    ) -> Option<String> {
        if let Some(meta_key) = ctx
            .metadata
            .get("apiKeys")
            .and_then(|m| m.get(provider.id()))
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            return Some(meta_key.to_string());
        }
        if let Some(configured) = self.api_keys.get(provider.id()).filter(|s| !s.is_empty()) {
            return Some(configured.clone());
        }
        std::env::var(provider.env_var())
            .ok()
            .filter(|s| !s.is_empty())
    }

    fn select_initial_provider(
        &self,
        requested_id: Option<&str>,
        session_key: Option<String>,
    ) -> Result<(Arc<dyn WebSearchProvider>, bool), ToolError> {
        if let Some(pid) = requested_id {
            let provider = self.find_provider(pid).ok_or_else(|| {
                ToolError::not_found(format!("Web search provider not found: {pid}"))
            })?;
            return Ok((provider, false));
        }

        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let selection = guard.selection.clone();
        match selection {
            WebSearchSelection::Disabled => Err(ToolError::no_permission("Web search is disabled")),
            WebSearchSelection::Provider(pid) => {
                let provider = self.find_provider(&pid).ok_or_else(|| {
                    ToolError::not_found(format!("Web search provider not found: {pid}"))
                })?;
                Ok((provider, false))
            }
            WebSearchSelection::Random => {
                if self.providers.is_empty() {
                    return Err(ToolError::no_permission(
                        "No web search providers are configured",
                    ));
                }
                let now = Instant::now();
                guard.cooldowns.retain(|_, (until, _)| *until > now);

                if let Some(aff_id) = guard
                    .affinity
                    .get(&session_key)
                    .filter(|aff_id| !guard.cooldowns.contains_key(*aff_id))
                {
                    if let Some(p) = self.find_provider(aff_id) {
                        return Ok((p, true));
                    }
                }

                let available: Vec<Arc<dyn WebSearchProvider>> = self
                    .providers
                    .iter()
                    .filter(|p| !guard.cooldowns.contains_key(p.id()))
                    .cloned()
                    .collect();

                let chosen = if available.is_empty() {
                    let idx = self.next_random_index(self.providers.len());
                    Arc::clone(&self.providers[idx])
                } else {
                    let idx = self.next_random_index(available.len());
                    Arc::clone(&available[idx])
                };
                guard.affinity.insert(session_key, chosen.id().to_string());
                Ok((chosen, true))
            }
        }
    }

    fn select_failover_provider(
        &self,
        session_key: Option<String>,
        attempted: &HashSet<String>,
    ) -> Option<Arc<dyn WebSearchProvider>> {
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        guard.cooldowns.retain(|_, (until, _)| *until > now);

        let available: Vec<Arc<dyn WebSearchProvider>> = self
            .providers
            .iter()
            .filter(|p| !attempted.contains(p.id()) && !guard.cooldowns.contains_key(p.id()))
            .cloned()
            .collect();
        if available.is_empty() {
            return None;
        }
        let idx = self.next_random_index(available.len());
        let chosen = Arc::clone(&available[idx]);
        guard.affinity.insert(session_key, chosen.id().to_string());
        Some(chosen)
    }

    fn record_cooldown(&self, provider_id: &str, err: WebSearchError) {
        let delay = err
            .retry_after_ms
            .map_or(DEFAULT_COOLDOWN, Duration::from_millis);
        let mut guard = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .cooldowns
            .insert(provider_id.to_string(), (Instant::now() + delay, err));
    }
}

impl Tool for WebSearchTool {
    fn id(&self) -> &'static str {
        "websearch"
    }

    fn description(&self) -> &'static str {
        static DESC: OnceLock<&'static str> = OnceLock::new();
        DESC.get_or_init(|| {
            let year = current_utc_year();
            let text = format!(
                "Search the web using the configured search integration. Use this for current information beyond knowledge cutoff.\n\nThe current year is {year}. Use this year when searching for recent information or current events."
            );
            Box::leak(text.into_boxed_str())
        })
    }

    fn parameters_schema(&self) -> serde_json::Value {
        schema_of::<WebSearchParams>()
    }

    fn run<'a>(&'a self, ctx: &'a ToolContext, args: serde_json::Value) -> ToolFuture<'a> {
        Box::pin(async move {
            ctx.cancel.check().map_err(ToolError::from)?;

            let params: WebSearchParams = serde_json::from_value(args)
                .map_err(|err| ToolError::invalid(format!("Invalid websearch arguments: {err}")))?;
            if params.query.trim().is_empty() {
                return Err(ToolError::invalid("websearch query must not be empty"));
            }

            let session_key = ctx
                .metadata
                .get("sessionID")
                .and_then(|v| v.as_str())
                .map(ToString::to_string);

            let (mut provider, random_mode) =
                self.select_initial_provider(params.provider_id.as_deref(), session_key.clone())?;
            let mut attempted = HashSet::new();

            loop {
                ctx.cancel.check().map_err(ToolError::from)?;
                attempted.insert(provider.id().to_string());
                let api_key = self.resolve_api_key(provider.as_ref(), ctx);

                match provider
                    .search(&params.query, api_key.as_deref(), &ctx.cancel)
                    .await
                {
                    Ok(results) => {
                        let content = format_search_results(&results);
                        return Ok(ToolOutput::text(content).with_details(serde_json::json!({
                            "provider": provider.id(),
                            "results": results,
                        })));
                    }
                    Err(err) => {
                        if !random_mode || err.status != Some(429) {
                            return Err(err.to_tool_error(&params.query));
                        }
                        let pid = provider.id().to_string();
                        self.record_cooldown(&pid, err.clone());
                        if let Some(next_provider) =
                            self.select_failover_provider(session_key.clone(), &attempted)
                        {
                            provider = next_provider;
                            continue;
                        }
                        return Err(err.to_tool_error(&params.query));
                    }
                }
            }
        })
    }
}

/// Format normalized web search results as Markdown sections, or [`NO_RESULTS`] when empty.
#[must_use]
pub fn format_search_results(results: &[WebSearchResult]) -> String {
    if results.is_empty() {
        return String::from(NO_RESULTS);
    }

    results
        .iter()
        .map(|item| {
            let title = item.title.as_deref().unwrap_or(&item.url);
            let published = item
                .published_iso
                .as_deref()
                .map(|iso| format!("\nPublished: {iso}"))
                .unwrap_or_default();
            let content = item
                .content
                .as_deref()
                .filter(|c| !c.is_empty())
                .map(|c| format!("\n\n{c}"))
                .unwrap_or_default();
            format!("## [{title}]({}){published}{content}", item.url)
        })
        .collect::<Vec<_>>()
        .join("\n\n")
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;
    use std::sync::atomic::AtomicUsize;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::mcp::{parse_mcp_response, MAX_MCP_RESPONSE_BYTES};
    use super::*;

    type ReqHandler = Arc<dyn Fn(&str, &HashMap<String, String>, &str) -> MockHttp + Send + Sync>;

    struct MockHttp {
        status: &'static str,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    impl MockHttp {
        fn json_ok(body: impl Into<Vec<u8>>) -> Self {
            Self {
                status: "200 OK",
                headers: vec![("Content-Type".into(), "application/json".into())],
                body: body.into(),
            }
        }
    }

    async fn spawn_mock_http(handler: ReqHandler) -> (String, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let handler = Arc::clone(&handler);
                tokio::spawn(async move {
                    let mut raw = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let mut header_end = None;
                    let mut expected_body_len = 0usize;

                    loop {
                        let Ok(n) = socket.read(&mut chunk).await else {
                            return;
                        };
                        if n == 0 {
                            break;
                        }
                        raw.extend_from_slice(&chunk[..n]);
                        if header_end.is_none() {
                            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                                let head_str = String::from_utf8_lossy(&raw[..pos]);
                                for line in head_str.lines() {
                                    if let Some((k, v)) = line.split_once(':') {
                                        if k.trim().eq_ignore_ascii_case("content-length") {
                                            expected_body_len = v.trim().parse().unwrap_or(0);
                                        }
                                    }
                                }
                                header_end = Some(pos + 4);
                            }
                        }
                        if let Some(he) = header_end {
                            if raw.len() >= he + expected_body_len {
                                break;
                            }
                        }
                    }

                    let he = header_end.unwrap_or(raw.len());
                    let head_str = String::from_utf8_lossy(&raw[..he]);
                    let mut lines = head_str.lines();
                    let req_line = lines.next().unwrap_or("");
                    let path = req_line.split_whitespace().nth(1).unwrap_or("/");
                    let mut hdrs = HashMap::new();
                    for line in lines {
                        if line.is_empty() {
                            break;
                        }
                        if let Some((k, v)) = line.split_once(':') {
                            hdrs.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                        }
                    }
                    let body = String::from_utf8_lossy(&raw[he..]).to_string();

                    let resp = handler(path, &hdrs, &body);
                    let mut wire = format!("HTTP/1.1 {}\r\nConnection: close\r\n", resp.status);
                    for (k, v) in &resp.headers {
                        let _ = write!(wire, "{k}: {v}\r\n");
                    }
                    let _ = write!(wire, "Content-Length: {}\r\n\r\n", resp.body.len());
                    let _ = socket.write_all(wire.as_bytes()).await;
                    let _ = socket.write_all(&resp.body).await;
                    let _ = socket.shutdown().await;
                });
            }
        });
        (format!("http://{addr}"), handle)
    }

    fn test_ctx() -> ToolContext {
        ToolContext {
            cwd: std::path::PathBuf::from("."),
            cancel: CancelToken::new(),
            on_update: None,
            metadata: serde_json::Value::Null,
        }
    }

    #[test]
    fn parses_mcp_json_and_sse_responses() {
        let json_res = parse_mcp_response(r#"{"jsonrpc":"2.0","id":1,"result":{"ok":1}}"#)
            .unwrap()
            .unwrap();
        assert_eq!(json_res["ok"], 1);

        let sse = "event: message\ndata: {}\n\nevent: message\ndata: {\"jsonrpc\":\"2.0\",\"result\":{\"items\":[42]}}\n";
        let sse_res = parse_mcp_response(sse).unwrap().unwrap();
        assert_eq!(sse_res["items"][0], 42);
    }

    #[tokio::test]
    async fn exa_provider_parses_blocks_and_passes_api_key_and_enforces_256kib_cap() {
        let seen_paths = Arc::new(Mutex::new(Vec::new()));
        let paths_ref = Arc::clone(&seen_paths);
        let (base, srv) = spawn_mock_http(Arc::new(move |path, _, body| {
            paths_ref.lock().unwrap().push(path.to_string());
            if body.contains("oversize") {
                return MockHttp::json_ok(vec![b'x'; MAX_MCP_RESPONSE_BYTES + 64]);
            }
            let block = "Title: Rust Docs\nPublished: 2025-02-01\nURL: https://rust-lang.org\nHighlights:\nSystems programming";
            let sse = format!(
                "data: {{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":{}}}]}}}}\n\n",
                serde_json::to_string(block).unwrap()
            );
            MockHttp {
                status: "200 OK",
                headers: vec![("Content-Type".into(), "text/event-stream".into())],
                body: sse.into_bytes(),
            }
        }))
        .await;

        let tool = WebSearchTool::with_providers(vec![Arc::new(
            ExaProvider::new().with_endpoint(format!("{base}/mcp")),
        )])
        .with_selection(WebSearchSelection::Provider("exa".into()))
        .with_api_key("exa", "secret-exa-key");

        let out = tool
            .run(&test_ctx(), serde_json::json!({ "query": "rust language" }))
            .await
            .unwrap();
        let md = out.first_text().unwrap();
        assert!(md.contains("## [Rust Docs](https://rust-lang.org)"));
        assert!(md.contains("Published: 2025-02-01T00:00:00.000Z"));
        assert!(md.contains("Systems programming"));
        assert_eq!(
            seen_paths.lock().unwrap()[0],
            "/mcp?exaApiKey=secret-exa-key"
        );

        let cap_err = tool
            .run(&test_ctx(), serde_json::json!({ "query": "oversize" }))
            .await
            .unwrap_err();
        assert_eq!(cap_err.code, ErrorCode::ProgramFailed);
        assert!(cap_err.to_string().contains("262144"));

        srv.abort();
    }

    #[tokio::test]
    async fn tavily_firecrawl_and_parallel_providers_handle_keyed_and_keyless_calls() {
        let tavily_headers = Arc::new(Mutex::new(Vec::new()));
        let th = Arc::clone(&tavily_headers);

        let (base, srv) = spawn_mock_http(Arc::new(move |path, hdrs, _| match path {
            "/tavily" => {
                th.lock().unwrap().push(hdrs.clone());
                MockHttp::json_ok(
                    serde_json::to_vec(&serde_json::json!({
                        "results": [{
                            "title": "Tavily Hit",
                            "url": "https://tavily.example/hit",
                            "content": "Key snippet"
                        }]
                    }))
                    .unwrap(),
                )
            }
            "/firecrawl" => MockHttp::json_ok(
                serde_json::to_vec(&serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {
                        "content": [{
                            "type": "text",
                            "text": "{\"success\":true,\"data\":{\"web\":[{\"url\":\"https://fc.example\",\"title\":\"FC Hit\",\"description\":\"Desc\"}]}}"
                        }]
                    }
                }))
                .unwrap(),
            ),
            "/parallel" => MockHttp::json_ok(
                serde_json::to_vec(&serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {
                        "content": [{ "type": "text", "text": "ok" }],
                        "structuredContent": {
                            "search_id": "s1",
                            "session_id": "sess1",
                            "results": [{
                                "url": "https://par.example",
                                "title": "Parallel Hit",
                                "publish_date": "2024-11-10T08:00:00Z",
                                "excerpts": ["E1", "E2"]
                            }]
                        }
                    }
                }))
                .unwrap(),
            ),
            _ => MockHttp::json_ok(b"{}".to_vec()),
        }))
        .await;

        let tool = WebSearchTool::with_providers(vec![
            Arc::new(TavilyProvider::new().with_endpoint(format!("{base}/tavily"))),
            Arc::new(FirecrawlProvider::new().with_endpoint(format!("{base}/firecrawl"))),
            Arc::new(ParallelProvider::new().with_endpoint(format!("{base}/parallel"))),
        ]);

        // Keyless Tavily
        let args_t = serde_json::json!({ "query": "q1", "providerID": "tavily" });
        let t_out = tool.run(&test_ctx(), args_t).await.unwrap();
        assert!(t_out
            .first_text()
            .unwrap()
            .contains("## [Tavily Hit](https://tavily.example/hit)"));
        let hdrs_t = tavily_headers.lock().unwrap()[0].clone();
        assert_eq!(
            hdrs_t.get("x-tavily-access-mode").map(String::as_str),
            Some("keyless")
        );
        assert_eq!(
            hdrs_t.get("x-client-name").map(String::as_str),
            Some("opencode2")
        );

        // Firecrawl + Parallel
        let args_f = serde_json::json!({ "query": "q2", "providerID": "firecrawl" });
        let f_out = tool.run(&test_ctx(), args_f).await.unwrap();
        assert!(f_out
            .first_text()
            .unwrap()
            .contains("## [FC Hit](https://fc.example)"));

        let args_p = serde_json::json!({ "query": "q3", "providerID": "parallel" });
        let p_out = tool.run(&test_ctx(), args_p).await.unwrap();
        let p_md = p_out.first_text().unwrap();
        assert!(p_md.contains("Published: 2024-11-10T08:00:00.000Z"));
        assert!(p_md.contains("E1\n\nE2"));

        srv.abort();
    }

    #[tokio::test]
    async fn tinyfish_performs_keyed_session_handshake_and_keyless_direct_search() {
        let methods = Arc::new(Mutex::new(Vec::new()));
        let methods_ref = Arc::clone(&methods);
        let (base, srv) = spawn_mock_http(Arc::new(move |_, hdrs, body| {
            let parsed: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
            let method = parsed["method"].as_str().unwrap_or("").to_string();
            methods_ref.lock().unwrap().push((method.clone(), hdrs.clone()));
            match method.as_str() {
                "initialize" => MockHttp {
                    status: "200 OK",
                    headers: vec![
                        ("Content-Type".into(), "application/json".into()),
                        ("Mcp-Session-Id".into(), "tf-sess-99".into()),
                    ],
                    body: br#"{"jsonrpc":"2.0","id":1,"result":{}}"#.to_vec(),
                },
                "notifications/initialized" => MockHttp::json_ok(b"{}".to_vec()),
                _ => MockHttp::json_ok(
                    serde_json::to_vec(&serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {
                            "content": [{
                                "type": "text",
                                "text": "{\"results\":[{\"url\":\"https://tf.example\",\"title\":\"Tiny\",\"snippet\":\"Snip\"}]}"
                            }]
                        }
                    }))
                    .unwrap(),
                ),
            }
        }))
        .await;

        // Keyed TinyFish flow
        let keyed_tool = WebSearchTool::with_providers(vec![Arc::new(
            TinyFishProvider::new().with_endpoint(format!("{base}/mcp")),
        )])
        .with_selection(WebSearchSelection::Provider("tinyfish".into()))
        .with_api_key("tinyfish", "tf-key");

        let out = keyed_tool
            .run(&test_ctx(), serde_json::json!({ "query": "tinyfish" }))
            .await
            .unwrap();
        assert!(out
            .first_text()
            .unwrap()
            .contains("## [Tiny](https://tf.example)"));

        {
            let trace = methods.lock().unwrap();
            assert_eq!(trace.len(), 3);
            assert_eq!(trace[0].0, "initialize");
            assert_eq!(
                trace[0].1.get("x-api-key").map(String::as_str),
                Some("tf-key")
            );
            assert_eq!(trace[1].0, "notifications/initialized");
            assert_eq!(
                trace[1].1.get("mcp-session-id").map(String::as_str),
                Some("tf-sess-99")
            );
            assert_eq!(trace[2].0, "tools/call");
            assert_eq!(
                trace[2].1.get("mcp-session-id").map(String::as_str),
                Some("tf-sess-99")
            );
        }

        // Keyless TinyFish skips initialize and sets X-TinyFish-Access-Mode: keyless
        methods.lock().unwrap().clear();
        let keyless_tool = WebSearchTool::with_providers(vec![Arc::new(
            TinyFishProvider::new().with_endpoint(format!("{base}/mcp")),
        )])
        .with_selection(WebSearchSelection::Provider("tinyfish".into()));
        let keyless_out = keyless_tool
            .run(
                &test_ctx(),
                serde_json::json!({ "query": "tinyfish keyless" }),
            )
            .await
            .unwrap();
        assert!(keyless_out
            .first_text()
            .unwrap()
            .contains("## [Tiny](https://tf.example)"));
        let trace2 = methods.lock().unwrap();
        assert_eq!(trace2.len(), 1);
        assert_eq!(trace2[0].0, "tools/call");
        assert_eq!(
            trace2[0]
                .1
                .get("x-tinyfish-access-mode")
                .map(String::as_str),
            Some("keyless")
        );

        srv.abort();
    }

    #[tokio::test]
    async fn handles_429_cooldown_failover_401_disabled_empty_and_cancellation() {
        let tavily_calls = Arc::new(AtomicUsize::new(0));
        let tc = Arc::clone(&tavily_calls);
        let (base, srv) = spawn_mock_http(Arc::new(move |path, _, body| match path {
            "/rate-limited" => {
                tc.fetch_add(1, Ordering::Relaxed);
                MockHttp {
                    status: "429 Too Many Requests",
                    headers: vec![("Retry-After".into(), "30".into())],
                    body: b"rate limit".to_vec(),
                }
            }
            "/unauth" => MockHttp {
                status: "401 Unauthorized",
                headers: Vec::new(),
                body: b"bad key".to_vec(),
            },
            "/empty" => MockHttp::json_ok(br#"{"results":[]}"#.to_vec()),
            "/backup" if body.contains("hello") => MockHttp::json_ok(
                serde_json::to_vec(&serde_json::json!({
                    "results": [{
                        "title": "Backup Hit",
                        "url": "https://backup.example",
                        "content": "Recovered"
                    }]
                }))
                .unwrap(),
            ),
            _ => MockHttp::json_ok(b"{}".to_vec()),
        }))
        .await;

        // 429 cooldown failover in Random mode: pre-seed session affinity to `tavily`,
        // observe 429 + Retry-After, automatic failover to `backup`, and cooldown sticky behavior.
        let tool = WebSearchTool::with_providers(vec![
            Arc::new(TavilyProvider::new().with_endpoint(format!("{base}/rate-limited"))),
            Arc::new(TavilyFailoverMock {
                endpoint: format!("{base}/backup"),
            }),
        ]);
        tool.state
            .lock()
            .unwrap()
            .affinity
            .insert(Some("s-failover".to_string()), "tavily".to_string());

        let mut sess_ctx = test_ctx();
        sess_ctx.metadata = serde_json::json!({ "sessionID": "s-failover" });
        let out = tool
            .run(&sess_ctx, serde_json::json!({ "query": "hello" }))
            .await
            .unwrap();
        assert_eq!(out.details.as_ref().unwrap()["provider"], "backup");
        assert!(out
            .first_text()
            .unwrap()
            .contains("## [Backup Hit](https://backup.example)"));
        assert_eq!(tavily_calls.load(Ordering::Relaxed), 1);

        // Next call while cooled down must stick to backup without hitting rate-limited tavily.
        let out2 = tool
            .run(&sess_ctx, serde_json::json!({ "query": "hello" }))
            .await
            .unwrap();
        assert_eq!(out2.details.as_ref().unwrap()["provider"], "backup");
        assert_eq!(tavily_calls.load(Ordering::Relaxed), 1);

        // Explicit 401 -> NoPermission + standard message
        let auth_tool = WebSearchTool::with_providers(vec![Arc::new(
            TavilyProvider::new().with_endpoint(format!("{base}/unauth")),
        )])
        .with_selection(WebSearchSelection::Provider("tavily".into()));
        let auth_err = auth_tool
            .run(&test_ctx(), serde_json::json!({ "query": "test" }))
            .await
            .unwrap_err();
        assert_eq!(auth_err.code, ErrorCode::NoPermission);
        assert!(auth_err.to_string().contains("HTTP 401"));

        // Empty results -> NO_RESULTS
        let empty_tool = WebSearchTool::with_providers(vec![Arc::new(
            TavilyProvider::new().with_endpoint(format!("{base}/empty")),
        )])
        .with_selection(WebSearchSelection::Provider("tavily".into()));
        let empty_out = empty_tool
            .run(&test_ctx(), serde_json::json!({ "query": "nothing" }))
            .await
            .unwrap();
        assert_eq!(empty_out.first_text().unwrap(), NO_RESULTS);

        // Disabled mode
        empty_tool.set_selection(WebSearchSelection::Disabled);
        let dis_err = empty_tool
            .run(&test_ctx(), serde_json::json!({ "query": "x" }))
            .await
            .unwrap_err();
        assert_eq!(dis_err.code, ErrorCode::NoPermission);

        // Cancellation
        let cancel_ctx = test_ctx();
        cancel_ctx.cancel.cancel();
        let cancel_err = tool
            .run(&cancel_ctx, serde_json::json!({ "query": "x" }))
            .await
            .unwrap_err();
        assert_eq!(cancel_err.code, ErrorCode::Cancelled);

        srv.abort();
    }

    struct TavilyFailoverMock {
        endpoint: String,
    }

    impl WebSearchProvider for TavilyFailoverMock {
        fn id(&self) -> &'static str {
            "backup"
        }

        fn name(&self) -> &'static str {
            "Backup"
        }

        fn env_var(&self) -> &'static str {
            "BACKUP_API_KEY"
        }

        fn search<'a>(
            &'a self,
            query: &'a str,
            _api_key: Option<&'a str>,
            cancel: &'a CancelToken,
        ) -> Pin<Box<dyn Future<Output = Result<Vec<WebSearchResult>, WebSearchError>> + Send + 'a>>
        {
            Box::pin(async move {
                let inner = TavilyProvider::new().with_endpoint(&self.endpoint);
                inner.search(query, None, cancel).await
            })
        }
    }
}
