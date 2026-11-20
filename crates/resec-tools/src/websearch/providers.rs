//! Built-in web search providers matching `OpenCode` search integrations
//! (Exa, Firecrawl, Parallel, Tavily, `TinyFish`).

use std::future::Future;
use std::pin::Pin;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Deserialize;
use serde_json::{json, Value};
use tokio::sync::OnceCell;
use url::Url;

use resec_sandbox::CancelToken;

use super::mcp::{call_mcp_tool, send_json_post, JsonPostSpec, MCP_TIMEOUT};
use super::{WebSearchError, WebSearchProvider, WebSearchResult};

const DEFAULT_USER_AGENT: &str =
    "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; OpenCode-User/1.0";

/// Default Exa MCP endpoint.
pub const EXA_ENDPOINT: &str = "https://mcp.exa.ai/mcp";
/// Default Tavily REST endpoint.
pub const TAVILY_ENDPOINT: &str = "https://api.tavily.com/search";
/// Default Firecrawl MCP endpoint.
pub const FIRECRAWL_ENDPOINT: &str = "https://mcp.firecrawl.dev/v2/mcp";
/// Default Parallel MCP endpoint.
pub const PARALLEL_ENDPOINT: &str = "https://search.parallel.ai/mcp";
/// Default `TinyFish` MCP endpoint.
pub const TINYFISH_ENDPOINT: &str = "https://agent.tinyfish.ai/mcp";

async fn shared_http_client<'a>(
    cell: &'a OnceCell<reqwest::Client>,
    provider_id: &str,
) -> Result<&'a reqwest::Client, WebSearchError> {
    cell.get_or_try_init(|| async {
        reqwest::Client::builder()
            .no_proxy()
            .build()
            .map_err(|err| {
                WebSearchError::message(provider_id, format!("HTTP client init failed: {err}"))
            })
    })
    .await
}

fn extract_first_mcp_text(result: Option<&Value>) -> Option<&str> {
    let items = result?.get("content")?.as_array()?;
    items.iter().find_map(|item| {
        if item.get("type").and_then(Value::as_str) == Some("text") {
            item.get("text")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
        } else {
            None
        }
    })
}

/// Exa MCP web search provider (`mcp.exa.ai/mcp`, `EXA_API_KEY`).
pub struct ExaProvider {
    endpoint: String,
    client: OnceCell<reqwest::Client>,
}

impl Default for ExaProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl ExaProvider {
    /// Create an Exa provider targeting [`EXA_ENDPOINT`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            endpoint: EXA_ENDPOINT.to_string(),
            client: OnceCell::const_new(),
        }
    }

    /// Override the Exa MCP endpoint URL (e.g., for testing).
    #[must_use]
    pub fn with_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.endpoint = endpoint.into();
        self
    }
}

impl WebSearchProvider for ExaProvider {
    fn id(&self) -> &'static str {
        "exa"
    }

    fn name(&self) -> &'static str {
        "Exa"
    }

    fn env_var(&self) -> &'static str {
        "EXA_API_KEY"
    }

    fn search<'a>(
        &'a self,
        query: &'a str,
        api_key: Option<&'a str>,
        cancel: &'a CancelToken,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<WebSearchResult>, WebSearchError>> + Send + 'a>>
    {
        Box::pin(async move {
            let client = shared_http_client(&self.client, "exa").await?;
            let mut url = Url::parse(&self.endpoint).map_err(|err| {
                WebSearchError::message("exa", format!("Invalid Exa endpoint URL: {err}"))
            })?;
            if let Some(key) = api_key.filter(|k| !k.is_empty()) {
                url.query_pairs_mut().append_pair("exaApiKey", key);
            }
            let result = call_mcp_tool(
                client,
                "exa",
                url.as_str(),
                "web_search_exa",
                json!({ "query": query, "numResults": 8 }),
                &[],
                cancel,
            )
            .await?;
            Ok(extract_first_mcp_text(result.as_ref())
                .map(parse_exa_blocks)
                .unwrap_or_default())
        })
    }
}

fn parse_exa_blocks(text: &str) -> Vec<WebSearchResult> {
    text.split("\n\n---\n\n")
        .filter_map(|block| {
            let url = find_field_line(block, "URL:")?;
            let title = find_field_line(block, "Title:").filter(|t| t != "N/A");
            let published_raw = find_field_line(block, "Published:").filter(|p| p != "N/A");
            let (published_ms, published_iso) = published_raw
                .as_deref()
                .and_then(parse_published_timestamp)
                .map_or((None, None), |(ms, iso)| (Some(ms), Some(iso)));
            let content = extract_exa_content(block);

            Some(WebSearchResult {
                url,
                title,
                content,
                published_ms,
                published_iso,
            })
        })
        .collect()
}

fn find_field_line(block: &str, prefix: &str) -> Option<String> {
    for line in block.lines() {
        if let Some(rest) = line.strip_prefix(prefix) {
            let trimmed = rest.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn extract_exa_content(block: &str) -> Option<String> {
    let lines: Vec<&str> = block.lines().collect();
    for (idx, line) in lines.iter().enumerate() {
        let rest_inline = line
            .strip_prefix("Highlights:")
            .or_else(|| line.strip_prefix("Text:"));
        if let Some(inline) = rest_inline {
            let mut joined = inline.trim().to_string();
            let tail = lines[idx + 1..].join("\n");
            let tail_trim = tail.trim();
            if !tail_trim.is_empty() {
                if !joined.is_empty() {
                    joined.push('\n');
                }
                joined.push_str(tail_trim);
            }
            if !joined.is_empty() {
                return Some(joined);
            }
            return None;
        }
    }
    None
}

/// Tavily REST search provider (`api.tavily.com/search`, `TAVILY_API_KEY`).
pub struct TavilyProvider {
    endpoint: String,
    user_agent: String,
    client: OnceCell<reqwest::Client>,
}

impl Default for TavilyProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl TavilyProvider {
    /// Create a Tavily provider targeting [`TAVILY_ENDPOINT`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            endpoint: TAVILY_ENDPOINT.to_string(),
            user_agent: DEFAULT_USER_AGENT.to_string(),
            client: OnceCell::const_new(),
        }
    }

    /// Override the Tavily search endpoint URL (e.g., for testing).
    #[must_use]
    pub fn with_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.endpoint = endpoint.into();
        self
    }

    /// Override the `User-Agent` header sent to Tavily.
    #[must_use]
    pub fn with_user_agent(mut self, ua: impl Into<String>) -> Self {
        self.user_agent = ua.into();
        self
    }
}

#[derive(Deserialize)]
struct TavilyResponse {
    #[serde(default)]
    results: Vec<TavilyItem>,
}

#[derive(Deserialize)]
struct TavilyItem {
    title: String,
    url: String,
    #[serde(default)]
    content: String,
}

impl WebSearchProvider for TavilyProvider {
    fn id(&self) -> &'static str {
        "tavily"
    }

    fn name(&self) -> &'static str {
        "Tavily"
    }

    fn env_var(&self) -> &'static str {
        "TAVILY_API_KEY"
    }

    fn search<'a>(
        &'a self,
        query: &'a str,
        api_key: Option<&'a str>,
        cancel: &'a CancelToken,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<WebSearchResult>, WebSearchError>> + Send + 'a>>
    {
        Box::pin(async move {
            let client = shared_http_client(&self.client, "tavily").await?;
            let auth_header;
            let mut headers: Vec<(&str, &str)> = vec![
                ("User-Agent", &self.user_agent),
                ("X-Client-Name", "opencode2"),
            ];
            if let Some(key) = api_key.filter(|k| !k.is_empty()) {
                auth_header = format!("Bearer {key}");
                headers.push(("Authorization", &auth_header));
            } else {
                headers.push(("X-Tavily-Access-Mode", "keyless"));
            }

            let payload = json!({
                "query": query,
                "search_depth": "basic",
                "chunks_per_source": 3,
                "max_results": 8,
            });
            let spec = JsonPostSpec {
                provider_id: "tavily",
                url: &self.endpoint,
                payload: &payload,
                extra_headers: &headers,
                timeout: MCP_TIMEOUT,
                label: "Tavily web search",
            };
            let (body, _) = send_json_post(client, &spec, cancel).await?;
            let parsed: TavilyResponse = serde_json::from_str(&body).map_err(|err| {
                WebSearchError::message("tavily", format!("Invalid Tavily response JSON: {err}"))
            })?;

            Ok(parsed
                .results
                .into_iter()
                .map(|item| WebSearchResult {
                    url: item.url,
                    title: (!item.title.is_empty()).then_some(item.title),
                    content: (!item.content.is_empty()).then_some(item.content),
                    published_ms: None,
                    published_iso: None,
                })
                .collect())
        })
    }
}

/// Firecrawl MCP search provider (`mcp.firecrawl.dev/v2/mcp`, `FIRECRAWL_API_KEY`).
pub struct FirecrawlProvider {
    endpoint: String,
    user_agent: String,
    client: OnceCell<reqwest::Client>,
}

impl Default for FirecrawlProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl FirecrawlProvider {
    /// Create a Firecrawl provider targeting [`FIRECRAWL_ENDPOINT`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            endpoint: FIRECRAWL_ENDPOINT.to_string(),
            user_agent: DEFAULT_USER_AGENT.to_string(),
            client: OnceCell::const_new(),
        }
    }

    /// Override the Firecrawl MCP endpoint URL (e.g., for testing).
    #[must_use]
    pub fn with_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.endpoint = endpoint.into();
        self
    }
}

#[derive(Deserialize)]
struct FirecrawlResponse {
    success: bool,
    data: FirecrawlData,
}

#[derive(Deserialize)]
struct FirecrawlData {
    #[serde(default)]
    web: Vec<FirecrawlItem>,
}

#[derive(Deserialize)]
struct FirecrawlItem {
    url: String,
    title: Option<String>,
    description: Option<String>,
}

impl WebSearchProvider for FirecrawlProvider {
    fn id(&self) -> &'static str {
        "firecrawl"
    }

    fn name(&self) -> &'static str {
        "Firecrawl"
    }

    fn env_var(&self) -> &'static str {
        "FIRECRAWL_API_KEY"
    }

    fn search<'a>(
        &'a self,
        query: &'a str,
        api_key: Option<&'a str>,
        cancel: &'a CancelToken,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<WebSearchResult>, WebSearchError>> + Send + 'a>>
    {
        Box::pin(async move {
            let client = shared_http_client(&self.client, "firecrawl").await?;
            let auth_header;
            let mut headers: Vec<(&str, &str)> = vec![("User-Agent", &self.user_agent)];
            if let Some(key) = api_key.filter(|k| !k.is_empty()) {
                auth_header = format!("Bearer {key}");
                headers.push(("Authorization", &auth_header));
            }
            let result = call_mcp_tool(
                client,
                "firecrawl",
                &self.endpoint,
                "firecrawl_search",
                json!({ "query": query, "limit": 8 }),
                &headers,
                cancel,
            )
            .await?;

            let Some(raw) = extract_first_mcp_text(result.as_ref()) else {
                return Ok(Vec::new());
            };
            let parsed: FirecrawlResponse = serde_json::from_str(raw).map_err(|err| {
                WebSearchError::message(
                    "firecrawl",
                    format!("Invalid Firecrawl search payload JSON: {err}"),
                )
            })?;
            if !parsed.success {
                return Ok(Vec::new());
            }

            Ok(parsed
                .data
                .web
                .into_iter()
                .map(|item| WebSearchResult {
                    url: item.url,
                    title: item.title.filter(|t| !t.is_empty()),
                    content: item.description.filter(|d| !d.is_empty()),
                    published_ms: None,
                    published_iso: None,
                })
                .collect())
        })
    }
}

/// Parallel MCP search provider (`search.parallel.ai/mcp`, `PARALLEL_API_KEY`).
pub struct ParallelProvider {
    endpoint: String,
    user_agent: String,
    client: OnceCell<reqwest::Client>,
}

impl Default for ParallelProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl ParallelProvider {
    /// Create a Parallel provider targeting [`PARALLEL_ENDPOINT`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            endpoint: PARALLEL_ENDPOINT.to_string(),
            user_agent: DEFAULT_USER_AGENT.to_string(),
            client: OnceCell::const_new(),
        }
    }

    /// Override the Parallel MCP endpoint URL (e.g., for testing).
    #[must_use]
    pub fn with_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.endpoint = endpoint.into();
        self
    }
}

#[derive(Deserialize)]
struct ParallelStructured {
    #[serde(default)]
    results: Vec<ParallelItem>,
}

#[derive(Deserialize)]
struct ParallelItem {
    url: String,
    title: Option<String>,
    publish_date: Option<String>,
    #[serde(default)]
    excerpts: Vec<String>,
}

impl WebSearchProvider for ParallelProvider {
    fn id(&self) -> &'static str {
        "parallel"
    }

    fn name(&self) -> &'static str {
        "Parallel"
    }

    fn env_var(&self) -> &'static str {
        "PARALLEL_API_KEY"
    }

    fn search<'a>(
        &'a self,
        query: &'a str,
        api_key: Option<&'a str>,
        cancel: &'a CancelToken,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<WebSearchResult>, WebSearchError>> + Send + 'a>>
    {
        Box::pin(async move {
            let client = shared_http_client(&self.client, "parallel").await?;
            let auth_header;
            let mut headers: Vec<(&str, &str)> = vec![("User-Agent", &self.user_agent)];
            if let Some(key) = api_key.filter(|k| !k.is_empty()) {
                auth_header = format!("Bearer {key}");
                headers.push(("Authorization", &auth_header));
            }

            let result = call_mcp_tool(
                client,
                "parallel",
                &self.endpoint,
                "web_search",
                json!({
                    "objective": query,
                    "search_queries": [query],
                }),
                &headers,
                cancel,
            )
            .await?;

            let Some(structured_val) = result.as_ref().and_then(|v| v.get("structuredContent"))
            else {
                return Ok(Vec::new());
            };
            let structured: ParallelStructured = serde_json::from_value(structured_val.clone())
                .map_err(|err| {
                    WebSearchError::message(
                        "parallel",
                        format!("Invalid Parallel search response: {err}"),
                    )
                })?;

            Ok(structured
                .results
                .into_iter()
                .map(|item| {
                    let (published_ms, published_iso) = item
                        .publish_date
                        .as_deref()
                        .and_then(parse_published_timestamp)
                        .map_or((None, None), |(ms, iso)| (Some(ms), Some(iso)));
                    let excerpts: Vec<String> = item
                        .excerpts
                        .into_iter()
                        .filter(|e| !e.is_empty())
                        .collect();
                    let content = (!excerpts.is_empty()).then(|| excerpts.join("\n\n"));
                    WebSearchResult {
                        url: item.url,
                        title: item.title.filter(|t| !t.is_empty()),
                        content,
                        published_ms,
                        published_iso,
                    }
                })
                .collect())
        })
    }
}

/// `TinyFish` MCP search provider (`agent.tinyfish.ai/mcp`, `TINYFISH_API_KEY`).
pub struct TinyFishProvider {
    endpoint: String,
    user_agent: String,
    client: OnceCell<reqwest::Client>,
}

impl Default for TinyFishProvider {
    fn default() -> Self {
        Self::new()
    }
}

impl TinyFishProvider {
    /// Create a `TinyFish` provider targeting [`TINYFISH_ENDPOINT`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            endpoint: TINYFISH_ENDPOINT.to_string(),
            user_agent: DEFAULT_USER_AGENT.to_string(),
            client: OnceCell::const_new(),
        }
    }

    /// Override the `TinyFish` MCP endpoint URL (e.g., for testing).
    #[must_use]
    pub fn with_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.endpoint = endpoint.into();
        self
    }

    async fn initialize_session(
        &self,
        client: &reqwest::Client,
        base_headers: &[(&str, &str)],
        cancel: &CancelToken,
    ) -> Result<String, WebSearchError> {
        let init_payload = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": { "name": "opencode", "version": "1.0" },
            }
        });
        let init_spec = JsonPostSpec {
            provider_id: "tinyfish",
            url: &self.endpoint,
            payload: &init_payload,
            extra_headers: base_headers,
            timeout: MCP_TIMEOUT,
            label: "TinyFish initialize",
        };
        let (_, resp_headers) = send_json_post(client, &init_spec, cancel).await?;
        let session = resp_headers
            .get("mcp-session-id")
            .and_then(|v| v.to_str().ok())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                WebSearchError::message(
                    "tinyfish",
                    "TinyFish MCP initialize did not return an Mcp-Session-Id header",
                )
            })?
            .to_string();

        let notify_payload = json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
        });
        let mut notify_headers = base_headers.to_vec();
        notify_headers.push(("Mcp-Session-Id", &session));
        let notify_spec = JsonPostSpec {
            provider_id: "tinyfish",
            url: &self.endpoint,
            payload: &notify_payload,
            extra_headers: &notify_headers,
            timeout: MCP_TIMEOUT,
            label: "TinyFish initialized notification",
        };
        let _ = send_json_post(client, &notify_spec, cancel).await?;
        Ok(session)
    }
}

#[derive(Deserialize)]
struct TinyFishResponse {
    #[serde(default)]
    results: Vec<TinyFishItem>,
}

#[derive(Deserialize)]
struct TinyFishItem {
    url: String,
    title: String,
    #[serde(default)]
    snippet: String,
}

impl WebSearchProvider for TinyFishProvider {
    fn id(&self) -> &'static str {
        "tinyfish"
    }

    fn name(&self) -> &'static str {
        "TinyFish"
    }

    fn env_var(&self) -> &'static str {
        "TINYFISH_API_KEY"
    }

    fn search<'a>(
        &'a self,
        query: &'a str,
        api_key: Option<&'a str>,
        cancel: &'a CancelToken,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<WebSearchResult>, WebSearchError>> + Send + 'a>>
    {
        Box::pin(async move {
            let client = shared_http_client(&self.client, "tinyfish").await?;
            let mut base_headers: Vec<(&str, &str)> = vec![("User-Agent", &self.user_agent)];
            let session_id;
            if let Some(key) = api_key.filter(|k| !k.is_empty()) {
                base_headers.push(("X-API-Key", key));
                session_id = Some(
                    self.initialize_session(client, &base_headers, cancel)
                        .await?,
                );
            } else {
                base_headers.push(("X-TinyFish-Access-Mode", "keyless"));
                session_id = None;
            }

            let mut call_headers = base_headers;
            if let Some(sid) = session_id.as_deref() {
                call_headers.push(("Mcp-Session-Id", sid));
            }
            let result = call_mcp_tool(
                client,
                "tinyfish",
                &self.endpoint,
                "search",
                json!({ "query": query }),
                &call_headers,
                cancel,
            )
            .await?;

            let Some(raw) = extract_first_mcp_text(result.as_ref()) else {
                return Ok(Vec::new());
            };
            let parsed: TinyFishResponse = serde_json::from_str(raw).map_err(|err| {
                WebSearchError::message(
                    "tinyfish",
                    format!("Invalid TinyFish response JSON: {err}"),
                )
            })?;

            Ok(parsed
                .results
                .into_iter()
                .map(|item| WebSearchResult {
                    url: item.url,
                    title: (!item.title.is_empty()).then_some(item.title),
                    content: (!item.snippet.is_empty()).then_some(item.snippet),
                    published_ms: None,
                    published_iso: None,
                })
                .collect())
        })
    }
}

/// Current UTC calendar year for tool descriptions.
#[must_use]
pub(crate) fn current_utc_year() -> i32 {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0));
    let days = secs.div_euclid(86_400);
    civil_from_days(days).0
}

/// Parse common ISO-8601 date strings (`YYYY-MM-DD` or `YYYY-MM-DDTHH:MM:SS(.sss)?Z`)
/// into `(epoch_millis, normalized_iso_utc)`.
pub(crate) fn parse_published_timestamp(raw: &str) -> Option<(i64, String)> {
    let s = raw.trim();
    if !s.is_ascii() || s.len() < 10 {
        return None;
    }
    let bytes = s.as_bytes();
    if bytes[4] != b'-' || bytes[7] != b'-' {
        return None;
    }
    let year: i32 = s[0..4].parse().ok()?;
    let month: u32 = s[5..7].parse().ok()?;
    let day: u32 = s[8..10].parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }

    let (hour, min, sec, millis) = if s.len() == 10 {
        (0_i64, 0_i64, 0_i64, 0_i64)
    } else if s.len() >= 19
        && matches!(bytes[10], b'T' | b't' | b' ')
        && bytes[13] == b':'
        && bytes[16] == b':'
    {
        let h: i64 = s[11..13].parse().ok()?;
        let m: i64 = s[14..16].parse().ok()?;
        let sec_val: i64 = s[17..19].parse().ok()?;
        if !(0..=23).contains(&h) || !(0..=59).contains(&m) || !(0..=59).contains(&sec_val) {
            return None;
        }
        let mut ms = 0_i64;
        if let Some(frac_tail) = s.get(19..).and_then(|t| t.strip_prefix('.')) {
            let digits: String = frac_tail
                .chars()
                .take_while(char::is_ascii_digit)
                .take(3)
                .collect();
            if !digits.is_empty() {
                let padded = format!("{digits:0<3}");
                ms = padded.parse().unwrap_or(0);
            }
        }
        (h, m, sec_val, ms)
    } else {
        return None;
    };

    let days = days_from_civil(year, month, day);
    let epoch_ms = days * 86_400_000 + hour * 3_600_000 + min * 60_000 + sec * 1_000 + millis;
    let iso = format_iso_utc(epoch_ms);
    Some((epoch_ms, iso))
}

fn format_iso_utc(epoch_ms: i64) -> String {
    let total_secs = epoch_ms.div_euclid(1_000);
    let millis = epoch_ms.rem_euclid(1_000);
    let days = total_secs.div_euclid(86_400);
    let secs_of_day = total_secs.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let min = (secs_of_day % 3_600) / 60;
    let sec = secs_of_day % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}.{millis:03}Z")
}

/// Howard Hinnant civil-from-days algorithm (inverse of `days_from_civil`).
#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap
)]
const fn civil_from_days(days_since_unix: i64) -> (i32, u32, u32) {
    let z = days_since_unix + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = (y + if m <= 2 { 1 } else { 0 }) as i32;
    (year, m as u32, d as u32)
}

/// Howard Hinnant days-from-civil algorithm (`1970-01-01` -> `0`).
#[allow(clippy::cast_possible_wrap)]
const fn days_from_civil(year: i32, month: u32, day: u32) -> i64 {
    let y = (year as i64) - if month <= 2 { 1 } else { 0 };
    let m = month as i64;
    let d = day as i64;
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400).cast_unsigned();
    let adj_m = if m > 2 { m - 3 } else { m + 9 }.cast_unsigned();
    let doy = (153 * adj_m + 2) / 5 + d.cast_unsigned() - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}
