//! `OpenCode`-parity HTTP/HTTPS fetch tool with SSRF protection, manual
//! redirect validation, bounded streaming reads, and HTML conversion.

pub mod html;
pub mod ssrf;

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use reqwest::header::{
    ACCEPT, ACCEPT_LANGUAGE, CONTENT_LENGTH, CONTENT_TYPE, LOCATION, USER_AGENT,
};
use reqwest::{Response, StatusCode};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use tokio::sync::OnceCell;
use tokio::time::Instant;
use url::Url;

use crate::error::{ErrorCode, ToolError};
use crate::tool_def::{schema_of, Tool, ToolContext, ToolFuture, ToolOutput};

use self::html::{convert_html_to_markdown, extract_text_from_html};
use self::ssrf::{assert_http_url, check_ssrf_url, SsrfBlockedError, SsrfDnsResolver, SsrfPolicy};

/// Maximum response body size in bytes (`5 MiB`).
pub const MAX_RESPONSE_BYTES: usize = 5 * 1024 * 1024;
/// Default request timeout in seconds.
pub const DEFAULT_TIMEOUT_SECONDS: u64 = 30;
/// Maximum allowed request timeout in seconds.
pub const MAX_TIMEOUT_SECONDS: u64 = 120;
/// Maximum number of HTTP redirects followed manually per request.
pub const MAX_REDIRECTS: usize = 10;

const DEFAULT_USER_AGENT: &str = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; OpenCode-User/1.0; +https://opencode.ai";
const CF_FALLBACK_USER_AGENT: &str = "opencode";

/// Output format requested from [`WebFetchTool`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum WebFetchFormat {
    /// Convert HTML responses to Markdown (default). Non-HTML text is returned as-is.
    #[default]
    Markdown,
    /// Extract plain visible text from HTML responses. Non-HTML text is returned as-is.
    Text,
    /// Return raw decoded HTML or textual body unchanged.
    Html,
}

impl WebFetchFormat {
    const fn accept_header(self) -> &'static str {
        match self {
            Self::Markdown => {
                "text/markdown;q=1.0, text/x-markdown;q=0.9, text/plain;q=0.8, text/html;q=0.7, */*;q=0.1"
            }
            Self::Text => {
                "text/plain;q=1.0, text/markdown;q=0.9, text/html;q=0.8, */*;q=0.1"
            }
            Self::Html => {
                "text/html;q=1.0, application/xhtml+xml;q=0.9, text/plain;q=0.8, text/markdown;q=0.7, */*;q=0.1"
            }
        }
    }
}

/// Parameters accepted by [`WebFetchTool`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct WebFetchParams {
    /// HTTP or HTTPS URL to fetch.
    pub url: String,
    /// Output format (`text`, `markdown`, or `html`). Defaults to `markdown`.
    #[serde(default)]
    pub format: WebFetchFormat,
    /// Optional timeout in seconds (positive finite number, clamped to `120` seconds).
    #[serde(default)]
    pub timeout: Option<f64>,
}

/// Fetches web content over HTTP/HTTPS with SSRF guards, manual redirect
/// validation, response size limits, and HTML-to-Markdown/Text conversion.
pub struct WebFetchTool {
    ssrf_policy: SsrfPolicy,
    client: OnceCell<reqwest::Client>,
}

impl Default for WebFetchTool {
    fn default() -> Self {
        Self::new()
    }
}

impl WebFetchTool {
    /// Create a [`WebFetchTool`] with the default [`SsrfPolicy`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            ssrf_policy: SsrfPolicy::new(),
            client: OnceCell::const_new(),
        }
    }

    /// Override the SSRF policy used when validating request URLs and redirect targets.
    #[must_use]
    pub const fn with_ssrf_policy(mut self, policy: SsrfPolicy) -> Self {
        self.ssrf_policy = policy;
        self
    }

    async fn http_client(&self) -> Result<&reqwest::Client, ToolError> {
        self.client
            .get_or_try_init(|| async {
                reqwest::Client::builder()
                    .redirect(reqwest::redirect::Policy::none())
                    .no_proxy()
                    .dns_resolver(Arc::new(SsrfDnsResolver::new(self.ssrf_policy)))
                    .build()
                    .map_err(|err| {
                        ToolError::internal(format!("Failed to initialize HTTP client: {err}"))
                    })
            })
            .await
    }
}

impl Tool for WebFetchTool {
    fn id(&self) -> &'static str {
        "webfetch"
    }

    fn description(&self) -> &'static str {
        "Fetches content from a specified URL and converts HTML to markdown, plain text, or raw HTML."
    }

    fn parameters_schema(&self) -> serde_json::Value {
        schema_of::<WebFetchParams>()
    }

    fn run<'a>(&'a self, ctx: &'a ToolContext, args: serde_json::Value) -> ToolFuture<'a> {
        Box::pin(async move {
            ctx.cancel.check().map_err(ToolError::from)?;

            let params: WebFetchParams = serde_json::from_value(args)
                .map_err(|err| ToolError::invalid(format!("Invalid webfetch arguments: {err}")))?;

            let timeout_duration = parse_timeout(params.timeout)?;
            let initial_url = assert_http_url(&params.url)?;
            let client = self.http_client().await?;
            let deadline = Instant::now() + timeout_duration;

            let (final_url, response) = run_with_deadline_and_cancel(
                &ctx.cancel,
                deadline,
                fetch_following_redirects(
                    client,
                    ctx,
                    &self.ssrf_policy,
                    initial_url,
                    params.format.accept_header(),
                ),
            )
            .await?;

            let content_type_raw = response
                .headers()
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            let mime = extract_mime_essence(&content_type_raw);
            validate_mime(&mime)?;

            let body =
                run_with_deadline_and_cancel(&ctx.cancel, deadline, read_bounded_body(response))
                    .await?;

            let rendered = render_body(&body, &mime, params.format);

            Ok(ToolOutput::text(rendered).with_details(serde_json::json!({
                "url": final_url.as_str(),
                "contentType": content_type_raw,
                "format": params.format,
            })))
        })
    }
}

fn parse_timeout(timeout: Option<f64>) -> Result<Duration, ToolError> {
    const MAX_TIMEOUT_SECS_F64: f64 = 120.0;
    let seconds = match timeout {
        None => return Ok(Duration::from_secs(DEFAULT_TIMEOUT_SECONDS)),
        Some(v) if v.is_finite() && v > 0.0 => v.min(MAX_TIMEOUT_SECS_F64),
        Some(_) => {
            return Err(ToolError::invalid(
                "timeout must be a positive finite number",
            ))
        }
    };
    Ok(Duration::from_secs_f64(seconds))
}

async fn run_with_deadline_and_cancel<F, T>(
    cancel: &resec_sandbox::CancelToken,
    deadline: Instant,
    fut: F,
) -> Result<T, ToolError>
where
    F: Future<Output = Result<T, ToolError>>,
{
    tokio::pin!(fut);
    let mut cancel_poll = tokio::time::interval(Duration::from_millis(25));
    cancel_poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        if cancel.is_cancelled() {
            return Err(ToolError::cancelled());
        }
        tokio::select! {
            biased;
            _ = cancel_poll.tick() => {
                if cancel.is_cancelled() {
                    return Err(ToolError::cancelled());
                }
            }
            () = tokio::time::sleep_until(deadline) => {
                return Err(ToolError::timed_out("Request timed out"));
            }
            res = &mut fut => return res,
        }
    }
}

async fn fetch_following_redirects(
    client: &reqwest::Client,
    ctx: &ToolContext,
    ssrf_policy: &SsrfPolicy,
    mut current_url: Url,
    accept_header: &str,
) -> Result<(Url, Response), ToolError> {
    let mut redirects = 0usize;

    loop {
        ctx.cancel.check().map_err(ToolError::from)?;
        check_denied_url(&current_url, ctx)?;
        check_ssrf_url(&current_url, ssrf_policy).await?;

        let mut response =
            send_get(client, &current_url, accept_header, DEFAULT_USER_AGENT).await?;

        if is_cloudflare_challenge(&response) {
            response =
                send_get(client, &current_url, accept_header, CF_FALLBACK_USER_AGENT).await?;
        }

        let status = response.status();
        if is_redirect_status(status) {
            let Some(loc_header) = response.headers().get(LOCATION) else {
                return Err(ToolError::new(
                    ErrorCode::ProgramFailed,
                    format!("Redirect response ({status}) missing Location header"),
                ));
            };
            let loc_str = loc_header.to_str().map_err(|_| {
                ToolError::new(
                    ErrorCode::ProgramFailed,
                    "Redirect Location header is not valid UTF-8",
                )
            })?;

            redirects += 1;
            if redirects > MAX_REDIRECTS {
                return Err(ToolError::new(
                    ErrorCode::OverLimit,
                    format!("Too many redirects (exceeded {MAX_REDIRECTS} redirects)"),
                ));
            }

            let joined = current_url.join(loc_str).map_err(|err| {
                ToolError::invalid(format!("Invalid redirect Location URL '{loc_str}': {err}"))
            })?;
            current_url = assert_http_url(joined.as_str())?;
            continue;
        }

        if !status.is_success() {
            return Err(ToolError::new(
                ErrorCode::ProgramFailed,
                format!("StatusCode: non 2xx status code ({status} GET {current_url})"),
            ));
        }

        return Ok((current_url, response));
    }
}

async fn send_get(
    client: &reqwest::Client,
    url: &Url,
    accept_header: &str,
    user_agent: &str,
) -> Result<Response, ToolError> {
    client
        .get(url.clone())
        .header(ACCEPT, accept_header)
        .header(ACCEPT_LANGUAGE, "en-US,en;q=0.9")
        .header(USER_AGENT, user_agent)
        .send()
        .await
        .map_err(|err| {
            let mut cur: Option<&dyn std::error::Error> = Some(&err);
            while let Some(source) = cur {
                if let Some(blocked) = source.downcast_ref::<SsrfBlockedError>() {
                    return ToolError::no_permission(blocked.0.clone());
                }
                cur = source.source();
            }
            if err.is_timeout() {
                ToolError::timed_out("Request timed out")
            } else {
                ToolError::new(
                    ErrorCode::ProgramFailed,
                    format!("Failed to fetch {url}: {err}"),
                )
            }
        })
}

fn check_denied_url(url: &Url, ctx: &ToolContext) -> Result<(), ToolError> {
    let Some(denied) = ctx.metadata.get("deniedUrls").and_then(|v| v.as_array()) else {
        return Ok(());
    };
    let target = url.as_str();
    for entry in denied {
        let Some(pattern) = entry.as_str() else {
            continue;
        };
        let clean = pattern.split('#').next().unwrap_or(pattern).trim();
        let matched = if let Some(prefix) = clean.strip_suffix('*') {
            target.starts_with(&normalize_url_prefix(prefix))
        } else if let Ok(normalized) = Url::parse(clean) {
            target == normalized.as_str()
        } else {
            target == clean
        };
        if matched {
            return Err(ToolError::no_permission(format!(
                "Permission denied to fetch URL: {target}"
            )));
        }
    }
    Ok(())
}

fn normalize_url_prefix(prefix: &str) -> String {
    let Some((scheme_raw, after_scheme)) = prefix.split_once("://") else {
        return prefix.to_string();
    };
    let scheme = scheme_raw.to_ascii_lowercase();
    let split_idx = after_scheme.find(['/', '?']).unwrap_or(after_scheme.len());
    let (auth_raw, rest) = after_scheme.split_at(split_idx);
    let mut auth = auth_raw.to_ascii_lowercase();
    if scheme == "http" {
        if let Some(stripped) = auth.strip_suffix(":80") {
            auth = stripped.to_string();
        }
    } else if scheme == "https" {
        if let Some(stripped) = auth.strip_suffix(":443") {
            auth = stripped.to_string();
        }
    }
    format!("{scheme}://{auth}{rest}")
}

fn is_cloudflare_challenge(response: &Response) -> bool {
    response.status() == StatusCode::FORBIDDEN
        && response
            .headers()
            .get("cf-mitigated")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("challenge"))
}

const fn is_redirect_status(status: StatusCode) -> bool {
    matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308)
}

fn extract_mime_essence(content_type: &str) -> String {
    content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase()
}

fn is_image_attachment(mime: &str) -> bool {
    mime.starts_with("image/") && mime != "image/svg+xml" && mime != "image/vnd.fastbidsheet"
}

fn is_textual_mime(mime: &str) -> bool {
    mime.is_empty()
        || mime.starts_with("text/")
        || mime == "application/json"
        || mime.ends_with("+json")
        || mime == "application/xml"
        || mime.ends_with("+xml")
        || mime == "application/javascript"
        || mime == "application/x-javascript"
        || mime == "application/xhtml+xml"
        || mime == "image/svg+xml"
        || mime == "image/vnd.fastbidsheet"
}

fn validate_mime(mime: &str) -> Result<(), ToolError> {
    if is_image_attachment(mime) {
        return Err(ToolError::new(
            ErrorCode::NotSupported,
            format!("Unsupported fetched image content type: {mime}"),
        ));
    }
    if !is_textual_mime(mime) {
        return Err(ToolError::new(
            ErrorCode::NotSupported,
            format!("Unsupported fetched file content type: {mime}"),
        ));
    }
    Ok(())
}

async fn read_bounded_body(mut response: Response) -> Result<String, ToolError> {
    if let Some(len_hdr) = response
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
    {
        if len_hdr > MAX_RESPONSE_BYTES as u64 {
            return Err(ToolError::new(
                ErrorCode::OverLimit,
                format!("Response too large (exceeds {MAX_RESPONSE_BYTES} byte limit)"),
            ));
        }
    }

    let mut buf = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|err| {
        if err.is_timeout() {
            ToolError::timed_out("Request timed out")
        } else {
            ToolError::new(
                ErrorCode::ProgramFailed,
                format!("Failed while reading response body: {err}"),
            )
        }
    })? {
        if buf.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
            return Err(ToolError::new(
                ErrorCode::OverLimit,
                format!("Response too large (exceeds {MAX_RESPONSE_BYTES} byte limit)"),
            ));
        }
        buf.extend_from_slice(&chunk);
    }

    Ok(match String::from_utf8(buf) {
        Ok(utf8) => utf8,
        Err(err) => String::from_utf8_lossy(err.as_bytes()).into_owned(),
    })
}

fn render_body(body: &str, mime: &str, format: WebFetchFormat) -> String {
    let is_html = mime == "text/html" || mime == "application/xhtml+xml";
    match format {
        WebFetchFormat::Markdown if is_html => convert_html_to_markdown(body),
        WebFetchFormat::Text if is_html => extract_text_from_html(body),
        WebFetchFormat::Markdown | WebFetchFormat::Text | WebFetchFormat::Html => body.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::fmt::Write as _;
    use std::sync::{Arc, Mutex};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    type Handler = Arc<dyn Fn(&str, &HashMap<String, String>) -> MockResp + Send + Sync>;

    struct MockResp {
        status: &'static str,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
        delay: Option<Duration>,
    }

    impl MockResp {
        fn ok(content_type: &str, body: impl Into<Vec<u8>>) -> Self {
            Self {
                status: "200 OK",
                headers: vec![("Content-Type".into(), content_type.into())],
                body: body.into(),
                delay: None,
            }
        }
    }

    async fn spawn_mock_server(handler: Handler) -> (String, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let handler = Arc::clone(&handler);
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let Ok(n) = socket.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let mut lines = req.lines();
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

                    let resp = handler(path, &hdrs);
                    if let Some(d) = resp.delay {
                        tokio::time::sleep(d).await;
                    }
                    let mut head = format!("HTTP/1.1 {}\r\nConnection: close\r\n", resp.status);
                    let mut has_len = false;
                    for (k, v) in &resp.headers {
                        if k.eq_ignore_ascii_case("content-length") {
                            has_len = true;
                        }
                        let _ = write!(head, "{k}: {v}\r\n");
                    }
                    if !has_len {
                        let _ = write!(head, "Content-Length: {}\r\n", resp.body.len());
                    }
                    head.push_str("\r\n");
                    let _ = socket.write_all(head.as_bytes()).await;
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
            cancel: resec_sandbox::CancelToken::new(),
            on_update: None,
            metadata: serde_json::Value::Null,
        }
    }

    #[tokio::test]
    async fn fetches_html_in_markdown_text_and_raw_html_formats() {
        let recorded_accept = Arc::new(Mutex::new(Vec::new()));
        let rec = Arc::clone(&recorded_accept);
        let (base, srv) = spawn_mock_server(Arc::new(move |path, hdrs| {
            rec.lock().unwrap().push((
                path.to_string(),
                hdrs.get("accept").cloned().unwrap_or_default(),
            ));
            MockResp::ok(
                "text/html; charset=utf-8",
                b"<h1>Hello</h1><script>ignore()</script><p>World</p>".to_vec(),
            )
        }))
        .await;

        let tool = WebFetchTool::new();
        let ctx = test_ctx();

        let md_out = tool
            .run(
                &ctx,
                serde_json::json!({ "url": format!("{base}/doc#section") }),
            )
            .await
            .unwrap();
        assert_eq!(md_out.first_text().unwrap(), "# Hello\n\nWorld");
        assert_eq!(
            md_out.details.as_ref().unwrap()["url"],
            format!("{base}/doc")
        );
        assert_eq!(
            md_out.details.as_ref().unwrap()["contentType"],
            "text/html; charset=utf-8"
        );

        let txt_out = tool
            .run(
                &ctx,
                serde_json::json!({ "url": format!("{base}/doc"), "format": "text" }),
            )
            .await
            .unwrap();
        assert_eq!(txt_out.first_text().unwrap(), "HelloWorld");

        let html_out = tool
            .run(
                &ctx,
                serde_json::json!({ "url": format!("{base}/doc"), "format": "html" }),
            )
            .await
            .unwrap();
        assert!(html_out
            .first_text()
            .unwrap()
            .contains("<script>ignore()</script>"));

        let accepts = recorded_accept.lock().unwrap();
        assert!(accepts[0].1.starts_with("text/markdown"));
        assert!(accepts[1].1.starts_with("text/plain"));
        assert!(accepts[2].1.starts_with("text/html"));

        srv.abort();
    }

    #[tokio::test]
    async fn follows_redirects_and_blocks_ssrf_and_denied_redirect_targets() {
        let (base, srv) = spawn_mock_server(Arc::new(|path, _| match path {
            "/hop1" => MockResp {
                status: "302 Found",
                headers: vec![("Location".into(), "/hop2".into())],
                body: Vec::new(),
                delay: None,
            },
            "/hop2" => MockResp::ok("application/json", b"{\"ok\":true}".to_vec()),
            "/to-imds" => MockResp {
                status: "302 Found",
                headers: vec![(
                    "Location".into(),
                    "http://169.254.169.254/latest/meta-data/".into(),
                )],
                body: Vec::new(),
                delay: None,
            },
            "/to-denied" => MockResp {
                status: "307 Temporary Redirect",
                headers: vec![("Location".into(), "/blocked-dest".into())],
                body: Vec::new(),
                delay: None,
            },
            "/loop" => MockResp {
                status: "301 Moved Permanently",
                headers: vec![("Location".into(), "/loop".into())],
                body: Vec::new(),
                delay: None,
            },
            _ => MockResp::ok("text/plain", b"fallback".to_vec()),
        }))
        .await;

        let tool = WebFetchTool::new();
        let ctx = test_ctx();

        let ok = tool
            .run(&ctx, serde_json::json!({ "url": format!("{base}/hop1") }))
            .await
            .unwrap();
        assert_eq!(ok.first_text().unwrap(), "{\"ok\":true}");
        assert_eq!(ok.details.as_ref().unwrap()["url"], format!("{base}/hop2"));

        let ssrf_err = tool
            .run(
                &ctx,
                serde_json::json!({ "url": format!("{base}/to-imds") }),
            )
            .await
            .unwrap_err();
        assert_eq!(ssrf_err.code, ErrorCode::NoPermission);

        let mut denied_ctx = test_ctx();
        denied_ctx.metadata = serde_json::json!({
            "deniedUrls": [format!("{base}/blocked-dest")]
        });
        let denied_err = tool
            .run(
                &denied_ctx,
                serde_json::json!({ "url": format!("{base}/to-denied") }),
            )
            .await
            .unwrap_err();
        assert_eq!(denied_err.code, ErrorCode::NoPermission);

        // Denied URL normalization: uppercase scheme/host, default :80/:443 port, missing trailing `/`.
        let mut norm_ctx = test_ctx();
        norm_ctx.metadata = serde_json::json!({
            "deniedUrls": [
                "HTTPS://Example.COM:443",
                "HTTP://Example.ORG:80/Admin/*"
            ]
        });
        assert_eq!(
            check_denied_url(&Url::parse("https://example.com/").unwrap(), &norm_ctx)
                .unwrap_err()
                .code,
            ErrorCode::NoPermission
        );
        assert_eq!(
            check_denied_url(
                &Url::parse("http://example.org/Admin/secret").unwrap(),
                &norm_ctx
            )
            .unwrap_err()
            .code,
            ErrorCode::NoPermission
        );

        let loop_err = tool
            .run(&ctx, serde_json::json!({ "url": format!("{base}/loop") }))
            .await
            .unwrap_err();
        assert_eq!(loop_err.code, ErrorCode::OverLimit);

        srv.abort();
    }

    #[tokio::test]
    async fn retries_cloudflare_challenge_with_opencode_user_agent() {
        let user_agents = Arc::new(Mutex::new(Vec::new()));
        let rec = Arc::clone(&user_agents);
        let (base, srv) = spawn_mock_server(Arc::new(move |_, hdrs| {
            let ua = hdrs.get("user-agent").cloned().unwrap_or_default();
            rec.lock().unwrap().push(ua.clone());
            if ua == "opencode" {
                MockResp::ok("text/plain", b"unlocked".to_vec())
            } else {
                MockResp {
                    status: "403 Forbidden",
                    headers: vec![("cf-mitigated".into(), "challenge".into())],
                    body: b"challenge".to_vec(),
                    delay: None,
                }
            }
        }))
        .await;

        let tool = WebFetchTool::new();
        let out = tool
            .run(
                &test_ctx(),
                serde_json::json!({ "url": format!("{base}/cf") }),
            )
            .await
            .unwrap();
        assert_eq!(out.first_text().unwrap(), "unlocked");

        let recorded = user_agents.lock().unwrap();
        assert_eq!(recorded.len(), 2);
        assert!(recorded[0].contains("OpenCode-User/1.0"));
        assert_eq!(recorded[1], "opencode");

        srv.abort();
    }

    #[tokio::test]
    async fn enforces_mime_size_status_timeout_and_cancellation() {
        let (base, srv) = spawn_mock_server(Arc::new(|path, _| match path {
            "/img" => MockResp::ok("image/png", vec![0x89, 0x50, 0x4E, 0x47]),
            "/svg" => MockResp::ok("image/svg+xml", b"<svg/>".to_vec()),
            "/bin" => MockResp::ok("application/octet-stream", vec![1, 2, 3]),
            "/not-found" => MockResp {
                status: "404 Not Found",
                headers: vec![("Content-Type".into(), "text/plain".into())],
                body: b"missing".to_vec(),
                delay: None,
            },
            "/big-header" => MockResp {
                status: "200 OK",
                headers: vec![
                    ("Content-Type".into(), "text/plain".into()),
                    (
                        "Content-Length".into(),
                        (MAX_RESPONSE_BYTES + 1).to_string(),
                    ),
                ],
                body: b"short".to_vec(),
                delay: None,
            },
            "/big-body" => MockResp::ok("text/plain", vec![b'a'; MAX_RESPONSE_BYTES + 128]),
            "/slow" => MockResp {
                status: "200 OK",
                headers: vec![("Content-Type".into(), "text/plain".into())],
                body: b"late".to_vec(),
                delay: Some(Duration::from_millis(500)),
            },
            _ => MockResp::ok("text/plain", b"ok".to_vec()),
        }))
        .await;

        let tool = WebFetchTool::new();
        let ctx = test_ctx();

        let img_err = tool
            .run(&ctx, serde_json::json!({ "url": format!("{base}/img") }))
            .await
            .unwrap_err();
        assert_eq!(img_err.code, ErrorCode::NotSupported);
        assert!(img_err.to_string().contains("image/png"));

        let svg_ok = tool
            .run(&ctx, serde_json::json!({ "url": format!("{base}/svg") }))
            .await
            .unwrap();
        assert_eq!(svg_ok.first_text().unwrap(), "<svg/>");

        let bin_err = tool
            .run(&ctx, serde_json::json!({ "url": format!("{base}/bin") }))
            .await
            .unwrap_err();
        assert_eq!(bin_err.code, ErrorCode::NotSupported);

        let status_err = tool
            .run(
                &ctx,
                serde_json::json!({ "url": format!("{base}/not-found") }),
            )
            .await
            .unwrap_err();
        assert_eq!(status_err.code, ErrorCode::ProgramFailed);
        assert!(status_err.to_string().contains("404"));

        let hdr_err = tool
            .run(
                &ctx,
                serde_json::json!({ "url": format!("{base}/big-header") }),
            )
            .await
            .unwrap_err();
        assert_eq!(hdr_err.code, ErrorCode::OverLimit);

        let body_err = tool
            .run(
                &ctx,
                serde_json::json!({ "url": format!("{base}/big-body") }),
            )
            .await
            .unwrap_err();
        assert_eq!(body_err.code, ErrorCode::OverLimit);

        let timeout_err = tool
            .run(
                &ctx,
                serde_json::json!({ "url": format!("{base}/slow"), "timeout": 0.05 }),
            )
            .await
            .unwrap_err();
        assert_eq!(timeout_err.code, ErrorCode::TimedOut);

        let cancel_ctx = test_ctx();
        cancel_ctx.cancel.cancel();
        let cancel_err = tool
            .run(
                &cancel_ctx,
                serde_json::json!({ "url": format!("{base}/ok") }),
            )
            .await
            .unwrap_err();
        assert_eq!(cancel_err.code, ErrorCode::Cancelled);

        srv.abort();
    }
}
