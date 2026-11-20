//! Bounded JSON-RPC / MCP-over-HTTP helper and SSE response parser for
//! [`super::providers`].

use std::future::Future;
use std::time::Duration;

use reqwest::header::{HeaderMap, ACCEPT, CONTENT_LENGTH, CONTENT_TYPE, RETRY_AFTER};
use reqwest::Response;
use serde_json::{json, Value};
use tokio::time::Instant;

use resec_sandbox::CancelToken;

use super::WebSearchError;

/// Maximum allowed MCP or search API response body size (`256 KiB`).
pub const MAX_MCP_RESPONSE_BYTES: usize = 256 * 1024;
/// Default request timeout for web search HTTP requests (`25s`).
pub const MCP_TIMEOUT: Duration = Duration::from_secs(25);

pub(crate) struct JsonPostSpec<'a> {
    pub provider_id: &'a str,
    pub url: &'a str,
    pub payload: &'a Value,
    pub extra_headers: &'a [(&'a str, &'a str)],
    pub timeout: Duration,
    pub label: &'a str,
}

/// Send a JSON-RPC `tools/call` request to an HTTP/SSE MCP endpoint with
/// bounded body collection (`256 KiB`) and a `25s` deadline.
///
/// # Errors
///
/// Returns [`WebSearchError`] on transport errors, non-2xx HTTP responses,
/// response size overflows, timeout, or cooperative cancellation.
pub async fn call_mcp_tool(
    client: &reqwest::Client,
    provider_id: &str,
    url: &str,
    tool_name: &str,
    arguments: Value,
    extra_headers: &[(&str, &str)],
    cancel: &CancelToken,
) -> Result<Option<Value>, WebSearchError> {
    let payload = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": tool_name,
            "arguments": arguments,
        }
    });

    let spec = JsonPostSpec {
        provider_id,
        url,
        payload: &payload,
        extra_headers,
        timeout: MCP_TIMEOUT,
        label: tool_name,
    };
    let (body, _) = send_json_post(client, &spec, cancel).await?;
    parse_mcp_response(&body)
}

/// Send a JSON POST request with bounded response collection, returning the
/// UTF-8 body and response headers.
///
/// # Errors
///
/// Returns [`WebSearchError`] on serialization errors, non-2xx status, network
/// failures, response size overflows, timeout, or cancellation.
pub(crate) async fn send_json_post(
    client: &reqwest::Client,
    spec: &JsonPostSpec<'_>,
    cancel: &CancelToken,
) -> Result<(String, HeaderMap), WebSearchError> {
    if cancel.is_cancelled() {
        return Err(WebSearchError::cancelled(spec.provider_id));
    }

    let body_bytes = serde_json::to_vec(spec.payload).map_err(|err| {
        WebSearchError::message(
            spec.provider_id,
            format!("Failed to encode JSON body: {err}"),
        )
    })?;

    let deadline = Instant::now() + spec.timeout;
    let mut req = client
        .post(spec.url)
        .header(ACCEPT, "application/json, text/event-stream")
        .header(CONTENT_TYPE, "application/json")
        .body(body_bytes);

    for (k, v) in spec.extra_headers {
        req = req.header(*k, *v);
    }

    let response = await_with_deadline_and_cancel(
        spec.provider_id,
        deadline,
        cancel,
        req.send(),
        &format!("{} request timed out", spec.label),
    )
    .await?;

    if !response.status().is_success() {
        let status = response.status().as_u16();
        let retry_after_ms = parse_retry_after_ms(response.headers().get(RETRY_AFTER));
        return Err(WebSearchError::http(
            spec.provider_id,
            status,
            retry_after_ms,
            format!("{} returned HTTP {status}", spec.provider_id),
        ));
    }

    let headers = response.headers().clone();
    let body = read_bounded_body(
        spec.provider_id,
        response,
        MAX_MCP_RESPONSE_BYTES,
        deadline,
        spec.label,
        cancel,
    )
    .await?;
    Ok((body, headers))
}

/// Read a streaming HTTP response body up to `max_bytes`, checking `Content-Length`,
/// deadline, and cooperative cancellation.
///
/// # Errors
///
/// Returns [`WebSearchError`] when the response exceeds `max_bytes`, times out,
/// fails to read, or is cancelled.
pub async fn read_bounded_body(
    provider_id: &str,
    mut response: Response,
    max_bytes: usize,
    deadline: Instant,
    label: &str,
    cancel: &CancelToken,
) -> Result<String, WebSearchError> {
    if let Some(len_hdr) = response
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
    {
        if len_hdr > max_bytes as u64 {
            return Err(WebSearchError::message(
                provider_id,
                format!("{label} response exceeded {max_bytes} bytes"),
            ));
        }
    }

    let mut buf = Vec::new();
    loop {
        if cancel.is_cancelled() {
            return Err(WebSearchError::cancelled(provider_id));
        }
        let next = await_with_deadline_and_cancel(
            provider_id,
            deadline,
            cancel,
            response.chunk(),
            &format!("{label} request timed out"),
        )
        .await?;

        let Some(chunk) = next else {
            break;
        };
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(WebSearchError::message(
                provider_id,
                format!("{label} response exceeded {max_bytes} bytes"),
            ));
        }
        buf.extend_from_slice(&chunk);
    }

    Ok(match String::from_utf8(buf) {
        Ok(text) => text,
        Err(err) => String::from_utf8_lossy(err.as_bytes()).into_owned(),
    })
}

/// Parse an MCP JSON-RPC response encoded as direct JSON or Server-Sent Events
/// (`data: {...}` lines), extracting the first object's `result` field.
///
/// # Errors
///
/// Returns [`WebSearchError`] if JSON payloads are malformed.
pub fn parse_mcp_response(body: &str) -> Result<Option<Value>, WebSearchError> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.starts_with('{') {
        let parsed: Value = serde_json::from_str(trimmed).map_err(|err| {
            WebSearchError::message("", format!("Invalid MCP JSON response: {err}"))
        })?;
        return Ok(parsed.get("result").cloned());
    }

    for line in body.lines() {
        let Some(raw) = line.strip_prefix("data: ") else {
            continue;
        };
        let candidate = raw.trim();
        if !candidate.starts_with('{') {
            continue;
        }
        let parsed: Value = serde_json::from_str(candidate).map_err(|err| {
            WebSearchError::message("", format!("Invalid MCP SSE JSON line: {err}"))
        })?;
        if let Some(res) = parsed.get("result") {
            return Ok(Some(res.clone()));
        }
    }

    Ok(None)
}

/// Parse an HTTP `Retry-After` header into milliseconds (`delay-seconds`).
/// Returns `None` when absent or unparseable.
#[must_use]
pub fn parse_retry_after_ms(header: Option<&reqwest::header::HeaderValue>) -> Option<u64> {
    let raw = header?.to_str().ok()?.trim();
    if raw.is_empty() {
        return None;
    }
    if let Ok(seconds) = raw.parse::<f64>() {
        if seconds.is_finite() && seconds >= 0.0 {
            let clamped = (seconds * 1000.0).min(86_400_000.0);
            #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
            return Some(clamped as u64);
        }
    }
    None
}

async fn await_with_deadline_and_cancel<F, T, E>(
    provider_id: &str,
    deadline: Instant,
    cancel: &CancelToken,
    fut: F,
    timeout_msg: &str,
) -> Result<T, WebSearchError>
where
    F: Future<Output = Result<T, E>>,
    E: std::fmt::Display,
{
    tokio::pin!(fut);
    let mut poll = tokio::time::interval(Duration::from_millis(25));
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        if cancel.is_cancelled() {
            return Err(WebSearchError::cancelled(provider_id));
        }
        tokio::select! {
            biased;
            _ = poll.tick() => {
                if cancel.is_cancelled() {
                    return Err(WebSearchError::cancelled(provider_id));
                }
            }
            () = tokio::time::sleep_until(deadline) => {
                return Err(WebSearchError::message(provider_id, timeout_msg));
            }
            res = &mut fut => {
                return res.map_err(|err| WebSearchError::message(provider_id, err.to_string()));
            }
        }
    }
}
