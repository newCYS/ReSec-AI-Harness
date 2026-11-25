//! HTTP/SSE client implementation for `resec run --attach <url>`.

use std::io::Write as _;
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context as _, Result};
use base64::Engine as _;
use serde_json::{json, Map, Value};

use super::{split_model_selector, RunCommandArgs, RunFormat};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const CONTROL_TIMEOUT: Duration = Duration::from_secs(30);
const MESSAGE_TIMEOUT: Duration = Duration::from_secs(310);
const SSE_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const SSE_IDLE_WAIT_TIMEOUT: Duration = Duration::from_secs(300);

/// Incremental SSE frame parser backed by a byte buffer so UTF-8 codepoints and
/// `\n\n` / `\r\n\r\n` boundaries split across chunks parse losslessly.
#[derive(Debug, Default)]
pub(super) struct SseParser {
    buffer: Vec<u8>,
}

impl SseParser {
    pub(super) fn push(&mut self, chunk: &[u8]) -> Vec<Value> {
        self.buffer.extend_from_slice(chunk);
        let mut events = Vec::new();
        while let Some((end, sep_len)) = find_frame_delimiter(&self.buffer) {
            let raw = String::from_utf8_lossy(&self.buffer[..end]).into_owned();
            self.buffer.drain(..end + sep_len);
            let mut data_lines = Vec::new();
            for line in raw.lines() {
                let line = line.strip_suffix('\r').unwrap_or(line);
                if let Some(data) = line.strip_prefix("data:") {
                    data_lines.push(data.strip_prefix(' ').unwrap_or(data));
                }
            }
            if !data_lines.is_empty() {
                let joined = data_lines.join("\n");
                if let Ok(value) = serde_json::from_str::<Value>(&joined) {
                    events.push(value);
                }
            }
        }
        events
    }
}

fn find_frame_delimiter(bytes: &[u8]) -> Option<(usize, usize)> {
    let mut index = 0;
    while index + 1 < bytes.len() {
        if bytes[index] == b'\n' && bytes[index + 1] == b'\n' {
            return Some((index, 2));
        }
        if index + 3 < bytes.len()
            && bytes[index] == b'\r'
            && bytes[index + 1] == b'\n'
            && bytes[index + 2] == b'\r'
            && bytes[index + 3] == b'\n'
        {
            return Some((index, 4));
        }
        index += 1;
    }
    None
}

pub(super) fn build_basic_auth_header(parsed: &RunCommandArgs) -> Option<String> {
    let password = parsed
        .password
        .clone()
        .or_else(|| std::env::var("RESEC_SERVER_PASSWORD").ok())
        .filter(|value| !value.is_empty())?;
    let username = parsed
        .username
        .clone()
        .or_else(|| std::env::var("RESEC_SERVER_USERNAME").ok())
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "resec".to_string());
    let encoded =
        base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}"));
    Some(format!("Basic {encoded}"))
}

fn apply_auth(
    builder: reqwest::RequestBuilder,
    auth_header: Option<&str>,
) -> reqwest::RequestBuilder {
    match auth_header {
        Some(header) => builder.header(reqwest::header::AUTHORIZATION, header),
        None => builder,
    }
}

async fn read_json_response(response: reqwest::Response) -> Result<Value> {
    let status = response.status();
    let text = response
        .text()
        .await
        .context("read HTTP response body from attached server")?;
    if !status.is_success() {
        let detail = serde_json::from_str::<Value>(&text)
            .ok()
            .and_then(|value| {
                value
                    .pointer("/error/message")
                    .or_else(|| value.get("message"))
                    .and_then(Value::as_str)
                    .map(str::to_string)
            })
            .filter(|msg| !msg.is_empty())
            .unwrap_or(text);
        bail!("HTTP {status}: {detail}");
    }
    if text.trim().is_empty() {
        return Ok(Value::Null);
    }
    serde_json::from_str::<Value>(&text).context("parse JSON response from attached server")
}

fn timestamp_sort_key(session: &Value) -> (String, String) {
    let value_str = |v: Option<&Value>| -> String {
        match v {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Number(n)) => format!("{:020}", n.as_u64().unwrap_or(0)),
            _ => String::new(),
        }
    };
    let updated = value_str(session.pointer("/time/updated"));
    let created = value_str(session.pointer("/time/created"));
    (updated, created)
}

pub(super) fn pick_most_recent_session_id(sessions: &[Value]) -> Option<String> {
    let mut best: Option<((String, String), String)> = None;
    for session in sessions {
        let Some(id) = session
            .get("id")
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty())
        else {
            continue;
        };
        let key = timestamp_sort_key(session);
        let replace = match &best {
            None => true,
            Some((best_key, _)) => key > *best_key,
        };
        if replace {
            best = Some((key, id.to_string()));
        }
    }
    best.map(|(_, id)| id)
}

fn event_session_id(event: &Value) -> Option<&str> {
    event
        .pointer("/properties/sessionID")
        .or_else(|| event.pointer("/properties/info/sessionID"))
        .or_else(|| event.pointer("/properties/info/id"))
        .and_then(Value::as_str)
}

fn faux_script_path_from_env() -> Option<String> {
    let raw = std::env::var_os("RESEC_FAUX_SCRIPT")?;
    let path = Path::new(&raw);
    path.is_file().then(|| path.to_string_lossy().to_string())
}

fn insert_session_overrides(
    body: &mut Map<String, Value>,
    parsed: &RunCommandArgs,
    cwd: &Path,
    faux_script: Option<&str>,
) {
    body.insert(
        "directory".to_string(),
        json!(cwd.to_string_lossy().to_string()),
    );
    if let Some(title) = parsed
        .title
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
    {
        body.insert("title".to_string(), json!(title));
    }
    let (provider, model) =
        split_model_selector(parsed.provider.as_deref(), parsed.model.as_deref());
    if let Some(provider) = provider {
        body.insert("provider".to_string(), json!(provider));
    }
    if let Some(model) = model {
        body.insert("model".to_string(), json!(model));
    }
    if let Some(script) = faux_script {
        body.insert("script".to_string(), json!(script));
    }
}

async fn validate_agent_on_server(
    client: &reqwest::Client,
    base_url: &str,
    auth_header: Option<&str>,
    agent_name: &str,
) -> Result<()> {
    let response = apply_auth(client.get(format!("{base_url}/agent")), auth_header)
        .timeout(CONTROL_TIMEOUT)
        .send()
        .await
        .with_context(|| format!("query {base_url}/agent"))?;
    let agents = read_json_response(response).await?;
    let found = agents.as_array().is_some_and(|rows| {
        rows.iter().any(|row| {
            row.get("id").and_then(Value::as_str) == Some(agent_name)
                || row.get("name").and_then(Value::as_str) == Some(agent_name)
        })
    });
    if !found {
        bail!("agent `{agent_name}` not found");
    }
    Ok(())
}

async fn resolve_target_session(
    client: &reqwest::Client,
    base_url: &str,
    auth_header: Option<&str>,
    parsed: &RunCommandArgs,
    cwd: &Path,
) -> Result<String> {
    let faux_script = faux_script_path_from_env();
    let existing_or_new_id = if parsed.continue_recent {
        let response = apply_auth(client.get(format!("{base_url}/session")), auth_header)
            .timeout(CONTROL_TIMEOUT)
            .send()
            .await
            .with_context(|| format!("list sessions on {base_url}"))?;
        let sessions = read_json_response(response).await?;
        let rows = sessions
            .as_array()
            .ok_or_else(|| anyhow!("server /session response was not a JSON array"))?;
        pick_most_recent_session_id(rows)
            .ok_or_else(|| anyhow!("No sessions available on server to continue"))?
    } else if let Some(sid) = &parsed.session {
        sid.clone()
    } else {
        let mut body = Map::new();
        insert_session_overrides(&mut body, parsed, cwd, faux_script.as_deref());
        let response = apply_auth(client.post(format!("{base_url}/session")), auth_header)
            .timeout(CONTROL_TIMEOUT)
            .json(&Value::Object(body))
            .send()
            .await
            .with_context(|| format!("create session on {base_url}"))?;
        let created = read_json_response(response).await?;
        created
            .get("id")
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty())
            .map(str::to_string)
            .ok_or_else(|| anyhow!("server /session returned no session id: {created}"))?
    };

    if parsed.fork {
        let mut body = Map::new();
        body.insert("wholeSession".to_string(), json!(true));
        insert_session_overrides(&mut body, parsed, cwd, faux_script.as_deref());
        let response = apply_auth(
            client.post(format!("{base_url}/session/{existing_or_new_id}/fork")),
            auth_header,
        )
        .timeout(CONTROL_TIMEOUT)
        .json(&Value::Object(body))
        .send()
        .await
        .with_context(|| format!("fork session {existing_or_new_id} on {base_url}"))?;
        let forked = read_json_response(response).await?;
        return forked
            .get("id")
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty())
            .map(str::to_string)
            .ok_or_else(|| anyhow!("server /fork returned no session id: {forked}"));
    }

    if (parsed.continue_recent || parsed.session.is_some())
        && parsed
            .title
            .as_deref()
            .map(str::trim)
            .is_some_and(|t| !t.is_empty())
    {
        let title = parsed.title.as_deref().map(str::trim).unwrap_or_default();
        let response = apply_auth(
            client.patch(format!("{base_url}/session/{existing_or_new_id}")),
            auth_header,
        )
        .timeout(CONTROL_TIMEOUT)
        .json(&json!({ "title": title }))
        .send()
        .await
        .with_context(|| format!("rename session {existing_or_new_id} on {base_url}"))?;
        let _ = read_json_response(response).await?;
    }

    Ok(existing_or_new_id)
}

async fn run_attached_default(
    client: &reqwest::Client,
    base_url: &str,
    auth_header: Option<&str>,
    session_id: &str,
    payload: &Value,
) -> Result<i32> {
    let response = apply_auth(
        client.post(format!("{base_url}/session/{session_id}/message")),
        auth_header,
    )
    .timeout(MESSAGE_TIMEOUT)
    .json(payload)
    .send()
    .await
    .with_context(|| format!("send prompt to {base_url}/session/{session_id}/message"))?;
    let body = read_json_response(response).await?;
    let reply = body["parts"]
        .as_array()
        .map(|parts| {
            parts
                .iter()
                .filter(|part| {
                    part.get("type")
                        .and_then(Value::as_str)
                        .is_none_or(|kind| kind == "text")
                })
                .filter_map(|part| part.get("text").and_then(Value::as_str))
                .filter(|text| !text.is_empty())
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_default();
    if !reply.is_empty() {
        println!("{reply}");
    }
    Ok(0)
}

async fn await_sse_connected(
    sse: &mut reqwest::Response,
    parser: &mut SseParser,
) -> Result<Vec<Value>> {
    let mut pending = Vec::new();
    let deadline = Instant::now() + SSE_CONNECT_TIMEOUT;
    while Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let chunk = tokio::time::timeout(remaining, sse.chunk())
            .await
            .map_err(|_| anyhow!("timed out awaiting server.connected on SSE stream"))?
            .context("read SSE stream")?;
        let Some(bytes) = chunk else {
            bail!("SSE stream closed before server.connected");
        };
        let events = parser.push(&bytes);
        let mut saw_connected = false;
        for event in events {
            if event.get("type").and_then(Value::as_str) == Some("server.connected") {
                saw_connected = true;
            } else {
                pending.push(event);
            }
        }
        if saw_connected {
            return Ok(pending);
        }
    }
    bail!("timed out awaiting server.connected on SSE stream")
}

async fn run_attached_json(
    client: &reqwest::Client,
    base_url: &str,
    auth_header: Option<&str>,
    session_id: &str,
    payload: &Value,
) -> Result<i32> {
    let mut sse = apply_auth(client.get(format!("{base_url}/event")), auth_header)
        .send()
        .await
        .with_context(|| format!("connect to {base_url}/event"))?;
    let status = sse.status();
    if !status.is_success() {
        let _ = read_json_response(sse).await?;
        bail!("unexpected status {status} from {base_url}/event");
    }

    let mut parser = SseParser::default();
    let buffered = await_sse_connected(&mut sse, &mut parser).await?;

    let post_resp = apply_auth(
        client.post(format!("{base_url}/session/{session_id}/prompt_async")),
        auth_header,
    )
    .timeout(CONTROL_TIMEOUT)
    .json(payload)
    .send()
    .await
    .with_context(|| {
        format!("send prompt_async to {base_url}/session/{session_id}/prompt_async")
    })?;
    let _ = read_json_response(post_resp).await?;

    let mut stdout = std::io::stdout().lock();
    let mut handle_event = |event: Value| -> bool {
        if event_session_id(&event) != Some(session_id) {
            return false;
        }
        let is_idle = event.get("type").and_then(Value::as_str) == Some("session.idle");
        let _ = writeln!(stdout, "{event}");
        let _ = stdout.flush();
        is_idle
    };

    for event in buffered {
        if handle_event(event) {
            return Ok(0);
        }
    }

    let deadline = Instant::now() + SSE_IDLE_WAIT_TIMEOUT;
    while Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let chunk = tokio::time::timeout(remaining, sse.chunk())
            .await
            .map_err(|_| anyhow!("timed out awaiting session completion on SSE stream"))?
            .context("read SSE stream")?;
        let Some(bytes) = chunk else {
            bail!("SSE stream closed before session became idle");
        };
        for event in parser.push(&bytes) {
            if handle_event(event) {
                return Ok(0);
            }
        }
    }
    bail!("timed out awaiting session.idle for {session_id}")
}

/// Execute `resec run --attach <url>` against a live `resec-server` instance.
pub(super) async fn run_attached(
    base_url: &str,
    parsed: &RunCommandArgs,
    cwd: &Path,
    prompt_text: &str,
) -> Result<i32> {
    let base_url = base_url.trim_end_matches('/');
    let client = reqwest::Client::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .build()
        .context("build HTTP client")?;
    let auth_header = build_basic_auth_header(parsed);
    let auth = auth_header.as_deref();

    if let Some(agent_name) = parsed.agent.as_deref() {
        validate_agent_on_server(&client, base_url, auth, agent_name).await?;
    }

    let session_id = resolve_target_session(&client, base_url, auth, parsed, cwd).await?;
    let mut payload = json!({
        "parts": [{ "type": "text", "text": prompt_text }],
    });
    if let Some(agent_name) = parsed.agent.as_deref() {
        payload["agent"] = json!(agent_name);
    }

    match parsed.format {
        RunFormat::Default => {
            run_attached_default(&client, base_url, auth, &session_id, &payload).await
        }
        RunFormat::Json => run_attached_json(&client, base_url, auth, &session_id, &payload).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pick_most_recent_session_id_prefers_latest_updated_timestamp() {
        let rows = vec![
            json!({ "id": "old", "time": { "created": "2026-01-01T00:00:00Z", "updated": "2026-01-01T01:00:00Z" } }),
            json!({ "id": "newest", "time": { "created": "2026-01-01T00:00:00Z", "updated": "2026-01-02T05:00:00Z" } }),
            json!({ "id": "middle", "time": { "created": "2026-01-02T00:00:00Z", "updated": "2026-01-02T01:00:00Z" } }),
        ];
        assert_eq!(
            pick_most_recent_session_id(&rows).as_deref(),
            Some("newest")
        );
        assert_eq!(pick_most_recent_session_id(&[]), None);
    }

    #[test]
    fn sse_parser_handles_partial_utf8_and_crlf_delimiters() {
        let mut parser = SseParser::default();
        let frame1 = "data: {\"type\":\"server.connected\"}\r\n\r\n";
        let frame2 = "data: {\"type\":\"session.idle\",\"properties\":{\"sessionID\":\"s1\",\"note\":\"✓\"}}\n\n";
        let combined = [frame1.as_bytes(), frame2.as_bytes()].concat();

        let split = frame1.len() + frame2.len() - 6;
        assert_eq!(parser.push(&combined[..10]), Vec::<Value>::new());
        let first = parser.push(&combined[10..split]);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0]["type"], "server.connected");

        let second = parser.push(&combined[split..]);
        assert_eq!(second.len(), 1);
        assert_eq!(second[0]["type"], "session.idle");
        assert_eq!(second[0]["properties"]["note"], "✓");
    }

    #[test]
    fn build_basic_auth_header_encodes_explicit_credentials() {
        let parsed = RunCommandArgs {
            username: Some("alice".to_string()),
            password: Some("s3cret".to_string()),
            ..Default::default()
        };
        let header = build_basic_auth_header(&parsed).expect("header present");
        assert_eq!(header, "Basic YWxpY2U6czNjcmV0");
    }
}
