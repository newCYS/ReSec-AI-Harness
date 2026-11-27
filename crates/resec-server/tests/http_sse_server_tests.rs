#![forbid(unsafe_code)]
#![allow(clippy::large_futures)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use resec_types::platform::transport::{bind_transport, AsyncReadHalf, AsyncWriteHalf};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;

use resec_server::{start_server, BasicAuthConfig, ServerConfig, MAX_BODY_BYTES};

#[derive(Default)]
struct MockSession {
    id: String,
    name: Option<String>,
    cwd: String,
    messages: Vec<Value>,
}

#[derive(Default)]
struct MockState {
    next_id: u64,
    sessions: HashMap<String, MockSession>,
    subscribers: Vec<mpsc::UnboundedSender<Value>>,
}

struct MockDaemonGuard {
    task: tokio::task::JoinHandle<()>,
}

impl Drop for MockDaemonGuard {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn mock_summary(session: &MockSession) -> Value {
    json!({
        "id": session.id,
        "activeSessionId": session.id,
        "sessionId": session.id,
        "sessionName": session.name,
        "cwd": session.cwd,
        "sessionFile": format!("{}/{}.jsonl", session.cwd, session.id),
        "isStreaming": false,
        "isCompacting": false,
        "activity": "idle",
        "created": "2026-01-01T00:00:00Z",
        "modified": "2026-01-01T00:00:01Z",
        "lastActivityAt": "2026-01-01T00:00:01Z",
    })
}

fn broadcast_event(state: &Arc<Mutex<MockState>>, event: &Value) {
    let mut guard = state.lock().expect("mock state lock");
    guard
        .subscribers
        .retain(|tx| tx.send(event.clone()).is_ok());
}

fn mock_create_session(state: &Arc<Mutex<MockState>>, cmd: &Value) -> Value {
    let mut guard = state.lock().expect("mock state");
    guard.next_id += 1;
    let sid = format!("sess-mock-{}", guard.next_id);
    let cwd = cmd["config"]["cwd"].as_str().unwrap_or("/tmp").to_string();
    let name = cmd.get("name").and_then(Value::as_str).map(str::to_string);
    let session = MockSession {
        id: sid.clone(),
        name,
        cwd,
        messages: Vec::new(),
    };
    let summary = mock_summary(&session);
    guard.sessions.insert(sid, session);
    summary
}

fn mock_prompt_sync(
    state: &Arc<Mutex<MockState>>,
    sid: &str,
    prompt: &str,
) -> Result<Value, String> {
    let mut guard = state.lock().expect("mock state");
    match guard.sessions.get_mut(sid) {
        Some(session) => {
            session
                .messages
                .push(json!({ "id": "msg-user-1", "role": "user", "content": prompt }));
            session.messages.push(json!({
                "id": "msg-ast-1",
                "role": "assistant",
                "content": "mock sync reply",
            }));
            Ok(json!({ "ok": true }))
        }
        None => Err(format!("Unknown active session: {sid}")),
    }
}

fn mock_prompt_async(
    state: &Arc<Mutex<MockState>>,
    sid: String,
    prompt: &str,
) -> Result<Value, String> {
    let exists = {
        let mut guard = state.lock().expect("mock state");
        if let Some(session) = guard.sessions.get_mut(&sid) {
            session
                .messages
                .push(json!({ "id": "msg-user-async", "role": "user", "content": prompt }));
            true
        } else {
            false
        }
    };
    if !exists {
        return Err(format!("Unknown active session: {sid}"));
    }
    let async_state = Arc::clone(state);
    tokio::spawn(async move {
        broadcast_event(
            &async_state,
            &json!({
                "type": "session_event",
                "activeSessionId": sid,
                "event": { "type": "turn_start" }
            }),
        );
        tokio::time::sleep(Duration::from_millis(30)).await;
        {
            let mut guard = async_state.lock().expect("mock state");
            if let Some(session) = guard.sessions.get_mut(&sid) {
                session.messages.push(json!({
                    "id": "msg-ast-async",
                    "role": "assistant",
                    "content": "mock async reply",
                }));
            }
        }
        broadcast_event(
            &async_state,
            &json!({
                "type": "session_event",
                "activeSessionId": sid,
                "event": {
                    "type": "message_end",
                    "message": { "role": "assistant", "content": "mock async reply" }
                }
            }),
        );
        broadcast_event(
            &async_state,
            &json!({
                "type": "session_event",
                "activeSessionId": sid,
                "event": { "type": "turn_end" }
            }),
        );
    });
    Ok(Value::Null)
}

fn handle_mock_command(state: &Arc<Mutex<MockState>>, req: &Value) -> Value {
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    let cmd = &req["command"];
    let cmd_type = cmd.get("type").and_then(Value::as_str).unwrap_or_default();
    let sid = cmd["activeSessionId"].as_str().unwrap_or_default();

    let result = match cmd_type {
        "create" => Ok(mock_create_session(state, cmd)),
        "attach" => {
            let guard = state.lock().expect("mock state");
            if guard.sessions.contains_key(sid) {
                Ok(json!({ "activeSessionId": sid }))
            } else {
                Err(format!("Unknown active session: {sid}"))
            }
        }
        "list" => {
            let guard = state.lock().expect("mock state");
            let sessions: Vec<Value> = guard.sessions.values().map(mock_summary).collect();
            Ok(json!({ "sessions": sessions }))
        }
        "get_state" => state
            .lock()
            .expect("mock state")
            .sessions
            .get(sid)
            .map(mock_summary)
            .ok_or_else(|| format!("Unknown active session: {sid}")),
        "rename" => {
            let new_name = cmd["name"].as_str().unwrap_or_default().to_string();
            let mut guard = state.lock().expect("mock state");
            match guard.sessions.get_mut(sid) {
                Some(session) => {
                    session.name = Some(new_name);
                    Ok(mock_summary(session))
                }
                None => Err(format!("Unknown active session: {sid}")),
            }
        }
        "kill" => {
            if state
                .lock()
                .expect("mock state")
                .sessions
                .remove(sid)
                .is_some()
            {
                Ok(Value::Null)
            } else {
                Err(format!("Unknown active session: {sid}"))
            }
        }
        "get_messages" => state
            .lock()
            .expect("mock state")
            .sessions
            .get(sid)
            .map(|s| json!({ "messages": s.messages }))
            .ok_or_else(|| format!("Unknown active session: {sid}")),
        "prompt_and_wait" => {
            mock_prompt_sync(state, sid, cmd["message"].as_str().unwrap_or_default())
        }
        "get_last_assistant_text" => state
            .lock()
            .expect("mock state")
            .sessions
            .get(sid)
            .map(|s| {
                let text = s
                    .messages
                    .iter()
                    .rev()
                    .find(|m| m["role"] == "assistant")
                    .and_then(|m| m["content"].as_str())
                    .unwrap_or_default();
                json!({ "text": text })
            })
            .ok_or_else(|| format!("Unknown active session: {sid}")),
        "prompt" => mock_prompt_async(
            state,
            sid.to_string(),
            cmd["message"].as_str().unwrap_or_default(),
        ),
        "abort" => Ok(Value::Null),
        "fork" => {
            let entry_id = cmd["entryId"].as_str().unwrap_or_default();
            if state.lock().expect("mock state").sessions.contains_key(sid) {
                Ok(json!({ "id": format!("{sid}-fork"), "entryId": entry_id }))
            } else {
                Err(format!("Unknown active session: {sid}"))
            }
        }
        other => Err(format!("Unsupported mock command: {other}")),
    };

    match result {
        Ok(data) => {
            json!({ "type": "response", "id": id, "command": cmd_type, "success": true, "data": data })
        }
        Err(err) => {
            json!({ "type": "response", "id": id, "command": cmd_type, "success": false, "error": err })
        }
    }
}

async fn spawn_mock_connection(
    read_half: Box<dyn AsyncReadHalf>,
    mut write_half: Box<dyn AsyncWriteHalf>,
    state: Arc<Mutex<MockState>>,
) {
    let (tx, mut rx) = mpsc::unbounded_channel::<Value>();
    state
        .lock()
        .expect("mock state")
        .subscribers
        .push(tx.clone());
    let _ = tx.send(json!({
        "type": "daemon_hello",
        "protocol": { "name": "resec.daemon", "version": 7 }
    }));

    let writer_task = tokio::spawn(async move {
        while let Some(frame) = rx.recv().await {
            let Ok(mut bytes) = serde_json::to_vec(&frame) else {
                continue;
            };
            bytes.push(b'\n');
            if write_half.write_all(&bytes).await.is_err() {
                break;
            }
            let _ = write_half.flush().await;
        }
    });

    let mut reader = BufReader::new(read_half);
    let mut line = String::new();
    loop {
        line.clear();
        match reader.read_line(&mut line).await {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(req) = serde_json::from_str::<Value>(trimmed) {
            let resp = handle_mock_command(&state, &req);
            if tx.send(resp).is_err() {
                break;
            }
        }
    }
    writer_task.abort();
}

async fn start_mock_daemon(socket_path: &Path) -> MockDaemonGuard {
    let listener = bind_transport(socket_path)
        .await
        .expect("bind mock daemon transport");
    let state = Arc::new(Mutex::new(MockState::default()));
    let task = tokio::spawn(async move {
        while let Ok(stream) = listener.accept().await {
            let (r, w) = stream.split();
            let conn_state = Arc::clone(&state);
            tokio::spawn(async move {
                spawn_mock_connection(r, w, conn_state).await;
            });
        }
    });
    MockDaemonGuard { task }
}

fn test_paths(dir: &Path, name: &str) -> (PathBuf, PathBuf, PathBuf) {
    let cwd = dir.join("workspace");
    let agent_dir = dir.join("agent");
    let socket = dir.join(format!("{name}.sock"));
    std::fs::create_dir_all(&cwd).expect("cwd");
    std::fs::create_dir_all(agent_dir.join("sessions")).expect("sessions");
    (cwd, agent_dir, socket)
}

async fn read_sse_events_until<F>(
    mut resp: reqwest::Response,
    timeout: Duration,
    mut done: F,
) -> Vec<Value>
where
    F: FnMut(&[Value]) -> bool,
{
    let deadline = Instant::now() + timeout;
    let mut buf = String::new();
    let mut events = Vec::new();
    while Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let chunk = tokio::time::timeout(remaining, resp.chunk())
            .await
            .expect("SSE chunk timeout")
            .expect("SSE chunk read");
        let Some(bytes) = chunk else {
            break;
        };
        buf.push_str(&String::from_utf8_lossy(&bytes));
        while let Some(pos) = buf.find("\n\n") {
            let raw_frame = buf[..pos].to_string();
            buf.drain(..pos + 2);
            for line in raw_frame.lines() {
                if let Some(json_str) = line.strip_prefix("data: ") {
                    if let Ok(parsed) = serde_json::from_str::<Value>(json_str) {
                        events.push(parsed);
                    }
                }
            }
        }
        if done(&events) {
            return events;
        }
    }
    events
}

fn write_meta_fixtures(cwd: &Path, agent_dir: &Path) {
    std::fs::write(
        cwd.join("resec.json"),
        json!({
            "model": "openai/gpt-4o",
            "provider": {
                "openai": {
                    "options": { "apiKey": "sk-test-config-redacted" }
                }
            }
        })
        .to_string(),
    )
    .expect("write resec.json");
    std::fs::write(
        agent_dir.join("models.json"),
        json!({
            "providers": {
                "battery": {
                    "api": "openai-completions",
                    "baseUrl": "http://127.0.0.1:9",
                    "apiKey": "sk-test-provider",
                    "models": [{
                        "id": "mock-1",
                        "name": "Mock 1",
                        "contextWindow": 64000,
                        "maxTokens": 4096
                    }]
                }
            }
        })
        .to_string(),
    )
    .expect("write models.json");
}

#[tokio::test]
async fn health_doc_path_config_agents_providers_and_cors() {
    let dir = tempfile::TempDir::new().expect("temp dir");
    let (cwd, agent_dir, socket) = test_paths(dir.path(), "meta");
    write_meta_fixtures(&cwd, &agent_dir);

    let _mock = start_mock_daemon(&socket).await;
    let cfg = ServerConfig::new(cwd.clone(), agent_dir, socket)
        .with_port(0)
        .with_cors_origins(vec!["https://allowed.example".to_string()]);
    let handle = start_server(cfg).await.expect("start server");
    let base = handle.base_url();
    let client = reqwest::Client::new();

    let health: Value = client
        .get(format!("{base}/global/health"))
        .header("Origin", "http://127.0.0.1:5173")
        .send()
        .await
        .expect("health send")
        .json()
        .await
        .expect("health json");
    assert_eq!(health["healthy"], true);
    assert_eq!(health["daemonConnected"], true);

    let preflight = client
        .request(reqwest::Method::OPTIONS, format!("{base}/session"))
        .header("Origin", "http://localhost:3000")
        .send()
        .await
        .expect("options");
    assert_eq!(preflight.status(), 204);
    assert_eq!(
        preflight
            .headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some("http://localhost:3000")
    );

    let blocked = client
        .get(format!("{base}/doc"))
        .header("Origin", "https://evil.example")
        .send()
        .await
        .expect("doc send");
    assert!(blocked
        .headers()
        .get("access-control-allow-origin")
        .is_none());
    let doc: Value = blocked.json().await.expect("doc json");
    assert_eq!(doc["openapi"], "3.1.0");
    assert!(doc["paths"]["/session"].is_object());

    let allowed = client
        .get(format!("{base}/path"))
        .header("Origin", "https://allowed.example")
        .send()
        .await
        .expect("path send");
    assert_eq!(
        allowed
            .headers()
            .get("access-control-allow-origin")
            .and_then(|v| v.to_str().ok()),
        Some("https://allowed.example")
    );
    let path_json: Value = allowed.json().await.expect("path json");
    assert_eq!(path_json["directory"], cwd.to_string_lossy().as_ref());

    let cfg_json: Value = client
        .get(format!("{base}/config"))
        .send()
        .await
        .expect("config send")
        .json()
        .await
        .expect("config json");
    let cfg_dump = cfg_json.to_string();
    assert!(!cfg_dump.contains("sk-test-config-redacted"));

    let agents: Value = client
        .get(format!("{base}/agent"))
        .send()
        .await
        .expect("agent send")
        .json()
        .await
        .expect("agent json");
    assert!(agents.as_array().is_some_and(|arr| !arr.is_empty()));

    let providers: Value = client
        .get(format!("{base}/config/providers"))
        .send()
        .await
        .expect("providers send")
        .json()
        .await
        .expect("providers json");
    assert!(providers["providers"].is_array());
    assert!(!providers.to_string().contains("sk-test-provider"));

    handle.shutdown().await;
}

#[tokio::test]
async fn basic_auth_protects_all_endpoints_and_accepts_valid_credentials() {
    let dir = tempfile::TempDir::new().expect("temp dir");
    let (cwd, agent_dir, socket) = test_paths(dir.path(), "auth");
    let _mock = start_mock_daemon(&socket).await;

    let cfg = ServerConfig::new(cwd, agent_dir, socket)
        .with_port(0)
        .with_auth(Some(BasicAuthConfig {
            username: "resec".to_string(),
            password: "sk-test-password".to_string(),
        }));
    let handle = start_server(cfg).await.expect("start server");
    let base = handle.base_url();
    let client = reqwest::Client::new();

    let no_auth = client
        .get(format!("{base}/global/health"))
        .send()
        .await
        .expect("unauth request");
    assert_eq!(no_auth.status(), 401);
    assert!(no_auth
        .headers()
        .get("www-authenticate")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|h| h.starts_with("Basic ")));

    let wrong = client
        .get(format!("{base}/session"))
        .basic_auth("resec", Some("wrong"))
        .send()
        .await
        .expect("wrong auth");
    assert_eq!(wrong.status(), 401);

    let ok = client
        .get(format!("{base}/global/health"))
        .basic_auth("resec", Some("sk-test-password"))
        .send()
        .await
        .expect("valid auth");
    assert_eq!(ok.status(), 200);

    handle.shutdown().await;
}

async fn assert_crud_error_cases(client: &reqwest::Client, base: &str, sid: &str) {
    let bad_fork = client
        .post(format!("{base}/session/{sid}/fork"))
        .json(&json!({}))
        .send()
        .await
        .expect("bad fork");
    assert_eq!(bad_fork.status(), 400);

    let bad_json = client
        .post(format!("{base}/session"))
        .body("{not json")
        .send()
        .await
        .expect("bad json");
    assert_eq!(bad_json.status(), 400);

    let too_big = client
        .post(format!("{base}/session"))
        .body(vec![b'a'; MAX_BODY_BYTES + 1024])
        .send()
        .await
        .expect("oversized body");
    assert_eq!(too_big.status(), 413);

    let unknown_route = client
        .get(format!("{base}/no-such-route"))
        .send()
        .await
        .expect("unknown route");
    assert_eq!(unknown_route.status(), 404);
    assert_crud_delete_missing(client, base, sid).await;
}

#[tokio::test]
async fn session_crud_message_fork_diff_and_error_codes() {
    let dir = tempfile::TempDir::new().expect("temp dir");
    let (cwd, agent_dir, socket) = test_paths(dir.path(), "crud");
    let _mock = start_mock_daemon(&socket).await;
    let handle = start_server(ServerConfig::new(cwd, agent_dir, socket).with_port(0))
        .await
        .expect("start server");
    let base = handle.base_url();
    let client = reqwest::Client::new();

    let created: Value = client
        .post(format!("{base}/session"))
        .json(&json!({ "title": "demo" }))
        .send()
        .await
        .expect("create")
        .json()
        .await
        .expect("create json");
    let sid = created["id"].as_str().expect("session id").to_string();
    assert_eq!(created["title"], "demo");

    let list: Value = client
        .get(format!("{base}/session"))
        .send()
        .await
        .expect("list")
        .json()
        .await
        .expect("list json");
    assert_eq!(list.as_array().map(Vec::len), Some(1));

    let status_map: Value = client
        .get(format!("{base}/session/status"))
        .send()
        .await
        .expect("status")
        .json()
        .await
        .expect("status json");
    assert_eq!(status_map[&sid]["type"], "idle");

    let renamed: Value = client
        .patch(format!("{base}/session/{sid}"))
        .json(&json!({ "title": "renamed-demo" }))
        .send()
        .await
        .expect("patch")
        .json()
        .await
        .expect("patch json");
    assert_eq!(renamed["title"], "renamed-demo");

    let msg_resp: Value = client
        .post(format!("{base}/session/{sid}/message"))
        .json(&json!({ "parts": [{ "type": "text", "text": "hello" }] }))
        .send()
        .await
        .expect("post message")
        .json()
        .await
        .expect("message json");
    assert_eq!(msg_resp["parts"][0]["text"], "mock sync reply");

    let msgs: Value = client
        .get(format!("{base}/session/{sid}/message"))
        .send()
        .await
        .expect("get messages")
        .json()
        .await
        .expect("messages json");
    assert_eq!(msgs.as_array().map(Vec::len), Some(2));

    let diff: Value = client
        .get(format!("{base}/session/{sid}/diff"))
        .send()
        .await
        .expect("diff")
        .json()
        .await
        .expect("diff json");
    assert_eq!(diff, json!([]));

    let forked: Value = client
        .post(format!("{base}/session/{sid}/fork"))
        .json(&json!({ "messageID": "msg-user-1" }))
        .send()
        .await
        .expect("fork")
        .json()
        .await
        .expect("fork json");
    assert_eq!(forked["id"], format!("{sid}-fork"));

    assert_crud_error_cases(&client, &base, &sid).await;
    handle.shutdown().await;
}

async fn assert_crud_delete_missing(client: &reqwest::Client, base: &str, sid: &str) {
    let deleted = client
        .delete(format!("{base}/session/{sid}"))
        .send()
        .await
        .expect("delete")
        .json::<Value>()
        .await
        .expect("delete json");
    assert_eq!(deleted, json!(true));

    let missing = client
        .get(format!("{base}/session/{sid}"))
        .send()
        .await
        .expect("missing session");
    assert_eq!(missing.status(), 404);
}

#[tokio::test]
async fn sse_event_and_global_event_stream_connected_live_events_and_heartbeat() {
    let dir = tempfile::TempDir::new().expect("temp dir");
    let (cwd, agent_dir, socket) = test_paths(dir.path(), "sse");
    let _mock = start_mock_daemon(&socket).await;

    let cfg = ServerConfig::new(cwd.clone(), agent_dir, socket)
        .with_port(0)
        .with_heartbeat_interval(Duration::from_millis(120));
    let handle = start_server(cfg).await.expect("start server");
    let base = handle.base_url();
    let client = reqwest::Client::new();

    let created: Value = client
        .post(format!("{base}/session"))
        .json(&json!({}))
        .send()
        .await
        .expect("create")
        .json()
        .await
        .expect("create json");
    let sid = created["id"].as_str().expect("sid").to_string();

    let event_resp = client
        .get(format!("{base}/event"))
        .send()
        .await
        .expect("connect /event");
    assert_eq!(event_resp.status(), 200);

    let global_resp = client
        .get(format!("{base}/global/event"))
        .send()
        .await
        .expect("connect /global/event");
    assert_eq!(global_resp.status(), 200);

    let async_resp = client
        .post(format!("{base}/session/{sid}/prompt_async"))
        .json(&json!({ "parts": [{ "type": "text", "text": "async go" }] }))
        .send()
        .await
        .expect("prompt_async");
    assert_eq!(async_resp.status(), 204);

    let event_frames = read_sse_events_until(event_resp, Duration::from_secs(5), |events| {
        let has_connected = events.iter().any(|e| e["type"] == "server.connected");
        let has_part = events.iter().any(|e| {
            e["type"] == "message.part.updated"
                && e["properties"]["part"]["text"] == "mock async reply"
        });
        let has_idle = events.iter().any(|e| e["type"] == "session.idle");
        let has_heartbeat = events.iter().any(|e| e["type"] == "server.heartbeat");
        has_connected && has_part && has_idle && has_heartbeat
    })
    .await;
    assert_eq!(event_frames[0]["type"], "server.connected");
    assert!(event_frames.iter().any(|e| e["type"] == "session.idle"));
    assert!(event_frames.iter().any(|e| e["type"] == "server.heartbeat"));

    let global_frames = read_sse_events_until(global_resp, Duration::from_secs(5), |events| {
        events
            .iter()
            .any(|e| e["payload"]["type"] == "server.connected")
            && events
                .iter()
                .any(|e| e["payload"]["type"] == "session.idle")
    })
    .await;
    assert_eq!(
        global_frames[0]["directory"],
        cwd.to_string_lossy().as_ref()
    );
    assert_eq!(global_frames[0]["payload"]["type"], "server.connected");

    handle.shutdown().await;
}

async fn read_mock_http_frame(
    stream: &mut tokio::net::TcpStream,
) -> Option<(std::collections::BTreeMap<String, String>, Vec<u8>)> {
    use tokio::io::AsyncReadExt;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut headers = std::collections::BTreeMap::new();
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let len = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    let body_start = header_end + 4;
    while buf.len() < body_start + len {
        let n = stream.read(&mut chunk).await.ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    Some((
        headers,
        buf[body_start..(body_start + len).min(buf.len())].to_vec(),
    ))
}

async fn start_mock_mcp_http_endpoint() -> (String, tokio::task::JoinHandle<()>) {
    use tokio::io::AsyncWriteExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock mcp listener");
    let addr = listener.local_addr().expect("mock mcp addr");
    let task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let Some((_, body)) = read_mock_http_frame(&mut stream).await else {
                    return;
                };
                let Ok(req) = serde_json::from_slice::<Value>(&body) else {
                    return;
                };
                let method = req.get("method").and_then(Value::as_str).unwrap_or("");
                let Some(id) = req.get("id").cloned() else {
                    let _ = stream
                        .write_all(b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                    return;
                };
                let result = match method {
                    "initialize" => json!({
                        "protocolVersion": "2025-03-26",
                        "capabilities": { "tools": {} },
                        "serverInfo": { "name": "srv-mcp", "version": "1.0.0" }
                    }),
                    "tools/list" => json!({
                        "tools": [{
                            "name": "status_probe",
                            "description": "Checks service status",
                            "inputSchema": { "type": "object" }
                        }]
                    }),
                    _ => json!({}),
                };
                let payload = serde_json::to_vec(&json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": result,
                }))
                .expect("serialize mcp reply");
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    payload.len()
                );
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(&payload).await;
                let _ = stream.flush().await;
            });
        }
    });
    (format!("http://{addr}/mcp"), task)
}

#[tokio::test]
async fn mcp_routes_cover_status_register_tools_lifecycle_and_errors() {
    let dir = tempfile::TempDir::new().expect("temp dir");
    let (cwd, agent_dir, socket) = test_paths(dir.path(), "mcp");
    let _mock_daemon = start_mock_daemon(&socket).await;
    let (mcp_url, mcp_task) = start_mock_mcp_http_endpoint().await;

    let cfg = ServerConfig::new(cwd, agent_dir, socket).with_port(0);
    let handle = start_server(cfg).await.expect("start server");
    let base = handle.base_url();
    let client = reqwest::Client::new();

    // OpenAPI document includes /mcp routes.
    let doc: Value = client
        .get(format!("{base}/doc"))
        .send()
        .await
        .expect("get /doc")
        .json()
        .await
        .expect("doc json");
    assert!(doc["paths"].get("/mcp").is_some());
    assert!(doc["paths"].get("/mcp/{name}/connect").is_some());
    assert!(doc["paths"].get("/mcp/{name}/disconnect").is_some());
    assert!(doc["paths"].get("/mcp/{name}/tools").is_some());
    assert!(doc["paths"].get("/mcp/{name}/auth").is_some());

    let initial: Value = client
        .get(format!("{base}/mcp"))
        .send()
        .await
        .expect("initial GET /mcp")
        .json()
        .await
        .expect("initial json");
    assert_eq!(initial, json!({}));

    // Register remote MCP server -> connected.
    let registered: Value = client
        .post(format!("{base}/mcp"))
        .json(&json!({
            "name": "probe",
            "config": { "type": "remote", "url": mcp_url, "oauth": false }
        }))
        .send()
        .await
        .expect("POST /mcp")
        .json()
        .await
        .expect("registered json");
    assert_eq!(registered["probe"]["status"], "connected");

    // GET /mcp/probe/tools lists advertised tool.
    let tools_resp: Value = client
        .get(format!("{base}/mcp/probe/tools"))
        .send()
        .await
        .expect("GET /mcp/probe/tools")
        .json()
        .await
        .expect("tools json");
    assert_eq!(tools_resp["tools"][0]["name"], "status_probe");

    // Disconnect -> disabled, tools -> 409 Conflict.
    let disconnected: Value = client
        .post(format!("{base}/mcp/probe/disconnect"))
        .send()
        .await
        .expect("POST /mcp/probe/disconnect")
        .json()
        .await
        .expect("disconnect json");
    assert_eq!(disconnected["status"], "disabled");

    let tools_when_disabled = client
        .get(format!("{base}/mcp/probe/tools"))
        .send()
        .await
        .expect("tools when disabled");
    assert_eq!(tools_when_disabled.status(), 409);

    // Reconnect -> connected.
    let reconnected: Value = client
        .post(format!("{base}/mcp/probe/connect"))
        .send()
        .await
        .expect("POST /mcp/probe/connect")
        .json()
        .await
        .expect("reconnect json");
    assert_eq!(reconnected["status"], "connected");

    // DELETE /mcp/probe/auth returns success.
    let deleted_auth: Value = client
        .delete(format!("{base}/mcp/probe/auth"))
        .send()
        .await
        .expect("DELETE /mcp/probe/auth")
        .json()
        .await
        .expect("delete auth json");
    assert_eq!(deleted_auth["success"], json!(true));

    // Error cases: invalid name (400) and unknown server (404).
    let bad_name = client
        .post(format!("{base}/mcp/bad..name!/connect"))
        .send()
        .await
        .expect("invalid name");
    assert_eq!(bad_name.status(), 400);

    let unknown = client
        .post(format!("{base}/mcp/missing_srv/connect"))
        .send()
        .await
        .expect("unknown server");
    assert_eq!(unknown.status(), 404);

    mcp_task.abort();
    handle.shutdown().await;
}

async fn init_server_test_git_repo(repo: &Path) {
    resec_core::vcs::vcs_init(repo, Some("main"))
        .await
        .expect("git init");
    std::fs::write(repo.join("hello.txt"), "hello\n").expect("write hello.txt");
    resec_core::vcs::vcs_commit_all(repo, "init", "Test User", "test@example.com")
        .await
        .expect("git commit");
}

#[tokio::test]
async fn vcs_and_worktree_routes_lifecycle_and_containment() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let (cwd, agent_dir, socket) = test_paths(dir.path(), "vcs");
    init_server_test_git_repo(&cwd).await;
    std::fs::write(cwd.join("hello.txt"), "modified\n").expect("modify hello.txt");

    let _mock = start_mock_daemon(&socket).await;
    let handle = start_server(ServerConfig::new(cwd.clone(), agent_dir, socket).with_port(0))
        .await
        .expect("start server");
    let base = handle.base_url();
    let client = reqwest::Client::new();

    let sse_resp = client
        .get(format!("{base}/event"))
        .send()
        .await
        .expect("connect /event");
    assert_eq!(sse_resp.status(), 200);

    let vcs: Value = client
        .get(format!("{base}/vcs?diff=1"))
        .send()
        .await
        .expect("GET /vcs")
        .json()
        .await
        .expect("vcs json");
    assert_eq!(vcs["isGit"], true);
    assert_eq!(vcs["branch"], "main");
    assert!(vcs["diff"].as_str().is_some_and(|d| d.contains("modified")));

    let created: Value = client
        .post(format!("{base}/experimental/worktree"))
        .json(&json!({ "name": "api-wt" }))
        .send()
        .await
        .expect("POST /experimental/worktree")
        .json()
        .await
        .expect("created json");
    let wt_path = created["worktree"]["path"]
        .as_str()
        .expect("worktree path")
        .to_string();
    assert_eq!(created["worktree"]["isManaged"], true);

    let events = read_sse_events_until(sse_resp, Duration::from_secs(5), |ev| {
        ev.iter().any(|item| item["type"] == "worktree.ready")
    })
    .await;
    assert!(events.iter().any(|item| item["type"] == "worktree.ready"));

    let forbidden = client
        .delete(format!("{base}/experimental/worktree"))
        .json(&json!({ "directory": cwd.to_string_lossy().as_ref() }))
        .send()
        .await
        .expect("DELETE main worktree");
    assert_eq!(forbidden.status(), 403);

    let listed: Value = client
        .get(format!("{base}/experimental/worktree"))
        .send()
        .await
        .expect("GET /experimental/worktree")
        .json()
        .await
        .expect("list json");
    assert_eq!(listed["worktrees"].as_array().map(Vec::len), Some(2));

    let reset_resp = client
        .post(format!("{base}/experimental/worktree/reset"))
        .json(&json!({ "directory": wt_path }))
        .send()
        .await
        .expect("POST reset");
    assert_eq!(reset_resp.status(), 200);

    let delete_resp = client
        .delete(format!("{base}/experimental/worktree"))
        .json(&json!({ "directory": wt_path }))
        .send()
        .await
        .expect("DELETE managed worktree");
    assert_eq!(delete_resp.status(), 200);

    let doc: Value = client
        .get(format!("{base}/doc"))
        .send()
        .await
        .expect("GET /doc")
        .json()
        .await
        .expect("doc json");
    assert!(doc["paths"].get("/vcs").is_some());
    assert!(doc["paths"].get("/experimental/worktree").is_some());
    assert!(doc["paths"].get("/experimental/worktree/reset").is_some());

    handle.shutdown().await;
}

async fn wait_for_pty_output_and_exit(client: &reqwest::Client, base: &str, pty_id: &str) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        let out: Value = client
            .get(format!("{base}/pty/{pty_id}/output?cursor=0"))
            .send()
            .await
            .expect("GET output")
            .json()
            .await
            .expect("output json");
        if out["data"]
            .as_str()
            .is_some_and(|s| s.contains("RESEC_PTY_OK"))
            && out["status"] == "exited"
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    panic!("timed out waiting for RESEC_PTY_OK and exited PTY state");
}

#[tokio::test]
async fn pty_routes_lifecycle_io_and_sse_events() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let (cwd, agent_dir, socket) = test_paths(dir.path(), "pty");
    let outside = dir.path().join("outside");
    std::fs::create_dir_all(&outside).expect("mkdir outside");

    let _mock = start_mock_daemon(&socket).await;
    let handle = start_server(ServerConfig::new(cwd.clone(), agent_dir, socket).with_port(0))
        .await
        .expect("start server");
    let base = handle.base_url();
    let client = reqwest::Client::new();

    let doc: Value = client
        .get(format!("{base}/doc"))
        .send()
        .await
        .expect("GET /doc")
        .json()
        .await
        .expect("doc json");
    assert!(doc["paths"].get("/pty").is_some());
    assert!(doc["paths"].get("/pty/{id}/output").is_some());

    let sse_resp = client
        .get(format!("{base}/event"))
        .send()
        .await
        .expect("SSE");

    let forbidden = client
        .post(format!("{base}/pty"))
        .json(&json!({ "cwd": outside.to_string_lossy().as_ref() }))
        .send()
        .await
        .expect("POST outside cwd");
    assert_eq!(forbidden.status(), 403);

    let created: Value = client
        .post(format!("{base}/pty"))
        .json(&json!({ "title": "api-shell" }))
        .send()
        .await
        .expect("POST /pty")
        .json()
        .await
        .expect("created pty json");
    let pty_id = created["id"].as_str().expect("pty id").to_string();

    let updated: Value = client
        .put(format!("{base}/pty/{pty_id}"))
        .json(&json!({ "title": "renamed-shell", "size": { "rows": 40, "cols": 110 } }))
        .send()
        .await
        .expect("PUT /pty/{id}")
        .json()
        .await
        .expect("updated json");
    assert_eq!(updated["title"], "renamed-shell");
    assert_eq!(updated["rows"], 40);

    let input_resp = client
        .post(format!("{base}/pty/{pty_id}/input"))
        .json(&json!({ "data": "echo RESEC_PTY_OK\nexit\n" }))
        .send()
        .await
        .expect("POST /pty/{id}/input");
    assert_eq!(input_resp.status(), 200);

    wait_for_pty_output_and_exit(&client, &base, &pty_id).await;

    let del_resp = client
        .delete(format!("{base}/pty/{pty_id}"))
        .send()
        .await
        .expect("DELETE /pty/{id}");
    assert_eq!(del_resp.status(), 200);

    let events = read_sse_events_until(sse_resp, Duration::from_secs(5), |ev| {
        ev.iter().any(|e| e["type"] == "pty.deleted")
    })
    .await;
    assert!(events.iter().any(|e| e["type"] == "pty.created"));
    assert!(events.iter().any(|e| e["type"] == "pty.updated"));
    assert!(events.iter().any(|e| e["type"] == "pty.deleted"));

    handle.shutdown().await;
}

#[tokio::test]
async fn formatter_routes_report_status_and_format_workspace_files() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let (cwd, agent_dir, socket) = test_paths(dir.path(), "formatter");
    let outside = dir.path().join("outside");
    std::fs::create_dir_all(&outside).expect("mkdir outside");
    let outside_file = outside.join("outside.rs");
    std::fs::write(&outside_file, "fn main() {}\n").expect("write outside");

    let rs_file = cwd.join("lib.rs");
    std::fs::write(&rs_file, "fn   main( ){let   x=1;}\n").expect("write rs_file");

    let _mock = start_mock_daemon(&socket).await;
    let handle = start_server(ServerConfig::new(cwd.clone(), agent_dir, socket).with_port(0))
        .await
        .expect("start server");
    let base = handle.base_url();
    let client = reqwest::Client::new();

    let doc: Value = client
        .get(format!("{base}/doc"))
        .send()
        .await
        .expect("GET /doc")
        .json()
        .await
        .expect("doc json");
    assert!(doc["paths"].get("/formatter").is_some());
    assert!(doc["paths"].get("/formatter/format").is_some());

    let statuses: Vec<Value> = client
        .get(format!("{base}/formatter"))
        .send()
        .await
        .expect("GET /formatter")
        .json()
        .await
        .expect("statuses json");
    let rustfmt_available = statuses
        .iter()
        .find(|item| item["name"] == "rustfmt")
        .and_then(|item| item["available"].as_bool())
        .unwrap_or(false);

    let outcome: Value = client
        .post(format!("{base}/formatter/format"))
        .json(&json!({ "path": "lib.rs" }))
        .send()
        .await
        .expect("POST /formatter/format")
        .json()
        .await
        .expect("outcome json");
    if rustfmt_available {
        assert_eq!(outcome["formatted"], true);
        assert_eq!(outcome["formatter"], "rustfmt");
        assert_eq!(outcome["changed"], true);
    }

    let forbidden = client
        .post(format!("{base}/formatter/format"))
        .json(&json!({ "path": outside_file.to_string_lossy().as_ref() }))
        .send()
        .await
        .expect("POST outside file");
    assert_eq!(forbidden.status(), 403);

    let missing = client
        .post(format!("{base}/formatter/format"))
        .json(&json!({ "path": "does_not_exist.rs" }))
        .send()
        .await
        .expect("POST missing file");
    assert_eq!(missing.status(), 404);

    handle.shutdown().await;
}

#[tokio::test]
async fn plugin_route_lists_discovered_and_permission_gated_plugins() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let (cwd, agent_dir, socket) = test_paths(dir.path(), "plugin");

    let allowed_dir = cwd.join(".resec").join("plugins").join("allowed_demo");
    std::fs::create_dir_all(&allowed_dir).expect("mkdir allowed_demo");
    std::fs::write(
        allowed_dir.join("plugin.json"),
        json!({
            "name": "allowed-demo",
            "version": "1.2.0",
            "command": ["git", "--version"],
            "hooks": ["tool.execute.before"],
            "tools": [{ "name": "allowed_tool", "description": "demo" }]
        })
        .to_string(),
    )
    .expect("write allowed manifest");

    let denied_dir = cwd.join(".resec").join("plugins").join("denied_demo");
    std::fs::create_dir_all(&denied_dir).expect("mkdir denied_demo");
    std::fs::write(
        denied_dir.join("plugin.json"),
        json!({
            "name": "blocked-demo",
            "command": ["git", "--version"],
            "hooks": ["chat.params"]
        })
        .to_string(),
    )
    .expect("write denied manifest");

    std::fs::write(
        cwd.join("resec.json"),
        r#"{
            "plugin": ["npm-unconfigured-pkg"],
            "permission": {
                "plugin.use": {
                    "*": "allow",
                    "blocked-*": "deny"
                }
            }
        }"#,
    )
    .expect("write resec.json");

    let _mock = start_mock_daemon(&socket).await;
    let handle = start_server(ServerConfig::new(cwd, agent_dir, socket).with_port(0))
        .await
        .expect("start server");
    let base = handle.base_url();
    let client = reqwest::Client::new();

    let doc: Value = client
        .get(format!("{base}/doc"))
        .send()
        .await
        .expect("GET /doc")
        .json()
        .await
        .expect("doc json");
    assert!(doc["paths"].get("/plugin").is_some());

    let resp = client
        .get(format!("{base}/plugin"))
        .send()
        .await
        .expect("GET /plugin");
    let status = resp.status();
    let body_text = resp.text().await.expect("GET /plugin text");
    assert_eq!(status, 200, "GET /plugin error body: {body_text}");
    let plugins: Vec<Value> = serde_json::from_str(&body_text).expect("plugins json");
    assert!(plugins
        .iter()
        .any(|p| p["name"] == "allowed-demo" && p["state"]["type"] == "loaded"));
    assert!(
        plugins
            .iter()
            .any(|p| p["name"] == "blocked-demo" && p["state"]["type"] == "blockedByPermission"),
        "unexpected /plugin response: {plugins:?}"
    );
    assert!(plugins.iter().any(
        |p| p["name"] == "npm-unconfigured-pkg" && p["state"]["type"] == "unconfiguredPackage"
    ));

    handle.shutdown().await;
}
