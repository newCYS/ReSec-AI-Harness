//! Cross-platform integration tests for `McpClient`, `McpClientManager`,
//! endpoint-bound credential checks, `McpResourceProvider`, and stdio +
//! Streamable HTTP/SSE transports.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use resec_core::auth::{AuthCredential, AuthStorage};
use resec_core::mcp::{
    McpClientError, McpClientManager, McpOAuth, McpServerSpec, McpStatus, DEFAULT_CALL_TIMEOUT,
    DEFAULT_STARTUP_TIMEOUT,
};
use resec_tools::{ListMcpResourcesTool, ReadMcpResourceTool, Tool, ToolContext};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Default)]
struct MockHttpMcpState {
    expected_bearer: Option<String>,
    seen_bearers: Vec<Option<String>>,
    seen_session_ids: Vec<Option<String>>,
}

struct MockHttpServerGuard {
    task: tokio::task::JoinHandle<()>,
}

impl Drop for MockHttpServerGuard {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn read_http_request(
    stream: &mut tokio::net::TcpStream,
) -> Option<(BTreeMap<String, String>, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        let read = stream.read(&mut chunk).await.ok()?;
        if read == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..read]);
    };

    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut headers = BTreeMap::new();
    for line in head.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }
    let content_len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let body_start = header_end + 4;
    while buf.len() < body_start + content_len {
        let read = stream.read(&mut chunk).await.ok()?;
        if read == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..read]);
    }
    let body = buf[body_start..(body_start + content_len).min(buf.len())].to_vec();
    Some((headers, body))
}

async fn write_http_response(
    stream: &mut tokio::net::TcpStream,
    status: &str,
    extra_headers: &[(&str, &str)],
    content_type: &str,
    body: &[u8],
) {
    let mut head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        let _ = write!(head, "{k}: {v}\r\n");
    }
    head.push_str("\r\n");
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(body).await;
    let _ = stream.flush().await;
}

struct MockRpcReply {
    result: Value,
    extra_headers: Vec<(&'static str, &'static str)>,
    use_sse: bool,
}

fn build_mock_rpc_reply(method: &str, params: &Value) -> Result<MockRpcReply, (i64, &'static str)> {
    match method {
        "initialize" => Ok(MockRpcReply {
            result: json!({
                "protocolVersion": "2025-03-26",
                "capabilities": { "tools": {}, "resources": {}, "prompts": {} },
                "serverInfo": { "name": "mock-http-mcp", "version": "1.2.3" }
            }),
            extra_headers: vec![("Mcp-Session-Id", "sess-mcp-42")],
            use_sse: false,
        }),
        "tools/list" => Ok(MockRpcReply {
            result: json!({
                "tools": [{
                    "name": "ping",
                    "description": "Echo message over HTTP",
                    "inputSchema": {
                        "type": "object",
                        "properties": { "msg": { "type": "string" } },
                        "required": ["msg"]
                    }
                }]
            }),
            extra_headers: Vec::new(),
            use_sse: false,
        }),
        "tools/call" => {
            let args = params.get("arguments").cloned().unwrap_or(Value::Null);
            let use_sse = args.get("stream").and_then(Value::as_bool) == Some(true);
            let msg = args.get("msg").and_then(Value::as_str).unwrap_or("ok");
            Ok(MockRpcReply {
                result: json!({
                    "content": [{ "type": "text", "text": format!("pong:{msg}") }],
                    "isError": false
                }),
                extra_headers: Vec::new(),
                use_sse,
            })
        }
        "resources/list" => Ok(MockRpcReply {
            result: json!({
                "resources": [{
                    "uri": "mem://notes/readme.txt",
                    "name": "readme",
                    "description": "In-memory readme",
                    "mimeType": "text/plain"
                }]
            }),
            extra_headers: Vec::new(),
            use_sse: false,
        }),
        "resources/templates/list" => Ok(MockRpcReply {
            result: json!({
                "resourceTemplates": [{
                    "uriTemplate": "mem://items/{id}",
                    "name": "item",
                    "description": "Item template"
                }]
            }),
            extra_headers: Vec::new(),
            use_sse: false,
        }),
        "resources/read" => {
            let uri = params.get("uri").and_then(Value::as_str).unwrap_or("");
            Ok(MockRpcReply {
                result: json!({
                    "contents": [
                        { "uri": uri, "text": "hello resource text", "mimeType": "text/plain" },
                        { "uri": uri, "blob": "AQID", "mimeType": "application/octet-stream" }
                    ]
                }),
                extra_headers: Vec::new(),
                use_sse: false,
            })
        }
        "prompts/list" => Ok(MockRpcReply {
            result: json!({
                "prompts": [{
                    "name": "greet",
                    "description": "Greeting template",
                    "arguments": [{ "name": "user", "required": true }]
                }]
            }),
            extra_headers: Vec::new(),
            use_sse: false,
        }),
        "prompts/get" => {
            let who = params["arguments"]["user"].as_str().unwrap_or("world");
            Ok(MockRpcReply {
                result: json!({
                    "description": "Greeting template",
                    "messages": [{ "role": "user", "content": { "type": "text", "text": format!("hi {who}") } }]
                }),
                extra_headers: Vec::new(),
                use_sse: false,
            })
        }
        _ => Err((-32601, "Method not found")),
    }
}

async fn handle_mock_http_connection(
    mut stream: tokio::net::TcpStream,
    conn_state: Arc<Mutex<MockHttpMcpState>>,
) {
    let Some((headers, body)) = read_http_request(&mut stream).await else {
        return;
    };
    let auth_header = headers.get("authorization").cloned();
    let session_header = headers.get("mcp-session-id").cloned();
    let expected = {
        let mut guard = conn_state.lock().expect("lock mock state");
        guard.seen_bearers.push(auth_header.clone());
        guard.seen_session_ids.push(session_header);
        guard.expected_bearer.clone()
    };

    if let Some(required) = expected {
        if auth_header.as_deref() != Some(&format!("Bearer {required}")) {
            write_http_response(
                &mut stream,
                "401 Unauthorized",
                &[("WWW-Authenticate", "Bearer realm=\"mcp\"")],
                "application/json",
                br#"{"error":"unauthorized"}"#,
            )
            .await;
            return;
        }
    }

    let Ok(req) = serde_json::from_slice::<Value>(&body) else {
        write_http_response(
            &mut stream,
            "400 Bad Request",
            &[],
            "application/json",
            b"{}",
        )
        .await;
        return;
    };
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let id = req.get("id").cloned();
    if id.is_none() || method == "notifications/initialized" {
        write_http_response(&mut stream, "202 Accepted", &[], "application/json", b"").await;
        return;
    }

    let req_id = id.unwrap_or(Value::Null);
    let params = req.get("params").cloned().unwrap_or(Value::Null);
    match build_mock_rpc_reply(method, &params) {
        Ok(MockRpcReply {
            result,
            extra_headers,
            use_sse: true,
        }) => {
            let rpc = json!({ "jsonrpc": "2.0", "id": req_id, "result": result });
            let sse = format!(
                "event: message\ndata: {}\n\nevent: message\ndata: {rpc}\n\n",
                json!({"jsonrpc": "2.0", "method": "notifications/progress", "params": {"progress": 1}}),
            );
            write_http_response(
                &mut stream,
                "200 OK",
                &extra_headers,
                "text/event-stream",
                sse.as_bytes(),
            )
            .await;
        }
        Ok(MockRpcReply {
            result,
            extra_headers,
            use_sse: false,
        }) => {
            let rpc = json!({ "jsonrpc": "2.0", "id": req_id, "result": result });
            let json_bytes = serde_json::to_vec(&rpc).expect("serialize rpc response");
            write_http_response(
                &mut stream,
                "200 OK",
                &extra_headers,
                "application/json",
                &json_bytes,
            )
            .await;
        }
        Err((code, message)) => {
            let err_body = serde_json::to_vec(&json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": { "code": code, "message": message }
            }))
            .expect("serialize error");
            write_http_response(&mut stream, "200 OK", &[], "application/json", &err_body).await;
        }
    }
}

async fn start_mock_http_mcp(
    expected_bearer: Option<String>,
) -> (String, Arc<Mutex<MockHttpMcpState>>, MockHttpServerGuard) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock HTTP MCP listener");
    let addr = listener.local_addr().expect("listener addr");
    let state = Arc::new(Mutex::new(MockHttpMcpState {
        expected_bearer,
        ..Default::default()
    }));
    let loop_state = Arc::clone(&state);

    let task = tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let conn_state = Arc::clone(&loop_state);
            tokio::spawn(handle_mock_http_connection(stream, conn_state));
        }
    });

    (
        format!("http://{addr}/mcp"),
        state,
        MockHttpServerGuard { task },
    )
}

fn find_python() -> Option<PathBuf> {
    for candidate in ["python3", "python"] {
        for path in resec_sandbox::which::which_all(candidate) {
            let text = path.to_string_lossy().to_ascii_lowercase();
            if !text.contains("windowsapps") {
                return Some(path);
            }
        }
    }
    None
}

async fn assert_http_mcp_tools_prompts_and_resources(manager: &Arc<McpClientManager>, cwd: &Path) {
    let tools = manager.list_tools(Some("docs")).await.expect("list tools");
    assert_eq!(tools.len(), 1);
    assert_eq!(tools[0].name, "ping");

    let json_call = manager
        .call_tool("docs", "ping", json!({ "msg": "alpha", "stream": false }))
        .await
        .expect("json tool call");
    assert!(!json_call.is_error);
    assert_eq!(json_call.content[0]["text"], "pong:alpha");

    let sse_call = manager
        .call_tool("docs", "ping", json!({ "msg": "beta", "stream": true }))
        .await
        .expect("sse tool call");
    assert!(!sse_call.is_error);
    assert_eq!(sse_call.content[0]["text"], "pong:beta");

    let prompts = manager.list_prompts(Some("docs")).await.expect("prompts");
    assert_eq!(prompts[0].name, "greet");
    let prompt_res = manager
        .get_prompt(
            "docs",
            "greet",
            Some(BTreeMap::from([("user".to_string(), "alice".to_string())])),
        )
        .await
        .expect("get prompt");
    assert_eq!(prompt_res.messages[0]["content"]["text"], json!("hi alice"));

    let list_tool = ListMcpResourcesTool::with_provider(manager.clone());
    let read_tool = ReadMcpResourceTool::with_provider(manager.clone());
    let ctx = ToolContext::new(cwd);
    let listed = list_tool
        .run(&ctx, json!({ "server": "docs" }))
        .await
        .expect("list_mcp_resources");
    assert!(listed.all_text().contains("mem://notes/readme.txt"));
    assert!(listed.all_text().contains("mem://items/{id}"));

    let read_out = read_tool
        .run(
            &ctx,
            json!({ "server": "docs", "uri": "mem://notes/readme.txt" }),
        )
        .await
        .expect("read_mcp_resource");
    assert!(read_out.all_text().contains("hello resource text"));
}

#[tokio::test]
async fn http_mcp_json_sse_auth_binding_and_resource_tools_work_end_to_end() {
    let dir = tempfile::TempDir::new().expect("temp dir");
    let auth = Arc::new(tokio::sync::Mutex::new(AuthStorage::create_with_oauth(
        dir.path(),
        Arc::new(McpOAuth::new()),
    )));
    let (url, mock_state, _guard) = start_mock_http_mcp(Some("secret-tok".to_string())).await;
    let manager = Arc::new(McpClientManager::new(
        dir.path().to_path_buf(),
        Some(Arc::clone(&auth)),
    ));

    let status = manager
        .add_or_update(
            "docs",
            McpServerSpec::Remote {
                url: url.clone(),
                headers: BTreeMap::new(),
                bearer_token_env: None,
                oauth_enabled: true,
                enabled: true,
                startup_timeout: DEFAULT_STARTUP_TIMEOUT,
                call_timeout: DEFAULT_CALL_TIMEOUT,
            },
        )
        .await
        .expect("register remote mcp");
    assert_eq!(status, McpStatus::NeedsAuth);

    {
        let mut store = auth.lock().await;
        store.set(
            "mcp:docs",
            AuthCredential::McpStaticToken {
                bearer: "secret-tok".to_string(),
                endpoint: Some("https://other.example.com/mcp".to_string()),
            },
        );
    }
    assert_eq!(manager.connect("docs").await, Some(McpStatus::NeedsAuth));
    {
        let guard = mock_state.lock().expect("mock state");
        assert!(
            guard.seen_bearers.iter().all(Option::is_none),
            "mismatched endpoint token must not be transmitted: {:?}",
            guard.seen_bearers
        );
    }

    {
        let mut store = auth.lock().await;
        store.set(
            "mcp:docs",
            AuthCredential::McpStaticToken {
                bearer: "secret-tok".to_string(),
                endpoint: Some(url.clone()),
            },
        );
    }
    assert_eq!(manager.connect("docs").await, Some(McpStatus::Connected));

    assert_http_mcp_tools_prompts_and_resources(&manager, dir.path()).await;

    {
        let guard = mock_state.lock().expect("mock state");
        assert!(
            guard
                .seen_session_ids
                .iter()
                .any(|sid| sid.as_deref() == Some("sess-mcp-42")),
            "Mcp-Session-Id header must propagate: {:?}",
            guard.seen_session_ids
        );
    }

    assert_eq!(manager.disconnect("docs").await, Some(McpStatus::Disabled));
    assert!(manager.remove_auth("docs").await);
    manager.shutdown().await;
}

#[tokio::test]
async fn stdio_mcp_lifecycle_tools_resources_and_shutdown_work() {
    let Some(python) = find_python() else {
        return;
    };
    let dir = tempfile::TempDir::new().expect("temp dir");
    let script = r#"
import json, sys
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    req_id = msg.get("id")
    if req_id is None:
        continue
    m = msg.get("method")
    p = msg.get("params") or {}
    if m == "initialize":
        res = {"protocolVersion": "2025-03-26", "capabilities": {"tools": {}, "resources": {}, "prompts": {}}, "serverInfo": {"name": "py-stdio", "version": "0.1"}}
    elif m == "tools/list":
        res = {"tools": [{"name": "upper", "description": "Uppercase text", "inputSchema": {"type": "object"}}]}
    elif m == "tools/call":
        res = {"content": [{"type": "text", "text": str((p.get("arguments") or {}).get("text", "")).upper()}], "isError": False}
    elif m == "resources/list":
        res = {"resources": [{"uri": "stdio://doc/1", "name": "doc1", "mimeType": "text/plain"}]}
    elif m == "resources/templates/list":
        res = {"resourceTemplates": []}
    elif m == "resources/read":
        res = {"contents": [{"uri": p.get("uri", ""), "text": "stdio resource body", "mimeType": "text/plain"}]}
    elif m == "prompts/list":
        res = {"prompts": [{"name": "summary", "description": "Summarize"}]}
    elif m == "prompts/get":
        res = {"description": "Summarize", "messages": [{"role": "user", "content": {"type": "text", "text": "summarize"}}]}
    else:
        res = {}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": req_id, "result": res}) + "\n")
    sys.stdout.flush()
"#;

    let manager = Arc::new(McpClientManager::new(dir.path().to_path_buf(), None));
    let status = manager
        .add_or_update(
            "local_py",
            McpServerSpec::Local {
                command: vec![
                    python.to_string_lossy().into_owned(),
                    "-u".to_string(),
                    "-c".to_string(),
                    script.to_string(),
                ],
                cwd: None,
                env: BTreeMap::new(),
                enabled: true,
                startup_timeout: Duration::from_secs(10),
                call_timeout: Duration::from_secs(10),
            },
        )
        .await
        .expect("register stdio mcp");
    assert_eq!(status, McpStatus::Connected);

    let tools = manager.list_tools(Some("local_py")).await.expect("tools");
    assert_eq!(tools[0].name, "upper");

    let call = manager
        .call_tool("local_py", "upper", json!({ "text": "resec" }))
        .await
        .expect("call tool");
    assert_eq!(call.content[0]["text"], "RESEC");

    let read_tool = ReadMcpResourceTool::with_provider(manager.clone());
    let ctx = ToolContext::new(dir.path());
    let read_res = read_tool
        .run(
            &ctx,
            json!({ "server": "local_py", "uri": "stdio://doc/1" }),
        )
        .await
        .expect("read stdio resource");
    assert!(read_res.all_text().contains("stdio resource body"));

    manager.shutdown().await;
    assert_eq!(
        manager.status().await.get("local_py"),
        Some(&McpStatus::Disabled)
    );
}

#[tokio::test]
async fn rejects_invalid_mcp_names_schemes_and_empty_commands() {
    let dir = tempfile::TempDir::new().expect("temp dir");
    let manager = McpClientManager::new(dir.path().to_path_buf(), None);

    let bad_name = manager
        .add_or_update(
            "../escape",
            McpServerSpec::Remote {
                url: "https://example.com/mcp".to_string(),
                headers: BTreeMap::new(),
                bearer_token_env: None,
                oauth_enabled: false,
                enabled: true,
                startup_timeout: DEFAULT_STARTUP_TIMEOUT,
                call_timeout: DEFAULT_CALL_TIMEOUT,
            },
        )
        .await;
    assert!(matches!(bad_name, Err(McpClientError::InvalidConfig(_))));

    let bad_scheme = manager
        .add_or_update(
            "file_srv",
            McpServerSpec::Remote {
                url: "file:///etc/passwd".to_string(),
                headers: BTreeMap::new(),
                bearer_token_env: None,
                oauth_enabled: false,
                enabled: true,
                startup_timeout: DEFAULT_STARTUP_TIMEOUT,
                call_timeout: DEFAULT_CALL_TIMEOUT,
            },
        )
        .await;
    assert!(matches!(bad_scheme, Err(McpClientError::InvalidConfig(_))));

    let empty_cmd = manager
        .add_or_update(
            "empty_local",
            McpServerSpec::Local {
                command: Vec::new(),
                cwd: None,
                env: BTreeMap::new(),
                enabled: true,
                startup_timeout: DEFAULT_STARTUP_TIMEOUT,
                call_timeout: DEFAULT_CALL_TIMEOUT,
            },
        )
        .await;
    assert!(matches!(empty_cmd, Err(McpClientError::InvalidConfig(_))));
}
