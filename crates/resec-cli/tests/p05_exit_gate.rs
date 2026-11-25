#![forbid(unsafe_code)]
#![allow(clippy::large_futures)]

use std::io::{BufRead, BufReader, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::time::{Duration, Instant};

use resec_core::platform::process::{kill_pid, kill_process_group_or_pid, Signal};
use resec_daemon::descriptor::{descriptor_dir, load_descriptors};
use resec_daemon::lease::is_process_alive;
use resec_daemon::socket::can_connect;
use resec_daemon::worker::{
    WORKER_ACTIVE_SESSION_ID_ENV, WORKER_INSTANCE_ID_ENV, WORKER_RECOVERY_JOURNAL_ENV,
    WORKER_ROLE_ENV, WORKER_SCRIPT_ENV, WORKER_SOCKET_ENV, WORKER_SUPERVISOR_LOST_EXIT_MS_ENV,
    WORKER_SUPERVISOR_SOCKET_ENV, WORKER_TOKEN_ENV,
};
use resec_server::{start_server, BasicAuthConfig, ServerConfig};
use serde_json::{json, Value};

const ACP_TIMEOUT: Duration = Duration::from_secs(60);
const SSE_TIMEOUT: Duration = Duration::from_secs(10);

static NEXT_PIPE_ID: AtomicU64 = AtomicU64::new(1);

fn daemon_endpoint(dir: &Path) -> PathBuf {
    #[cfg(unix)]
    {
        dir.join("daemon.sock")
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        let seq = NEXT_PIPE_ID.fetch_add(1, Ordering::Relaxed);
        PathBuf::from(format!(
            r"\\.\pipe\resec-p05-exit-{}-{seq}",
            std::process::id()
        ))
    }
}

fn strip_worker_env(command: &mut Command) {
    for var in [
        WORKER_ROLE_ENV,
        WORKER_TOKEN_ENV,
        WORKER_ACTIVE_SESSION_ID_ENV,
        WORKER_RECOVERY_JOURNAL_ENV,
        WORKER_SUPERVISOR_SOCKET_ENV,
        WORKER_SOCKET_ENV,
        WORKER_INSTANCE_ID_ENV,
        WORKER_SCRIPT_ENV,
    ] {
        command.env_remove(var);
    }
}

fn base_cli_command(agent_dir: &Path, work_dir: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_resec"));
    let home_dir = agent_dir.parent().unwrap_or(work_dir);
    command
        .current_dir(work_dir)
        .env("RESEC_CODING_AGENT_DIR", agent_dir)
        .env("HOME", home_dir)
        .env("USERPROFILE", home_dir)
        .env("RESEC_SKIP_UPDATE_CHECK", "1")
        .env("RESEC_TELEMETRY", "0");
    strip_worker_env(&mut command);
    command
}

struct DaemonGuard {
    child: Option<Child>,
    socket: PathBuf,
    agent_dir: PathBuf,
}

impl DaemonGuard {
    fn spawn(socket: &Path, agent_dir: &Path) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_resec"));
        command
            .args(["--mode", "daemon", "--daemon-socket"])
            .arg(socket)
            .env("RESEC_CODING_AGENT_DIR", agent_dir)
            .env(WORKER_SUPERVISOR_LOST_EXIT_MS_ENV, "15000")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        strip_worker_env(&mut command);
        let child = resec_types::platform::with_non_inheritable_stdio(|| command.spawn())
            .expect("spawn resec --mode daemon");
        Self {
            child: Some(child),
            socket: socket.to_path_buf(),
            agent_dir: agent_dir.to_path_buf(),
        }
    }

    async fn wait_ready(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if let Some(child) = self.child.as_mut() {
                if let Some(status) = child.try_wait().expect("poll daemon process") {
                    panic!("daemon exited before accepting connections: {status}");
                }
            }
            if can_connect(&self.socket, Duration::from_millis(200)).await {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "daemon never accepted connections at {}",
                self.socket.display()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        let dir = descriptor_dir(&self.agent_dir, &self.socket);
        let descriptors = load_descriptors(&dir, &self.socket);
        let mut pids = Vec::new();
        for (_, descriptor) in descriptors {
            let Ok(pid_u32) = u32::try_from(descriptor.pid) else {
                continue;
            };
            if pid_u32 == 0 || !matches!(is_process_alive(pid_u32), Ok(true)) {
                continue;
            }
            if let Ok(pid_i32) = i32::try_from(pid_u32) {
                if !kill_pid(pid_i32, Signal::Kill) {
                    let _ = kill_process_group_or_pid(pid_i32);
                }
                pids.push(pid_u32);
            }
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline
            && pids
                .iter()
                .any(|pid| matches!(is_process_alive(*pid), Ok(true)))
        {
            std::thread::sleep(Duration::from_millis(25));
        }
    }
}

struct AcpClient {
    child: Child,
    stdin: ChildStdin,
    lines: Receiver<String>,
    next_id: u64,
}

impl AcpClient {
    fn spawn(socket: &Path, agent_dir: &Path, work_dir: &Path, script_path: &Path) -> Self {
        let mut command = base_cli_command(agent_dir, work_dir);
        command
            .args(["acp", "--daemon-socket"])
            .arg(socket)
            .env("RESEC_FAUX_SCRIPT", script_path)
            .env(WORKER_SUPERVISOR_LOST_EXIT_MS_ENV, "15000")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let mut child = command.spawn().expect("spawn resec acp");
        let stdin = child.stdin.take().expect("acp stdin");
        let stdout = child.stdout.take().expect("acp stdout");
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let Ok(line) = line else {
                    break;
                };
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        Self {
            child,
            stdin,
            lines: rx,
            next_id: 0,
        }
    }

    fn request(&mut self, method: &str, params: &Value) -> u64 {
        self.next_id += 1;
        let id = self.next_id;
        let frame = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let mut raw = serde_json::to_string(&frame).expect("serialize JSON-RPC request");
        raw.push('\n');
        self.stdin
            .write_all(raw.as_bytes())
            .expect("write ACP stdin");
        self.stdin.flush().expect("flush ACP stdin");
        id
    }

    fn wait_response(&mut self, id: u64, timeout: Duration) -> (Value, Vec<Value>) {
        let deadline = Instant::now() + timeout;
        let mut notifications = Vec::new();
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(!remaining.is_zero(), "timed out awaiting ACP response {id}");
            match self.lines.recv_timeout(remaining) {
                Ok(line) => {
                    let frame: Value = serde_json::from_str(&line).expect("valid ACP JSON frame");
                    if frame.get("id").and_then(Value::as_u64) == Some(id)
                        && (frame.get("result").is_some() || frame.get("error").is_some())
                    {
                        return (frame, notifications);
                    }
                    notifications.push(frame);
                }
                Err(error) => panic!("ACP recv failed while awaiting response {id}: {error}"),
            }
        }
    }
}

impl Drop for AcpClient {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

async fn run_cli_async(
    agent_dir: PathBuf,
    work_dir: PathBuf,
    script_path: Option<PathBuf>,
    args: Vec<String>,
) -> Output {
    tokio::task::spawn_blocking(move || {
        let mut command = base_cli_command(&agent_dir, &work_dir);
        if let Some(script) = script_path {
            command.env("RESEC_FAUX_SCRIPT", script);
        }
        command.args(&args).output().expect("run resec CLI")
    })
    .await
    .expect("join CLI task")
}

async fn read_sse_until<F>(
    resp: &mut reqwest::Response,
    buf: &mut String,
    seen: &mut Vec<Value>,
    timeout: Duration,
    mut predicate: F,
) where
    F: FnMut(&[Value]) -> bool,
{
    if predicate(seen) {
        return;
    }
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let chunk = tokio::time::timeout(remaining, resp.chunk())
            .await
            .expect("SSE timeout")
            .expect("SSE read error");
        let Some(bytes) = chunk else {
            break;
        };
        buf.push_str(&String::from_utf8_lossy(&bytes));
        while let Some(pos) = buf.find("\n\n") {
            let block = buf[..pos].to_string();
            buf.drain(..pos + 2);
            for line in block.lines() {
                if let Some(data) = line.strip_prefix("data: ") {
                    if let Ok(val) = serde_json::from_str::<Value>(data) {
                        seen.push(val);
                    }
                }
            }
        }
        if predicate(seen) {
            return;
        }
    }
    panic!("timed out awaiting expected SSE events; seen={seen:?}");
}

async fn verify_health_doc_and_sse_connect(
    http: &reqwest::Client,
    base: &str,
) -> reqwest::Response {
    let unauth = http
        .get(format!("{base}/global/health"))
        .send()
        .await
        .expect("unauth health");
    assert_eq!(unauth.status().as_u16(), 401);

    let health: Value = http
        .get(format!("{base}/global/health"))
        .basic_auth("user", Some("p05-exit-secret"))
        .send()
        .await
        .expect("auth health")
        .json()
        .await
        .expect("health json");
    assert_eq!(health["healthy"], true);
    assert_eq!(health["daemonConnected"], true);

    let doc: Value = http
        .get(format!("{base}/doc"))
        .basic_auth("user", Some("p05-exit-secret"))
        .send()
        .await
        .expect("doc")
        .json()
        .await
        .expect("doc json");
    assert!(
        doc["paths"].get("/session").is_some(),
        "OpenAPI /doc missing /session: {doc}"
    );

    let mut sse = http
        .get(format!("{base}/event"))
        .basic_auth("user", Some("p05-exit-secret"))
        .send()
        .await
        .expect("connect sse");
    assert_eq!(sse.status().as_u16(), 200);
    let mut buf = String::new();
    let mut seen = Vec::new();
    read_sse_until(&mut sse, &mut buf, &mut seen, SSE_TIMEOUT, |events| {
        events.iter().any(|ev| ev["type"] == "server.connected")
    })
    .await;
    sse
}

async fn verify_attached_continue_json(
    base: &str,
    agent_dir: &Path,
    work_dir: &Path,
    script_path: &Path,
) {
    let cont = run_cli_async(
        agent_dir.to_path_buf(),
        work_dir.to_path_buf(),
        Some(script_path.to_path_buf()),
        vec![
            "run".into(),
            "--attach".into(),
            base.to_string(),
            "--username".into(),
            "user".into(),
            "--password".into(),
            "p05-exit-secret".into(),
            "--continue".into(),
            "--format".into(),
            "json".into(),
            "turn 2".into(),
        ],
    )
    .await;
    assert!(cont.status.success());
    let cont_stdout = String::from_utf8_lossy(&cont.stdout);
    let frames: Vec<Value> = cont_stdout
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str::<Value>(line).expect("NDJSON line"))
        .collect();
    assert!(
        frames.iter().any(|ev| {
            ev["type"] == "message.part.updated" && ev["properties"]["part"]["text"] == "EXIT-2"
        }),
        "missing EXIT-2 in NDJSON: {cont_stdout}"
    );
    assert!(frames.iter().any(|ev| ev["type"] == "session.idle"));
}

async fn verify_attached_fork_call(
    base: &str,
    agent_dir: &Path,
    work_dir: &Path,
    script_path: &Path,
    sid: &str,
) {
    let forked = run_cli_async(
        agent_dir.to_path_buf(),
        work_dir.to_path_buf(),
        Some(script_path.to_path_buf()),
        vec![
            "run".into(),
            "--attach".into(),
            base.to_string(),
            "--username".into(),
            "user".into(),
            "--password".into(),
            "p05-exit-secret".into(),
            "--session".into(),
            sid.to_string(),
            "--fork".into(),
            "--title".into(),
            "P05 Forked".into(),
            "turn 3".into(),
        ],
    )
    .await;
    assert!(
        forked.status.success(),
        "fork failed: {}",
        String::from_utf8_lossy(&forked.stderr)
    );
    let forked_stdout = String::from_utf8_lossy(&forked.stdout);
    assert!(
        forked_stdout.contains("EXIT-3"),
        "expected EXIT-3 in {forked_stdout}"
    );
}

async fn verify_run_attach_continue_and_fork(
    http: &reqwest::Client,
    base: &str,
    agent_dir: &Path,
    work_dir: &Path,
    script_path: &Path,
    sse: &mut reqwest::Response,
) -> (String, String) {
    let first = run_cli_async(
        agent_dir.to_path_buf(),
        work_dir.to_path_buf(),
        Some(script_path.to_path_buf()),
        vec![
            "run".into(),
            "--attach".into(),
            base.to_string(),
            "--username".into(),
            "user".into(),
            "--password".into(),
            "p05-exit-secret".into(),
            "--title".into(),
            "P05 Unified".into(),
            "turn 1".into(),
        ],
    )
    .await;
    assert!(
        first.status.success(),
        "first attached run failed: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert!(String::from_utf8_lossy(&first.stdout).contains("EXIT-1"));

    let mut buf = String::new();
    let mut seen = Vec::new();
    read_sse_until(sse, &mut buf, &mut seen, SSE_TIMEOUT, |events| {
        events.iter().any(|ev| ev["type"] == "session.created")
            && events.iter().any(|ev| ev["type"] == "session.idle")
    })
    .await;

    let sessions: Value = http
        .get(format!("{base}/session"))
        .basic_auth("user", Some("p05-exit-secret"))
        .send()
        .await
        .expect("list sessions")
        .json()
        .await
        .expect("sessions json");
    let rows = sessions.as_array().expect("sessions array");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["title"], "P05 Unified");
    let sid = rows[0]["id"].as_str().expect("sid").to_string();

    verify_attached_continue_json(base, agent_dir, work_dir, script_path).await;
    verify_attached_fork_call(base, agent_dir, work_dir, script_path, &sid).await;
    (sid.clone(), verify_fork_history(http, base, &sid).await)
}

async fn verify_fork_history(http: &reqwest::Client, base: &str, orig_id: &str) -> String {
    let sessions: Value = http
        .get(format!("{base}/session"))
        .basic_auth("user", Some("p05-exit-secret"))
        .send()
        .await
        .expect("list sessions after fork")
        .json()
        .await
        .expect("sessions json");
    let rows = sessions.as_array().expect("sessions array");
    assert_eq!(rows.len(), 2, "expected 2 sessions after fork: {sessions}");
    assert!(rows.iter().any(|row| row["title"] == "P05 Unified"));
    let forked_id = rows
        .iter()
        .find(|row| row["title"] == "P05 Forked" && row["id"] != orig_id)
        .and_then(|row| row["id"].as_str())
        .expect("forked session id")
        .to_string();

    let messages: Value = http
        .get(format!("{base}/session/{forked_id}/message"))
        .basic_auth("user", Some("p05-exit-secret"))
        .send()
        .await
        .expect("get forked messages")
        .json()
        .await
        .expect("forked messages json");
    let dumped = messages.to_string();
    for marker in ["EXIT-1", "EXIT-2", "EXIT-3"] {
        assert!(
            dumped.contains(marker),
            "forked session history missing {marker}: {dumped}"
        );
    }
    forked_id
}

async fn run_acp_roundtrip_on_daemon(
    socket: PathBuf,
    agent_dir: PathBuf,
    work_dir: PathBuf,
    acp_script_path: PathBuf,
) {
    tokio::task::spawn_blocking(move || {
        let mut client = AcpClient::spawn(&socket, &agent_dir, &work_dir, &acp_script_path);
        let init_id = client.request(
            "initialize",
            &json!({
                "protocolVersion": 1,
                "clientCapabilities": {},
                "clientInfo": { "name": "p05-exit", "title": "P05 Exit", "version": "0.1.0" },
            }),
        );
        let (init_resp, _) = client.wait_response(init_id, ACP_TIMEOUT);
        assert!(
            init_resp["result"]["agentInfo"].is_object(),
            "missing agentInfo in initialize: {init_resp}"
        );

        let new_id = client.request("session/new", &json!({ "mcpServers": [] }));
        let (new_resp, _) = client.wait_response(new_id, ACP_TIMEOUT);
        let session_id = new_resp["result"]["sessionId"]
            .as_str()
            .expect("ACP sessionId")
            .to_string();

        let prompt_id = client.request(
            "session/prompt",
            &json!({
                "sessionId": session_id,
                "prompt": [{ "type": "text", "text": "acp hello" }],
            }),
        );
        let (prompt_resp, updates) = client.wait_response(prompt_id, ACP_TIMEOUT);
        assert_eq!(
            prompt_resp["result"]["stopReason"], "end_turn",
            "{prompt_resp}"
        );
        let updates_str = Value::Array(updates).to_string();
        assert!(
            updates_str.contains("ACP-EXIT-1"),
            "missing streamed ACP-EXIT-1 in updates: {updates_str}"
        );
    })
    .await
    .expect("join ACP task");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn p05_exit_unified_daemon_http_sse_run_and_acp() {
    let dir = tempfile::TempDir::new().expect("temp dir");
    let agent_dir = dir.path().join("home").join(".resec");
    let sessions_dir = agent_dir.join("sessions");
    let work_dir = dir.path().join("work");
    std::fs::create_dir_all(&sessions_dir).expect("sessions dir");
    std::fs::create_dir_all(&work_dir).expect("work dir");

    let worker_script = dir.path().join("worker-script.json");
    std::fs::write(
        &worker_script,
        json!({ "responses": ["EXIT-1", "EXIT-2", "EXIT-3"] }).to_string(),
    )
    .expect("write worker script");
    let acp_script = dir.path().join("acp-script.json");
    std::fs::write(
        &acp_script,
        json!({ "engine": "faux", "responses": ["ACP-EXIT-1"] }).to_string(),
    )
    .expect("write acp script");

    let socket = daemon_endpoint(dir.path());
    let mut daemon = DaemonGuard::spawn(&socket, &agent_dir);
    daemon.wait_ready().await;

    let auth = BasicAuthConfig {
        username: "user".to_string(),
        password: "p05-exit-secret".to_string(),
    };
    let cfg = ServerConfig::new(work_dir.clone(), agent_dir.clone(), socket.clone())
        .with_port(0)
        .with_auth(Some(auth));
    let handle = start_server(cfg).await.expect("start resec-server");
    let base = handle.base_url();

    let http = reqwest::Client::new();
    let mut sse = verify_health_doc_and_sse_connect(&http, &base).await;
    let (_orig_id, _forked_id) = verify_run_attach_continue_and_fork(
        &http,
        &base,
        &agent_dir,
        &work_dir,
        &worker_script,
        &mut sse,
    )
    .await;
    drop(sse);

    run_acp_roundtrip_on_daemon(socket, agent_dir, work_dir, acp_script).await;

    let final_sessions: Value = http
        .get(format!("{base}/session"))
        .basic_auth("user", Some("p05-exit-secret"))
        .send()
        .await
        .expect("list sessions after ACP disconnect")
        .json()
        .await
        .expect("sessions json");
    let rows = final_sessions.as_array().expect("sessions array");
    assert!(rows.iter().any(|row| row["title"] == "P05 Unified"));
    assert!(rows.iter().any(|row| row["title"] == "P05 Forked"));

    handle.shutdown().await;
}

#[test]
fn p05_exit_standalone_run_and_cli_surface_contract() {
    let dir = tempfile::TempDir::new().expect("temp dir");
    let agent_dir = dir.path().join(".resec");
    let work_dir = dir.path().join("work");
    let session_dir = dir.path().join("sessions");
    std::fs::create_dir_all(&agent_dir).expect("agent dir");
    std::fs::create_dir_all(&work_dir).expect("work dir");
    std::fs::create_dir_all(&session_dir).expect("session dir");

    for (args, needle) in [
        (["serve", "--help"].as_slice(), "--port"),
        (["acp", "--help"].as_slice(), "--daemon-socket"),
        (["run", "--help"].as_slice(), "--attach"),
    ] {
        let out = base_cli_command(&agent_dir, &work_dir)
            .args(args)
            .output()
            .expect("run help");
        assert!(out.status.success(), "{args:?} help failed");
        assert!(String::from_utf8_lossy(&out.stdout).contains(needle));
    }

    let first = base_cli_command(&agent_dir, &work_dir)
        .env(
            "RESEC_FAUX_SCRIPT",
            json!({ "responses": ["STANDALONE-1"] }).to_string(),
        )
        .args(["run", "--session-dir"])
        .arg(&session_dir)
        .args(["--title", "Standalone Exit", "--format", "json", "hello"])
        .output()
        .expect("standalone run");
    assert!(first.status.success());
    assert!(String::from_utf8_lossy(&first.stdout).contains("STANDALONE-1"));

    let mut piped = base_cli_command(&agent_dir, &work_dir)
        .env(
            "RESEC_FAUX_SCRIPT",
            json!({ "responses": ["STANDALONE-2"] }).to_string(),
        )
        .args(["run", "--session-dir"])
        .arg(&session_dir)
        .args(["--continue", "--fork"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn piped continue+fork");
    piped
        .stdin
        .take()
        .expect("piped stdin")
        .write_all(b"piped follow-up")
        .expect("write piped stdin");
    let piped_out = piped.wait_with_output().expect("wait piped output");
    assert!(
        piped_out.status.success(),
        "piped continue+fork failed: {}",
        String::from_utf8_lossy(&piped_out.stderr)
    );
    assert!(String::from_utf8_lossy(&piped_out.stdout).contains("STANDALONE-2"));

    let jsonl_files: Vec<PathBuf> = std::fs::read_dir(&session_dir)
        .expect("read sessions dir")
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("jsonl"))
        .collect();
    assert_eq!(jsonl_files.len(), 2, "expected 2 files: {jsonl_files:?}");
    assert!(
        jsonl_files.iter().any(|path| {
            std::fs::read_to_string(path).is_ok_and(|body| body.contains("parentSession"))
        }),
        "expected parentSession in forked session file"
    );

    let explore = base_cli_command(&agent_dir, &work_dir)
        .env(
            "RESEC_FAUX_SCRIPT",
            json!({ "responses": [{ "systemPrompt": true }] }).to_string(),
        )
        .args(["run", "--no-session", "--agent", "explore", "scan"])
        .output()
        .expect("explore run");
    assert!(explore.status.success());
    assert!(String::from_utf8_lossy(&explore.stdout).contains("file search specialist"));
}
