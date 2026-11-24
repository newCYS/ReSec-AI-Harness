#![forbid(unsafe_code)]
#![allow(clippy::large_futures)]

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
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
use resec_server::{start_server, ServerConfig};
use serde_json::{json, Value};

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
        let child = command.spawn().expect("spawn resec --mode daemon");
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
            .expect("SSE chunk timeout")
            .expect("SSE chunk error");
        let Some(bytes) = chunk else {
            break;
        };
        buf.push_str(&String::from_utf8_lossy(&bytes));
        while let Some(pos) = buf.find("\n\n") {
            let raw = buf[..pos].to_string();
            buf.drain(..pos + 2);
            for line in raw.lines() {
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

async fn verify_sync_session_lifecycle(
    client: &reqwest::Client,
    base: &str,
    script_path: &Path,
) -> String {
    let health: Value = client
        .get(format!("{base}/global/health"))
        .send()
        .await
        .expect("health")
        .json()
        .await
        .expect("health json");
    assert_eq!(health["healthy"], true);
    assert_eq!(health["daemonConnected"], true);

    let created: Value = client
        .post(format!("{base}/session"))
        .json(&json!({ "script": script_path.to_string_lossy() }))
        .send()
        .await
        .expect("create")
        .json()
        .await
        .expect("create json");
    let sid = created["id"].as_str().expect("session id").to_string();

    let turn1: Value = client
        .post(format!("{base}/session/{sid}/message"))
        .json(&json!({ "parts": [{ "type": "text", "text": "turn 1" }] }))
        .send()
        .await
        .expect("turn 1")
        .json()
        .await
        .expect("turn 1 json");
    assert_eq!(turn1["parts"][0]["text"], "hello http");

    let msgs: Value = client
        .get(format!("{base}/session/{sid}/message"))
        .send()
        .await
        .expect("get messages")
        .json()
        .await
        .expect("messages json");
    assert!(msgs.as_array().is_some_and(|rows| rows.len() >= 2));

    let renamed: Value = client
        .patch(format!("{base}/session/{sid}"))
        .json(&json!({ "title": "renamed-http" }))
        .send()
        .await
        .expect("rename")
        .json()
        .await
        .expect("rename json");
    assert_eq!(renamed["title"], "renamed-http");
    sid
}

async fn verify_async_sse_and_abort(
    client: &reqwest::Client,
    base: &str,
    sid: &str,
    expected_dir: &str,
) {
    let mut sse = client
        .get(format!("{base}/event"))
        .send()
        .await
        .expect("connect /event");
    let mut global_sse = client
        .get(format!("{base}/global/event"))
        .send()
        .await
        .expect("connect /global/event");
    let mut sse_buf = String::new();
    let mut sse_seen = Vec::new();
    let mut global_buf = String::new();
    let mut global_seen = Vec::new();

    read_sse_until(
        &mut sse,
        &mut sse_buf,
        &mut sse_seen,
        Duration::from_secs(5),
        |ev| ev.iter().any(|e| e["type"] == "server.connected"),
    )
    .await;
    read_sse_until(
        &mut global_sse,
        &mut global_buf,
        &mut global_seen,
        Duration::from_secs(5),
        |ev| {
            ev.iter()
                .any(|e| e["payload"]["type"] == "server.connected")
        },
    )
    .await;

    let async_status = client
        .post(format!("{base}/session/{sid}/prompt_async"))
        .json(&json!({ "parts": [{ "type": "text", "text": "turn 2" }] }))
        .send()
        .await
        .expect("prompt_async");
    assert_eq!(async_status.status(), 204);

    read_sse_until(
        &mut sse,
        &mut sse_buf,
        &mut sse_seen,
        Duration::from_secs(10),
        |ev| {
            let saw_busy = ev.iter().any(|e| {
                e["type"] == "session.status" && e["properties"]["status"]["type"] == "busy"
            });
            let saw_text = ev.iter().any(|e| {
                e["type"] == "message.part.updated"
                    && e["properties"]["part"]["text"] == "streamed reply"
            });
            let saw_idle = ev.iter().any(|e| e["type"] == "session.idle");
            saw_busy && saw_text && saw_idle
        },
    )
    .await;
    read_sse_until(
        &mut global_sse,
        &mut global_buf,
        &mut global_seen,
        Duration::from_secs(5),
        |ev| {
            ev.iter()
                .any(|e| e["directory"] == expected_dir && e["payload"]["type"] == "session.idle")
        },
    )
    .await;

    verify_slow_turn_abort(client, base, sid, &mut sse, &mut sse_buf, &mut sse_seen).await;
}

async fn verify_slow_turn_abort(
    client: &reqwest::Client,
    base: &str,
    sid: &str,
    sse: &mut reqwest::Response,
    sse_buf: &mut String,
    sse_seen: &mut Vec<Value>,
) {
    let idle_before = sse_seen
        .iter()
        .filter(|e| e["type"] == "session.idle")
        .count();
    let slow_status = client
        .post(format!("{base}/session/{sid}/prompt_async"))
        .json(&json!({ "parts": [{ "type": "text", "text": "turn 3" }] }))
        .send()
        .await
        .expect("slow prompt_async");
    assert_eq!(slow_status.status(), 204);

    let busy_before = sse_seen
        .iter()
        .filter(|e| e["type"] == "session.status" && e["properties"]["status"]["type"] == "busy")
        .count();
    read_sse_until(sse, sse_buf, sse_seen, Duration::from_secs(5), |ev| {
        ev.iter()
            .filter(|e| {
                e["type"] == "session.status" && e["properties"]["status"]["type"] == "busy"
            })
            .count()
            > busy_before
    })
    .await;

    let abort_resp = client
        .post(format!("{base}/session/{sid}/abort"))
        .send()
        .await
        .expect("abort");
    assert_eq!(abort_resp.status(), 200);
    assert_eq!(
        abort_resp.json::<Value>().await.expect("abort json"),
        json!(true)
    );

    read_sse_until(sse, sse_buf, sse_seen, Duration::from_secs(5), |ev| {
        ev.iter().filter(|e| e["type"] == "session.idle").count() > idle_before
    })
    .await;
}

#[tokio::test]
async fn real_daemon_http_session_lifecycle_message_and_sse_abort() {
    let dir = tempfile::TempDir::new().expect("temp dir");
    let socket = dir.path().join("daemon.sock");
    let agent_dir = dir.path().join("agent");
    let sessions_dir = agent_dir.join("sessions");
    std::fs::create_dir_all(&sessions_dir).expect("sessions dir");

    let script_path = dir.path().join("http-script.json");
    std::fs::write(
        &script_path,
        json!({
            "responses": [
                { "text": "hello http" },
                { "text": "streamed reply", "delayMs": 150 },
                { "text": "slow abort", "delayMs": 15000 }
            ]
        })
        .to_string(),
    )
    .expect("write script");

    let mut daemon = DaemonGuard::spawn(&socket, &agent_dir);
    daemon.wait_ready().await;

    let cfg = ServerConfig::new(dir.path().to_path_buf(), agent_dir, socket).with_port(0);
    let handle = start_server(cfg).await.expect("start http server");
    let base = handle.base_url();
    let client = reqwest::Client::new();

    let sid = verify_sync_session_lifecycle(&client, &base, &script_path).await;
    verify_async_sse_and_abort(&client, &base, &sid, &dir.path().to_string_lossy()).await;

    let del = client
        .delete(format!("{base}/session/{sid}"))
        .send()
        .await
        .expect("delete");
    assert_eq!(del.status(), 200);
    assert_eq!(del.json::<Value>().await.expect("del json"), json!(true));

    let list: Value = client
        .get(format!("{base}/session"))
        .send()
        .await
        .expect("list after delete")
        .json()
        .await
        .expect("list json");
    assert_eq!(list, json!([]));

    handle.shutdown().await;
}

#[test]
fn serve_command_help_and_invalid_args() {
    let help = Command::new(env!("CARGO_BIN_EXE_resec"))
        .args(["serve", "--help"])
        .output()
        .expect("run resec serve --help");
    assert!(help.status.success(), "help failed: {help:?}");
    let stdout = String::from_utf8_lossy(&help.stdout);
    assert!(stdout.contains("resec serve"), "unexpected help: {stdout}");

    let bad = Command::new(env!("CARGO_BIN_EXE_resec"))
        .args(["serve", "--port", "bogus"])
        .output()
        .expect("run resec serve --port bogus");
    assert!(!bad.status.success(), "invalid port unexpectedly succeeded");
}
