#![forbid(unsafe_code)]
#![allow(clippy::large_futures)]

use std::collections::{HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use resec_core::platform::process::{kill_pid, kill_process_group_or_pid, Signal};
use resec_daemon::descriptor::{descriptor_dir, load_descriptors};
use resec_daemon::lease::is_process_alive;
use resec_daemon::socket::can_connect;
use resec_daemon::worker::WORKER_SUPERVISOR_LOST_EXIT_MS_ENV;
use resec_types::daemon::DaemonWorkerDescriptor;
use resec_types::platform::transport::{connect_transport, AsyncReadHalf, AsyncWriteHalf};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

const IO_TIMEOUT: Duration = Duration::from_secs(20);
const READY_TIMEOUT: Duration = Duration::from_secs(15);

struct SupervisorGuard {
    child: Option<Child>,
    socket: PathBuf,
    agent_dir: PathBuf,
    cleanup_workers: bool,
}

impl SupervisorGuard {
    fn spawn(socket: &Path, agent_dir: &Path) -> Self {
        let mut command = Command::new(env!("CARGO_BIN_EXE_resec-daemon"));
        command
            .arg("supervisor")
            .arg("--socket")
            .arg(socket)
            .arg("--agent-dir")
            .arg(agent_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .env(WORKER_SUPERVISOR_LOST_EXIT_MS_ENV, "15000");
        let child = command.spawn().expect("spawn resec-daemon supervisor");
        Self {
            child: Some(child),
            socket: socket.to_path_buf(),
            agent_dir: agent_dir.to_path_buf(),
            cleanup_workers: true,
        }
    }

    async fn wait_ready(&mut self) {
        let deadline = Instant::now() + READY_TIMEOUT;
        loop {
            if let Some(child) = self.child.as_mut() {
                if let Some(status) = child.try_wait().expect("poll supervisor child") {
                    panic!("supervisor exited early before becoming ready: {status}");
                }
            }
            if can_connect(&self.socket, Duration::from_millis(200)).await {
                return;
            }
            assert!(
                Instant::now() < deadline,
                "supervisor at {} never accepted connections within {READY_TIMEOUT:?}",
                self.socket.display()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    fn kill_supervisor(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    fn disarm_worker_cleanup(&mut self) {
        self.cleanup_workers = false;
    }

    fn cleanup_all(&mut self) {
        self.kill_supervisor();
        if !self.cleanup_workers {
            return;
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

impl Drop for SupervisorGuard {
    fn drop(&mut self) {
        self.cleanup_all();
    }
}

struct DaemonClient {
    reader: BufReader<Box<dyn AsyncReadHalf>>,
    writer: Box<dyn AsyncWriteHalf>,
    buffered: VecDeque<Value>,
}

impl DaemonClient {
    async fn connect(socket: &Path) -> (Self, Value) {
        let stream = tokio::time::timeout(IO_TIMEOUT, connect_transport(socket))
            .await
            .expect("timed out connecting to supervisor")
            .expect("connect to supervisor transport");
        let (read_half, write_half) = stream.split();
        let mut client = Self {
            reader: BufReader::new(read_half),
            writer: write_half,
            buffered: VecDeque::new(),
        };
        let hello = client.read_raw_line().await;
        assert_eq!(hello["type"], "daemon_hello", "unexpected hello: {hello}");
        (client, hello)
    }

    async fn read_raw_line(&mut self) -> Value {
        let mut line = String::new();
        loop {
            line.clear();
            let read = tokio::time::timeout(IO_TIMEOUT, self.reader.read_line(&mut line))
                .await
                .expect("timed out reading supervisor line")
                .expect("read line from supervisor");
            assert!(read > 0, "supervisor closed transport unexpectedly");
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                return serde_json::from_str(trimmed)
                    .unwrap_or_else(|error| panic!("invalid JSON line '{trimmed}': {error}"));
            }
        }
    }

    async fn send_command(&mut self, id: &str, command: &Value) {
        let envelope = json!({
            "type": "command",
            "id": id,
            "protocol": { "name": "resec.daemon", "version": 7 },
            "command": command,
        });
        let mut encoded = serde_json::to_vec(&envelope).expect("encode command envelope");
        encoded.push(b'\n');
        tokio::time::timeout(IO_TIMEOUT, self.writer.write_all(&encoded))
            .await
            .expect("timed out writing command")
            .expect("write command");
        tokio::time::timeout(IO_TIMEOUT, self.writer.flush())
            .await
            .expect("timed out flushing command")
            .expect("flush command");
    }

    async fn read_response(&mut self, id: &str) -> Value {
        if let Some(pos) = self
            .buffered
            .iter()
            .position(|line| line.get("id").and_then(Value::as_str) == Some(id))
        {
            return self.buffered.remove(pos).expect("indexed response");
        }
        let deadline = Instant::now() + IO_TIMEOUT;
        loop {
            assert!(Instant::now() < deadline, "no response for command {id}");
            let line = self.read_raw_line().await;
            if line.get("id").and_then(Value::as_str) == Some(id) {
                return line;
            }
            self.buffered.push_back(line);
        }
    }

    async fn next_session_event_matching<F>(&mut self, timeout: Duration, mut predicate: F) -> Value
    where
        F: FnMut(&Value) -> bool,
    {
        if let Some(pos) = self
            .buffered
            .iter()
            .position(|line| line["type"] == "session_event" && predicate(line))
        {
            return self.buffered.remove(pos).expect("indexed session_event");
        }
        let deadline = Instant::now() + timeout;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            assert!(
                !remaining.is_zero(),
                "timed out waiting for matching session_event"
            );
            let line = tokio::time::timeout(remaining, self.read_raw_line())
                .await
                .expect("timed out awaiting matching session_event");
            if line["type"] == "session_event" && predicate(&line) {
                return line;
            }
            self.buffered.push_back(line);
        }
    }
}

fn write_script(path: &Path, responses: &Value) {
    let payload = json!({ "responses": responses });
    std::fs::write(path, payload.to_string()).expect("write scripted responses");
}

fn descriptor_for_session(
    agent_dir: &Path,
    socket: &Path,
    session_id: &str,
) -> Option<DaemonWorkerDescriptor> {
    let dir = descriptor_dir(agent_dir, socket);
    load_descriptors(&dir, socket)
        .into_iter()
        .map(|(_, descriptor)| descriptor)
        .find(|descriptor| {
            descriptor.worker_id == session_id
                || descriptor.root_session_id.as_deref() == Some(session_id)
                || descriptor.root_active_session_id == session_id
        })
}

async fn create_scripted_session(
    client: &mut DaemonClient,
    cmd_id: &str,
    cwd: &Path,
    sessions_dir: &Path,
    script_path: &Path,
) -> String {
    client
        .send_command(
            cmd_id,
            &json!({
                "type": "create",
                "config": {
                    "cwd": cwd.to_string_lossy(),
                    "sessionDir": sessions_dir.to_string_lossy(),
                    "script": script_path.to_string_lossy(),
                },
            }),
        )
        .await;
    let created = client.read_response(cmd_id).await;
    assert_eq!(created["success"], true, "create failed: {created}");
    created["data"]["id"]
        .as_str()
        .or_else(|| created["data"]["sessionId"].as_str())
        .expect("session id in create response")
        .to_string()
}

async fn attach_session(client: &mut DaemonClient, cmd_id: &str, session_id: &str) {
    client
        .send_command(
            cmd_id,
            &json!({ "type": "attach", "activeSessionId": session_id }),
        )
        .await;
    let attached = client.read_response(cmd_id).await;
    assert_eq!(attached["success"], true, "attach failed: {attached}");
}

async fn get_last_assistant_text(
    client: &mut DaemonClient,
    cmd_id: &str,
    session_id: &str,
) -> String {
    client
        .send_command(
            cmd_id,
            &json!({
                "type": "get_last_assistant_text",
                "activeSessionId": session_id,
            }),
        )
        .await;
    let reply = client.read_response(cmd_id).await;
    assert_eq!(
        reply["success"], true,
        "get_last_assistant_text failed: {reply}"
    );
    reply["data"]["text"]
        .as_str()
        .expect("assistant text string")
        .to_string()
}

async fn run_prompt_and_collect_assistant_text(
    client: &mut DaemonClient,
    prompt_id: &str,
    text_id: &str,
    session_id: &str,
    message: &str,
) -> String {
    client
        .send_command(
            prompt_id,
            &json!({
                "type": "prompt_and_wait",
                "activeSessionId": session_id,
                "message": message,
            }),
        )
        .await;
    let done = client.read_response(prompt_id).await;
    assert_eq!(done["success"], true, "prompt_and_wait failed: {done}");
    let streamed_end = client
        .next_session_event_matching(Duration::from_secs(5), |line| {
            line["activeSessionId"].as_str() == Some(session_id)
                && line["event"]["type"].as_str() == Some("message_end")
                && line["event"]["message"]["role"].as_str() == Some("assistant")
        })
        .await;
    let streamed_text = streamed_end["event"]["message"]["content"]
        .as_str()
        .expect("streamed assistant message_end content")
        .to_string();
    let stored_text = get_last_assistant_text(client, text_id, session_id).await;
    assert_eq!(
        streamed_text, stored_text,
        "streamed assistant message_end must match stored last assistant text"
    );
    stored_text
}

async fn wait_pid_dead(pid: u32, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        if !matches!(is_process_alive(pid), Ok(true)) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "worker pid {pid} stayed alive past {timeout:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn worker_per_session_isolation_and_streaming_turn() {
    let dir = tempfile::TempDir::new().expect("temp dir");
    let socket = dir.path().join("daemon-isolation.sock");
    let agent_dir = dir.path().join("agent");
    let sessions_dir = agent_dir.join("sessions");
    std::fs::create_dir_all(&sessions_dir).expect("sessions dir");

    let script_alpha = dir.path().join("alpha.json");
    let script_beta = dir.path().join("beta.json");
    write_script(&script_alpha, &json!([{ "text": "alpha-1" }]));
    write_script(
        &script_beta,
        &json!([{ "text": "beta-1" }, { "text": "beta-2" }]),
    );

    let mut sup = SupervisorGuard::spawn(&socket, &agent_dir);
    sup.wait_ready().await;
    let (mut client, hello) = DaemonClient::connect(&socket).await;
    assert_eq!(
        hello["protocol"],
        json!({ "name": "resec.daemon", "version": 7 })
    );
    let start_id = hello["supervisorProcessStartId"]
        .as_str()
        .unwrap_or_default();
    #[cfg(windows)]
    assert!(
        start_id.starts_with("win:"),
        "expected win: start id, got {start_id}"
    );
    #[cfg(unix)]
    assert!(
        start_id.starts_with("proc:") || start_id.starts_with("ps:"),
        "expected proc:/ps: start id, got {start_id}"
    );

    let s1 =
        create_scripted_session(&mut client, "c1", dir.path(), &sessions_dir, &script_alpha).await;
    let s2 =
        create_scripted_session(&mut client, "c2", dir.path(), &sessions_dir, &script_beta).await;

    let desc1 = descriptor_for_session(&agent_dir, &socket, &s1).expect("descriptor s1");
    let desc2 = descriptor_for_session(&agent_dir, &socket, &s2).expect("descriptor s2");
    let pid1 = u32::try_from(desc1.pid).expect("pid1 fits u32");
    let pid2 = u32::try_from(desc2.pid).expect("pid2 fits u32");
    assert_ne!(pid1, 0);
    assert_ne!(pid2, 0);
    assert_ne!(pid1, pid2, "each session must run in its own worker");
    assert!(matches!(is_process_alive(pid1), Ok(true)));
    assert!(matches!(is_process_alive(pid2), Ok(true)));

    attach_session(&mut client, "a1", &s1).await;
    attach_session(&mut client, "a2", &s2).await;

    let alpha_reply =
        run_prompt_and_collect_assistant_text(&mut client, "p1", "g1", &s1, "turn 1").await;
    assert_eq!(alpha_reply, "alpha-1");
    let beta_reply_1 =
        run_prompt_and_collect_assistant_text(&mut client, "p2", "g2", &s2, "turn 1").await;
    assert_eq!(beta_reply_1, "beta-1");

    client
        .send_command("k1", &json!({ "type": "kill", "activeSessionId": s1 }))
        .await;
    let killed = client.read_response("k1").await;
    assert_eq!(killed["success"], true, "kill failed: {killed}");
    wait_pid_dead(pid1, Duration::from_secs(10)).await;

    client.send_command("l1", &json!({ "type": "list" })).await;
    let listed = client.read_response("l1").await;
    assert_eq!(listed["success"], true, "list failed: {listed}");
    let sessions = listed["data"]["sessions"]
        .as_array()
        .expect("sessions array");
    assert_eq!(sessions.len(), 1, "expected only s2 in list: {listed}");
    assert_eq!(sessions[0]["id"], s2);

    let beta_reply_2 =
        run_prompt_and_collect_assistant_text(&mut client, "p3", "g3", &s2, "turn 2").await;
    assert_eq!(beta_reply_2, "beta-2");
}

#[tokio::test]
async fn worker_crash_relaunch_recovers_session_and_history() {
    let dir = tempfile::TempDir::new().expect("temp dir");
    let socket = dir.path().join("daemon-crash.sock");
    let agent_dir = dir.path().join("agent");
    let sessions_dir = agent_dir.join("sessions");
    std::fs::create_dir_all(&sessions_dir).expect("sessions dir");

    let script_path = dir.path().join("crash-script.json");
    write_script(
        &script_path,
        &json!([{ "text": "before crash" }, { "text": "after crash" }]),
    );

    let mut sup = SupervisorGuard::spawn(&socket, &agent_dir);
    sup.wait_ready().await;
    let (mut client, _) = DaemonClient::connect(&socket).await;

    let session_id =
        create_scripted_session(&mut client, "c1", dir.path(), &sessions_dir, &script_path).await;
    attach_session(&mut client, "a1", &session_id).await;

    let first =
        run_prompt_and_collect_assistant_text(&mut client, "p1", "g1", &session_id, "first").await;
    assert_eq!(first, "before crash");

    let before_desc =
        descriptor_for_session(&agent_dir, &socket, &session_id).expect("descriptor before crash");
    let pid_1 = u32::try_from(before_desc.pid).expect("pid_1 fits u32");
    assert!(pid_1 != 0 && before_desc.session_file.is_some());

    let pid_1_i32 = i32::try_from(pid_1).expect("pid_1 fits i32");
    assert!(
        kill_pid(pid_1_i32, Signal::Kill),
        "hard-kill worker {pid_1}"
    );
    wait_pid_dead(pid_1, Duration::from_secs(5)).await;

    let deadline = Instant::now() + READY_TIMEOUT;
    let pid_2 = loop {
        if let Some(desc) = descriptor_for_session(&agent_dir, &socket, &session_id) {
            if let Ok(candidate) = u32::try_from(desc.pid) {
                if candidate != 0
                    && candidate != pid_1
                    && matches!(is_process_alive(candidate), Ok(true))
                {
                    break candidate;
                }
            }
        }
        assert!(
            Instant::now() < deadline,
            "supervisor never relaunched crashed worker for {session_id}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_ne!(pid_2, pid_1);

    let attach_deadline = Instant::now() + Duration::from_secs(10);
    let mut attempt = 0u32;
    loop {
        attempt += 1;
        let cmd_id = format!("reattach-{attempt}");
        client
            .send_command(
                &cmd_id,
                &json!({ "type": "attach", "activeSessionId": session_id }),
            )
            .await;
        let reply = client.read_response(&cmd_id).await;
        if reply["success"] == true {
            break;
        }
        assert!(
            Instant::now() < attach_deadline,
            "reattach after crash failed past deadline: {reply}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let survived_history = get_last_assistant_text(&mut client, "g2", &session_id).await;
    assert_eq!(
        survived_history, "before crash",
        "turn 1 history must survive worker crash and relaunch"
    );

    let second =
        run_prompt_and_collect_assistant_text(&mut client, "p2", "g3", &session_id, "second").await;
    assert_eq!(second, "after crash");
}

fn session_pid(agent_dir: &Path, socket: &Path, session_id: &str) -> u32 {
    let pid = descriptor_for_session(agent_dir, socket, session_id)
        .unwrap_or_else(|| panic!("missing descriptor for {session_id}"))
        .pid;
    let pid = u32::try_from(pid).expect("descriptor pid fits u32");
    assert_ne!(pid, 0, "worker pid must be non-zero for {session_id}");
    pid
}

async fn wait_message_starts(client: &mut DaemonClient, count: usize) {
    let mut started_sessions = HashSet::new();
    while started_sessions.len() < count {
        let line = client
            .next_session_event_matching(Duration::from_secs(10), |line| {
                line["event"]["type"].as_str() == Some("message_start")
            })
            .await;
        if let Some(id) = line["activeSessionId"].as_str() {
            started_sessions.insert(id.to_string());
        } else {
            started_sessions.insert(format!("unnamed-{}", started_sessions.len()));
        }
    }
}

async fn wait_sessions_listed(client: &mut DaemonClient, expected: &[&str]) {
    let deadline = Instant::now() + READY_TIMEOUT;
    let mut attempt = 0u32;
    loop {
        attempt += 1;
        let cmd_id = format!("list-{attempt}");
        client
            .send_command(&cmd_id, &json!({ "type": "list" }))
            .await;
        let list = client.read_response(&cmd_id).await;
        if list["success"] == true {
            let ids: HashSet<String> = list["data"]["sessions"]
                .as_array()
                .map(|rows| {
                    rows.iter()
                        .filter_map(|row| row["id"].as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            if expected.iter().all(|id| ids.contains(*id)) {
                return;
            }
        }
        assert!(
            Instant::now() < deadline,
            "adopted workers {expected:?} did not re-appear in list within {READY_TIMEOUT:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test]
async fn supervisor_kill_restart_adopts_live_workers_and_resumes_turns() {
    let dir = tempfile::TempDir::new().expect("temp dir");
    let socket = dir.path().join("daemon-restart.sock");
    let agent_dir = dir.path().join("agent");
    let sessions_dir = agent_dir.join("sessions");
    std::fs::create_dir_all(&sessions_dir).expect("sessions dir");

    let script_0 = dir.path().join("restart-0.json");
    let script_1 = dir.path().join("restart-1.json");
    write_script(
        &script_0,
        &json!([{ "text": "turn-1-0", "delayMs": 800 }, { "text": "turn-2-0" }]),
    );
    write_script(
        &script_1,
        &json!([{ "text": "turn-1-1", "delayMs": 800 }, { "text": "turn-2-1" }]),
    );

    let mut sup1 = SupervisorGuard::spawn(&socket, &agent_dir);
    sup1.wait_ready().await;
    let (mut client1, _) = DaemonClient::connect(&socket).await;

    let s0 =
        create_scripted_session(&mut client1, "c0", dir.path(), &sessions_dir, &script_0).await;
    let s1 =
        create_scripted_session(&mut client1, "c1", dir.path(), &sessions_dir, &script_1).await;
    attach_session(&mut client1, "a0", &s0).await;
    attach_session(&mut client1, "a1", &s1).await;

    for (cmd_id, sid, msg) in [("p0", &s0, "go 0"), ("p1", &s1, "go 1")] {
        client1
            .send_command(
                cmd_id,
                &json!({ "type": "prompt", "activeSessionId": sid, "message": msg }),
            )
            .await;
        assert_eq!(client1.read_response(cmd_id).await["success"], true);
    }
    wait_message_starts(&mut client1, 2).await;

    let pid_0 = session_pid(&agent_dir, &socket, &s0);
    let pid_1 = session_pid(&agent_dir, &socket, &s1);
    sup1.kill_supervisor();
    drop(client1);

    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert!(matches!(is_process_alive(pid_0), Ok(true)));
    assert!(matches!(is_process_alive(pid_1), Ok(true)));

    let mut sup2 = SupervisorGuard::spawn(&socket, &agent_dir);
    sup1.disarm_worker_cleanup();
    sup2.wait_ready().await;
    let (mut client2, _) = DaemonClient::connect(&socket).await;
    wait_sessions_listed(&mut client2, &[&s0, &s1]).await;

    assert_eq!(session_pid(&agent_dir, &socket, &s0), pid_0);
    assert_eq!(session_pid(&agent_dir, &socket, &s1), pid_1);

    attach_session(&mut client2, "att0", &s0).await;
    assert_eq!(
        get_last_assistant_text(&mut client2, "g0", &s0).await,
        "turn-1-0"
    );
    let after_turn_2 =
        run_prompt_and_collect_assistant_text(&mut client2, "p2", "g2", &s0, "resume").await;
    assert_eq!(after_turn_2, "turn-2-0");

    for (cmd_id, sid, pid) in [("k0", &s0, pid_0), ("k1", &s1, pid_1)] {
        client2
            .send_command(cmd_id, &json!({ "type": "kill", "activeSessionId": sid }))
            .await;
        let stop = client2.read_response(cmd_id).await;
        assert_eq!(stop["success"], true, "kill {sid} failed: {stop}");
        wait_pid_dead(pid, Duration::from_secs(10)).await;
    }
}
