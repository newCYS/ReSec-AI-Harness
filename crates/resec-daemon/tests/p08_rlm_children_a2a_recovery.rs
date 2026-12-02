//! P08-U04 integration tests (cross-platform): supervised RLM child spawn/collect
//! with persistent `RlmSpawnLedger`, mid-flight `agent_message` steer + nuclear-family
//! ACL enforcement, and live Python kernel force-kill revival with
//! `RESEC-KERNEL-SNAPSHOT-V2` + ledger continuity (Exit Gate #2).
#![forbid(unsafe_code)]
#![allow(clippy::large_futures)]

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use resec_core::kernel::bootstrap::build_rlm_bootstrap_code;
use resec_core::kernel::manager::{KernelStartOptions, ReplKernelManager};
use resec_core::kernel::shared::{
    ExecuteOptions, ExecuteStatus, HostRequestHandlers, HostRequestPayload, KernelManagerOptions,
    KernelShutdownOptions, KernelSnapshotConfig,
};
use resec_core::kernel::state_snapshot::{manifest_path_in, snapshot_path_in};
use resec_core::platform::process::{kill_pid, kill_process_group_or_pid, Signal};
use resec_core::session::manager::SessionManager;
use resec_core::session_engine::agent_messaging::register_agent_message_host_handlers;
use resec_core::session_engine::rlm_host::{RlmSpawnRequest, RlmSubagentEntry, RlmSubagentHost};
use resec_core::session_engine::runtime_wiring::{wire_session_runtime, RlmWiring};
use resec_daemon::agent_messaging::LinkAgentMessageController;
use resec_daemon::descriptor::{descriptor_dir, load_descriptors};
use resec_daemon::lease::is_process_alive;
use resec_daemon::model_allowlist::ModelRefusalTelemetry;
use resec_daemon::rlm_children::{ParentIdentity, SupervisorChildSessions};
use resec_daemon::rlm_ledger::{rlm_ledger_path, RlmSpawnLedger};
use resec_daemon::socket::can_connect;
use resec_daemon::supervisor_link::SupervisorLink;
use resec_daemon::worker::WORKER_SUPERVISOR_LOST_EXIT_MS_ENV;
use resec_types::platform::transport::{connect_transport, AsyncReadHalf, AsyncWriteHalf};
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

const IO_TIMEOUT: Duration = Duration::from_secs(20);
const READY_TIMEOUT: Duration = Duration::from_secs(15);

struct SupervisorGuard {
    child: Option<Child>,
    socket: PathBuf,
    agent_dir: PathBuf,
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
        }
    }

    async fn wait_ready(&mut self) {
        let deadline = Instant::now() + READY_TIMEOUT;
        while Instant::now() < deadline {
            if let Some(child) = self.child.as_mut() {
                if let Some(status) = child.try_wait().expect("poll supervisor child") {
                    panic!("supervisor exited early: {status}");
                }
            }
            if can_connect(&self.socket, Duration::from_millis(200)).await {
                return;
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        panic!("supervisor socket {} never came up", self.socket.display());
    }

    fn kill_supervisor(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for SupervisorGuard {
    fn drop(&mut self) {
        self.kill_supervisor();
        let dir = descriptor_dir(&self.agent_dir, &self.socket);
        let descriptors = load_descriptors(&dir, &self.socket);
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
            }
        }
    }
}

struct DaemonClient {
    reader: BufReader<Box<dyn AsyncReadHalf>>,
    writer: Box<dyn AsyncWriteHalf>,
    buffered: VecDeque<Value>,
}

impl DaemonClient {
    async fn connect(socket: &Path) -> Self {
        let stream = tokio::time::timeout(IO_TIMEOUT, connect_transport(socket))
            .await
            .expect("connect timeout")
            .expect("connect transport");
        let (read_half, write_half) = stream.split();
        let mut client = Self {
            reader: BufReader::new(read_half),
            writer: write_half,
            buffered: VecDeque::new(),
        };
        let hello = client.read_raw_line().await;
        assert_eq!(hello["type"], "daemon_hello", "unexpected hello: {hello}");
        client
    }

    async fn read_raw_line(&mut self) -> Value {
        let mut line = String::new();
        loop {
            line.clear();
            let read = tokio::time::timeout(IO_TIMEOUT, self.reader.read_line(&mut line))
                .await
                .expect("read timeout")
                .expect("read line");
            assert!(read > 0, "supervisor closed connection");
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                return serde_json::from_str(trimmed).expect("valid JSON line");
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
        let mut encoded = serde_json::to_vec(&envelope).expect("encode command");
        encoded.push(b'\n');
        self.writer.write_all(&encoded).await.expect("write cmd");
        self.writer.flush().await.expect("flush cmd");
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
        while Instant::now() < deadline {
            let line = self.read_raw_line().await;
            if line.get("id").and_then(Value::as_str) == Some(id) {
                return line;
            }
            self.buffered.push_back(line);
        }
        panic!("no response for command {id}");
    }

    async fn create_session(
        &mut self,
        cmd_id: &str,
        name: &str,
        cwd: &Path,
        sessions_dir: &Path,
        script_path: &Path,
    ) -> CreatedSession {
        let command = json!({
            "type": "create",
            "name": name,
            "config": {
                "cwd": cwd.to_string_lossy(),
                "sessionDir": sessions_dir.to_string_lossy(),
                "script": script_path.to_string_lossy(),
            },
        });
        self.send_command(cmd_id, &command).await;
        let reply = self.read_response(cmd_id).await;
        assert_eq!(reply["success"], true, "create {name} failed: {reply}");
        let data = &reply["data"];
        CreatedSession {
            active_id: data["activeSessionId"]
                .as_str()
                .or_else(|| data["id"].as_str())
                .expect("activeSessionId")
                .to_string(),
            session_id: data["sessionId"].as_str().expect("sessionId").to_string(),
            session_file: data["sessionFile"]
                .as_str()
                .expect("sessionFile")
                .to_string(),
        }
    }

    async fn list_sessions(&mut self, cmd_id: &str) -> Vec<Value> {
        self.send_command(cmd_id, &json!({ "type": "list" })).await;
        let reply = self.read_response(cmd_id).await;
        assert_eq!(reply["success"], true, "list failed: {reply}");
        reply["data"]["sessions"]
            .as_array()
            .cloned()
            .unwrap_or_default()
    }

    async fn get_messages(&mut self, cmd_id: &str, active_id: &str) -> String {
        self.send_command(
            cmd_id,
            &json!({ "type": "get_messages", "activeSessionId": active_id }),
        )
        .await;
        let reply = self.read_response(cmd_id).await;
        assert_eq!(reply["success"], true, "get_messages failed: {reply}");
        serde_json::to_string(&reply["data"]).expect("serialize messages")
    }
}

#[derive(Clone)]
struct CreatedSession {
    active_id: String,
    session_id: String,
    session_file: String,
}

fn write_script(dir: &Path, name: &str, responses: &Value) -> PathBuf {
    let path = dir.join(format!("{name}.json"));
    std::fs::write(&path, json!({ "responses": responses }).to_string()).expect("write script");
    path
}

fn build_children(
    socket: &Path,
    agent_dir: &Path,
    cwd: &Path,
    parent: &CreatedSession,
    child_script: &Path,
) -> Arc<SupervisorChildSessions> {
    let sessions = SupervisorChildSessions::new(
        Arc::new(SupervisorLink::new(socket.to_path_buf())),
        agent_dir.to_path_buf(),
        parent.active_id.clone(),
        Arc::new(ModelRefusalTelemetry::new(agent_dir.to_path_buf(), true)),
    );
    sessions.set_identity(ParentIdentity {
        rlm_depth: 0,
        rlm_max_depth: 2,
        model: Some("scripted/faux-1".to_string()),
        cwd: Some(cwd.to_string_lossy().to_string()),
        session_id: Some(parent.session_id.clone()),
        session_file: Some(parent.session_file.clone()),
        thinking: None,
        child_script: Some(child_script.to_string_lossy().to_string()),
    });
    Arc::new(sessions)
}

fn spawn_request(name: &str, prompt: &str) -> RlmSpawnRequest {
    RlmSpawnRequest {
        prompt: prompt.to_string(),
        name: Some(name.to_string()),
        model: None,
        thinking: None,
        cell_source_code: None,
        spawned_by_request_id: None,
        decision_child: false,
    }
}

fn worker_token_for(agent_dir: &Path, socket: &Path, active_id: &str) -> String {
    let dir = descriptor_dir(agent_dir, socket);
    load_descriptors(&dir, socket)
        .into_iter()
        .map(|(_, d)| d)
        .find(|d| d.worker_id == active_id || d.root_active_session_id == active_id)
        .map(|d| d.authentication_token)
        .expect("parent worker authentication token")
}

async fn wait_children_settled(
    children: &SupervisorChildSessions,
    expected_names: &[&str],
) -> Vec<RlmSubagentEntry> {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let roster = children.list_subagents().await.expect("list_subagents");
        let all_done = expected_names.iter().all(|name| {
            roster
                .iter()
                .any(|entry| entry.session_name == *name && entry.status == "completed")
        });
        if all_done {
            return roster;
        }
        assert!(
            Instant::now() < deadline,
            "children {expected_names:?} never settled: {roster:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn send_via_handler(handlers: &HostRequestHandlers, data: Value) -> anyhow::Result<Value> {
    let handler = handlers
        .get("agent_message.send")
        .expect("agent_message.send handler");
    handler(HostRequestPayload {
        data,
        cell_source_code: None,
    })
    .await
}

fn find_python_executable() -> PathBuf {
    if let Some(explicit) = std::env::var_os("RESEC_KERNEL_PYTHON") {
        let path = PathBuf::from(explicit);
        if path.exists() {
            return path;
        }
    }
    let home_venv = resec_types::platform::dirs::home_dir().map(|home| {
        if cfg!(windows) {
            home.join(".resec/kernel-venv/Scripts/python.exe")
        } else {
            home.join(".resec/kernel-venv/bin/python")
        }
    });
    if let Some(path) = home_venv.filter(|p| p.exists()) {
        return path;
    }
    for candidate in [
        r"C:\Program Files\Python310\python.exe",
        r"C:\msys64\ucrt64\bin\python3.exe",
        "python3",
        "python",
    ] {
        let path = Path::new(candidate);
        if path.is_absolute() && path.exists() {
            return path.to_path_buf();
        }
        if !path.is_absolute()
            && std::process::Command::new(candidate)
                .arg("--version")
                .output()
                .is_ok_and(|out| out.status.success())
        {
            return PathBuf::from(candidate);
        }
    }
    panic!("no Python >=3.10 interpreter found for P08-U04 kernel tests");
}

fn kernel_manager_options(
    cwd: &Path,
    snap_dir: &Path,
    python: PathBuf,
    host_handlers: HostRequestHandlers,
) -> KernelManagerOptions {
    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root");
    let runtime_src = workspace_root.join("resec-runtime").join("src");
    let mut env = HashMap::new();
    env.insert(
        "PYTHONPATH".to_string(),
        runtime_src.to_string_lossy().into_owned(),
    );
    KernelManagerOptions {
        python: Some(python),
        cwd: Some(cwd.to_path_buf()),
        env,
        session_id: Some("p08-u04-recovery".to_string()),
        host_handlers,
        python_skills: Vec::new(),
        snapshot: Some(KernelSnapshotConfig {
            path: snapshot_path_in(snap_dir),
            manifest_path: manifest_path_in(snap_dir),
            max_bytes: None,
            max_variable_bytes: None,
            debounce_ms: Some(10_000),
        }),
        bootstrap_code: Some(build_rlm_bootstrap_code(&[])),
        stderr_log_path: None,
        on_background_work_settled: None,
    }
}

#[tokio::test]
async fn parallel_three_rlm_children_spawn_and_collect_with_ledger_edges() {
    let dir = tempfile::TempDir::new().expect("temp dir");
    let socket = dir.path().join("daemon.sock");
    let agent_dir = dir.path().join("agent");
    let sessions_dir = agent_dir.join("sessions");
    std::fs::create_dir_all(&sessions_dir).expect("sessions dir");

    let mut guard = SupervisorGuard::spawn(&socket, &agent_dir);
    guard.wait_ready().await;
    let mut client = DaemonClient::connect(&socket).await;

    let parent_script = write_script(dir.path(), "parent", &json!([{ "text": "parent ok" }]));
    let child_script = write_script(
        dir.path(),
        "child",
        &json!([{ "text": "parallel worker done", "delayMs": 30 }]),
    );
    let parent = client
        .create_session("c-p", "parent", dir.path(), &sessions_dir, &parent_script)
        .await;
    let children = build_children(&socket, &agent_dir, dir.path(), &parent, &child_script);

    let (h1, h2, h3) = tokio::join!(
        children.spawn(spawn_request("worker-alpha", "shard 1")),
        children.spawn(spawn_request("worker-beta", "shard 2")),
        children.spawn(spawn_request("worker-gamma", "shard 3")),
    );
    let (h1, h2, h3) = (h1.expect("alpha"), h2.expect("beta"), h3.expect("gamma"));
    children.notify_turn_done();

    let expected = ["worker-alpha", "worker-beta", "worker-gamma"];
    let _roster = wait_children_settled(&children, &expected).await;
    let collected = children
        .collect(
            vec![
                "worker-alpha".to_string(),
                "worker-beta".to_string(),
                "worker-gamma".to_string(),
            ],
            5_000,
        )
        .await
        .expect("collect three");
    assert_eq!(collected.len(), 3);
    assert!(collected
        .iter()
        .all(|res| res.settled && res.answer_preview.as_deref() == Some("parallel worker done")));

    let sessions = client.list_sessions("l1").await;
    for name in expected {
        assert!(sessions.iter().any(|row| {
            row["sessionName"] == name && row["runtimeKind"] == "subagent" && row["rlmDepth"] == 1
        }));
    }

    let ledger = RlmSpawnLedger::new(&agent_dir, &sessions_dir, |_| {});
    assert!(rlm_ledger_path(&agent_dir, &sessions_dir).exists());
    let edges = ledger
        .live_edges_of_parent(Path::new(&parent.session_file))
        .expect("live ledger edges");
    assert_eq!(edges.len(), 3);
    let ids = [h1.rlm_child_id, h2.rlm_child_id, h3.rlm_child_id];
    for id in ids {
        assert!(edges.iter().any(|edge| edge.child_id == id));
    }
}

async fn assert_steered_reply(client: &mut DaemonClient, child_active_id: &str) {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let raw = client.get_messages("gm-a", child_active_id).await;
        if let Ok(parsed) = serde_json::from_str::<Value>(&raw) {
            if let Some(msgs) = parsed["messages"].as_array() {
                let steer_idx = msgs.iter().position(|row| {
                    row["customType"] == "agent_message"
                        && row["content"]
                            .as_str()
                            .is_some_and(|c| c.contains("priority steer: switch focus"))
                });
                let assistant_count = msgs.iter().filter(|r| r["role"] == "assistant").count();
                let last_assistant = msgs.iter().rposition(|row| row["role"] == "assistant");
                if let (Some(s), Some(a)) = (steer_idx, last_assistant) {
                    if a > s && assistant_count >= 2 {
                        return;
                    }
                }
            }
        }
        assert!(Instant::now() < deadline, "steered reply missing: {raw}");
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
}

fn build_handlers_for_parent(
    socket: &Path,
    agent_dir: &Path,
    parent: &CreatedSession,
    name: &str,
    children: &Arc<SupervisorChildSessions>,
) -> HostRequestHandlers {
    let mut handlers = HostRequestHandlers::new();
    let controller = Arc::new(LinkAgentMessageController::new(
        Arc::new(SupervisorLink::new(socket.to_path_buf())),
        parent.active_id.clone(),
        worker_token_for(agent_dir, socket, &parent.active_id),
        Arc::new(std::sync::Mutex::new(Some(json!({
            "activeSessionId": parent.active_id,
            "sessionId": parent.session_id,
            "sessionName": name,
            "runtimeKind": "top-level",
        })))),
        Some(Arc::clone(children)),
    ));
    register_agent_message_host_handlers(controller, &mut handlers);
    handlers
}

async fn assert_cross_family_acl_blocked(
    handlers: &HostRequestHandlers,
    client: &mut DaemonClient,
    foreign_active_id: &str,
) {
    let err_child = send_via_handler(
        handlers,
        json!({
            "message": "cross-family leak",
            "receiver_role": "child",
            "receiver_name": "foreign-child",
        }),
    )
    .await
    .expect_err("foreign child blocked from child role");
    assert!(err_child
        .to_string()
        .contains("No child matches \"foreign-child\""));

    let err_sibling = send_via_handler(
        handlers,
        json!({
            "message": "cross-family leak",
            "receiver_role": "sibling",
            "receiver_name": "foreign-child",
        }),
    )
    .await
    .expect_err("foreign child blocked from sibling role");
    assert!(err_sibling
        .to_string()
        .contains("No sibling matches \"foreign-child\""));

    let err_pos = send_via_handler(
        handlers,
        json!({
            "message": "bypass acl",
            "target": foreign_active_id,
        }),
    )
    .await
    .expect_err("positional active_session_id blocked");
    assert!(err_pos
        .to_string()
        .contains("positional agent_message.send targets are not supported"));

    let foreign_msgs = client.get_messages("gm-b", foreign_active_id).await;
    assert!(!foreign_msgs.contains("cross-family leak"));
}

#[tokio::test]
async fn mid_flight_a2a_steer_and_nuclear_family_acl_enforced() {
    let dir = tempfile::TempDir::new().expect("temp dir");
    let socket = dir.path().join("daemon.sock");
    let agent_dir = dir.path().join("agent");
    let sessions_dir = agent_dir.join("sessions");
    std::fs::create_dir_all(&sessions_dir).expect("sessions dir");

    let mut guard = SupervisorGuard::spawn(&socket, &agent_dir);
    guard.wait_ready().await;
    let mut client = DaemonClient::connect(&socket).await;

    let parent_script = write_script(dir.path(), "parent", &json!([{ "text": "parent ok" }]));
    let steerable_script = write_script(
        dir.path(),
        "steerable",
        &json!([{ "text": "phase turn done", "delayMs": 1200 }]),
    );
    let foreign_script = write_script(
        dir.path(),
        "foreign",
        &json!([{ "text": "foreign done", "delayMs": 20 }]),
    );

    let parent_a = client
        .create_session(
            "c-pa",
            "parent-a",
            dir.path(),
            &sessions_dir,
            &parent_script,
        )
        .await;
    let parent_b = client
        .create_session(
            "c-pb",
            "parent-b",
            dir.path(),
            &sessions_dir,
            &parent_script,
        )
        .await;
    let children_a = build_children(
        &socket,
        &agent_dir,
        dir.path(),
        &parent_a,
        &steerable_script,
    );
    let children_b = build_children(&socket, &agent_dir, dir.path(), &parent_b, &foreign_script);

    children_b
        .spawn(spawn_request("foreign-child", "run foreign"))
        .await
        .expect("spawn foreign");
    children_b.notify_turn_done();
    let foreign_roster = wait_children_settled(&children_b, &["foreign-child"]).await;
    let foreign_active_id = foreign_roster[0]
        .active_session_id
        .clone()
        .expect("foreign active id");
    let handlers_a =
        build_handlers_for_parent(&socket, &agent_dir, &parent_a, "parent-a", &children_a);

    children_a
        .spawn(spawn_request("steerable-child", "run phase 1"))
        .await
        .expect("spawn steerable");
    children_a.notify_turn_done();
    tokio::time::sleep(Duration::from_millis(80)).await;

    let steer_receipt = send_via_handler(
        &handlers_a,
        json!({
            "message": "priority steer: switch focus",
            "receiver_role": "child",
            "receiver_name": "steerable-child",
        }),
    )
    .await
    .expect("parent-a steer own child succeeds");
    let status = steer_receipt["deliveryStatus"].as_str().unwrap_or_default();
    assert!(
        status == "delivered" || status == "queued",
        "unexpected steer status: {steer_receipt}"
    );

    let steerable_roster = wait_children_settled(&children_a, &["steerable-child"]).await;
    let steerable_active_id = steerable_roster[0]
        .active_session_id
        .clone()
        .expect("steerable active id");
    assert_steered_reply(&mut client, &steerable_active_id).await;
    assert_cross_family_acl_blocked(&handlers_a, &mut client, &foreign_active_id).await;
}

fn wire_recovery_handlers(
    cwd: &Path,
    agent_dir: &Path,
    children: &Arc<SupervisorChildSessions>,
) -> HostRequestHandlers {
    wire_session_runtime(
        SessionManager::in_memory(cwd),
        agent_dir,
        RlmWiring {
            model_registry: None,
            subagent_host: Some(Arc::clone(children) as Arc<dyn RlmSubagentHost>),
            kg_store: None,
        },
        None,
        None,
    )
    .handlers
}

async fn seed_and_kill_kernel(
    cwd: &Path,
    snap_dir: &Path,
    python: PathBuf,
    handlers: HostRequestHandlers,
    children: &SupervisorChildSessions,
) -> (String, u32) {
    let mgr1 = ReplKernelManager::new(kernel_manager_options(cwd, snap_dir, python, handlers));
    mgr1.start(KernelStartOptions::default())
        .await
        .expect("start mgr1");
    let boot1 = mgr1
        .execute(&build_rlm_bootstrap_code(&[]), ExecuteOptions::default())
        .await
        .expect("bootstrap mgr1");
    assert_eq!(boot1.status, ExecuteStatus::Ok, "{:?}", boot1.error);

    let seed = mgr1
        .execute(
            "import json, os\n\
             audit_state = {'phase': 8, 'verified_chunks': [1, 2, 3]}\n\
             _h = await rlm.spawn('verify chunk 4', name='recovery-worker')\n\
             spawned_child_id = _h.rlm_child_id\n\
             py_pid = os.getpid()\n\
             del _h\n\
             print(json.dumps({'child_id': spawned_child_id, 'py_pid': py_pid}))",
            ExecuteOptions::default(),
        )
        .await
        .expect("seed kernel state and spawn");
    assert_eq!(seed.status, ExecuteStatus::Ok, "{:?}", seed.error);
    children.notify_turn_done();

    let seed_json: Value = serde_json::from_str(seed.stdout.trim()).expect("seed stdout json");
    let child_id = seed_json["child_id"]
        .as_str()
        .expect("child_id")
        .to_string();
    let py_pid = u32::try_from(seed_json["py_pid"].as_u64().expect("py_pid")).expect("u32 pid");

    wait_children_settled(children, &["recovery-worker"]).await;
    let snap = mgr1.snapshot_state().await.expect("snapshot state");
    let payload = std::fs::read(&snap.path).expect("read snapshot file");
    assert!(payload.starts_with(b"RESEC-KERNEL-SNAPSHOT-V2\n"));

    mgr1.kill();
    assert!(mgr1.is_defunct());
    let kill_deadline = Instant::now() + Duration::from_secs(5);
    while matches!(is_process_alive(py_pid), Ok(true)) && Instant::now() < kill_deadline {
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(!matches!(is_process_alive(py_pid), Ok(true)));
    (child_id, py_pid)
}

async fn verify_revived_kernel(
    cwd: &Path,
    snap_dir: &Path,
    python: PathBuf,
    handlers2: HostRequestHandlers,
    spawned_child_id: &str,
) {
    let mgr2 = ReplKernelManager::new(kernel_manager_options(cwd, snap_dir, python, handlers2));
    mgr2.start(KernelStartOptions::default())
        .await
        .expect("start revived mgr2");
    let restored = mgr2.restore_state().await.expect("restore snapshot v2");
    assert!(restored.restored.iter().any(|name| name == "audit_state"));
    assert!(restored
        .restored
        .iter()
        .any(|name| name == "spawned_child_id"));
    let boot2 = mgr2
        .execute(&build_rlm_bootstrap_code(&[]), ExecuteOptions::default())
        .await
        .expect("bootstrap mgr2");
    assert_eq!(boot2.status, ExecuteStatus::Ok, "{:?}", boot2.error);

    let check = mgr2
        .execute(
            "import json\n\
             subs = await rlm.list_subagents()\n\
             print(json.dumps({\n\
                 'audit_state': audit_state,\n\
                 'spawned_child_id': spawned_child_id,\n\
                 'subagent_names': [s.session_name for s in subs],\n\
                 'subagent_ids': [s.rlm_child_id for s in subs],\n\
             }))",
            ExecuteOptions::default(),
        )
        .await
        .expect("check restored state and subagents");
    assert_eq!(check.status, ExecuteStatus::Ok, "{:?}", check.error);
    let verified: Value = serde_json::from_str(check.stdout.trim()).expect("check stdout json");
    assert_eq!(
        verified["audit_state"],
        json!({ "phase": 8, "verified_chunks": [1, 2, 3] })
    );
    assert_eq!(verified["spawned_child_id"], spawned_child_id);
    assert!(verified["subagent_names"]
        .as_array()
        .expect("names")
        .iter()
        .any(|v| v == "recovery-worker"));
    assert!(verified["subagent_ids"]
        .as_array()
        .expect("ids")
        .iter()
        .any(|v| v == spawned_child_id));
    let _ = mgr2.shutdown(KernelShutdownOptions::default()).await;
}

#[tokio::test]
async fn kernel_force_kill_revives_and_restores_snapshot_v2_with_ledger_intact() {
    let python = find_python_executable();
    let dir = tempfile::TempDir::new().expect("temp dir");
    let socket = dir.path().join("daemon.sock");
    let agent_dir = dir.path().join("agent");
    let sessions_dir = agent_dir.join("sessions");
    let snap_dir = dir.path().join("snapshots");
    std::fs::create_dir_all(&sessions_dir).expect("sessions dir");

    let mut guard = SupervisorGuard::spawn(&socket, &agent_dir);
    guard.wait_ready().await;
    let mut client = DaemonClient::connect(&socket).await;

    let parent_script = write_script(dir.path(), "parent", &json!([{ "text": "parent ok" }]));
    let child_script = write_script(
        dir.path(),
        "recovery-child",
        &json!([{ "text": "recovery child settled", "delayMs": 30 }]),
    );
    let parent = client
        .create_session(
            "c-rec",
            "parent-recovery",
            dir.path(),
            &sessions_dir,
            &parent_script,
        )
        .await;
    let children1 = build_children(&socket, &agent_dir, dir.path(), &parent, &child_script);
    let handlers1 = wire_recovery_handlers(dir.path(), &agent_dir, &children1);
    let (spawned_child_id, _dead_pid) =
        seed_and_kill_kernel(dir.path(), &snap_dir, python.clone(), handlers1, &children1).await;

    let children2 = build_children(&socket, &agent_dir, dir.path(), &parent, &child_script);
    children2.reseed_from_ledger().await;
    let handlers2 = wire_recovery_handlers(dir.path(), &agent_dir, &children2);
    verify_revived_kernel(dir.path(), &snap_dir, python, handlers2, &spawned_child_id).await;

    let ledger = RlmSpawnLedger::new(&agent_dir, &sessions_dir, |_| {});
    let live_edges = ledger
        .live_edges_of_parent(Path::new(&parent.session_file))
        .expect("ledger intact after revival");
    assert!(live_edges
        .iter()
        .any(|edge| edge.child_id == spawned_child_id && edge.name == "recovery-worker"));
}
