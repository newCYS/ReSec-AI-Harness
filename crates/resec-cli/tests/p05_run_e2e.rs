#![forbid(unsafe_code)]
#![allow(clippy::large_futures)]

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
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
            r"\\.\pipe\resec-run-e2e-{}-{seq}",
            std::process::id()
        ))
    }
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

fn base_cli_command(agent_dir: &Path, cwd: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_resec"));
    cmd.current_dir(cwd)
        .env("HOME", agent_dir.parent().unwrap_or(cwd))
        .env("USERPROFILE", agent_dir.parent().unwrap_or(cwd))
        .env("RESEC_CODING_AGENT_DIR", agent_dir)
        .env("PI_STDIN_TIMEOUT_MS", "100")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    cmd
}

fn collect_session_files(session_dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut stack = vec![session_dir.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|ext| ext == "jsonl") {
                files.push(path);
            }
        }
    }
    files.sort();
    files
}

#[test]
fn run_standalone_default_and_json_formats() {
    let home = tempfile::TempDir::new().expect("temp dir");
    let agent_dir = home.path().join(".resec");
    let work_dir = home.path().join("work");
    std::fs::create_dir_all(&agent_dir).expect("agent dir");
    std::fs::create_dir_all(&work_dir).expect("work dir");

    let text_out = base_cli_command(&agent_dir, &work_dir)
        .env(
            "RESEC_FAUX_SCRIPT",
            json!({ "responses": ["STANDALONE-OK"] }).to_string(),
        )
        .args(["run", "--no-session", "hello"])
        .output()
        .expect("run text");
    assert!(
        text_out.status.success(),
        "standalone text failed: {}",
        String::from_utf8_lossy(&text_out.stderr)
    );
    let stdout = String::from_utf8_lossy(&text_out.stdout);
    assert!(
        stdout.contains("STANDALONE-OK"),
        "expected STANDALONE-OK in stdout: {stdout}"
    );

    let json_out = base_cli_command(&agent_dir, &work_dir)
        .env(
            "RESEC_FAUX_SCRIPT",
            json!({ "responses": ["JSON-OK"] }).to_string(),
        )
        .args(["run", "--no-session", "--format", "json", "hello"])
        .output()
        .expect("run json");
    assert!(
        json_out.status.success(),
        "standalone json failed: {}",
        String::from_utf8_lossy(&json_out.stderr)
    );
    let json_stdout = String::from_utf8_lossy(&json_out.stdout);
    let frames: Vec<Value> = json_stdout
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str::<Value>(line).expect("valid NDJSON frame"))
        .collect();
    assert!(!frames.is_empty(), "expected NDJSON events");
    assert!(
        json_stdout.contains("JSON-OK"),
        "expected JSON-OK in NDJSON stream: {json_stdout}"
    );

    let missing_prompt = base_cli_command(&agent_dir, &work_dir)
        .args(["run", "--no-session"])
        .output()
        .expect("run without prompt");
    assert_eq!(missing_prompt.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&missing_prompt.stderr);
    assert!(
        stderr.contains("No prompt provided"),
        "expected empty prompt error: {stderr}"
    );
}

#[test]
fn run_standalone_stdin_and_file_input() {
    let home = tempfile::TempDir::new().expect("temp dir");
    let agent_dir = home.path().join(".resec");
    let work_dir = home.path().join("work");
    let session_dir = home.path().join("sessions");
    std::fs::create_dir_all(&agent_dir).expect("agent dir");
    std::fs::create_dir_all(&work_dir).expect("work dir");
    std::fs::create_dir_all(&session_dir).expect("session dir");

    let attached = work_dir.join("input.txt");
    std::fs::write(&attached, "FROM-FILE\n").expect("write attached file");

    let mut cmd = base_cli_command(&agent_dir, &work_dir);
    cmd.env("PI_STDIN_TIMEOUT_MS", "2000")
        .env(
            "RESEC_FAUX_SCRIPT",
            json!({ "responses": ["COMBINED-OK"] }).to_string(),
        )
        .stdin(Stdio::piped())
        .arg("run")
        .arg("--session-dir")
        .arg(&session_dir)
        .arg("-f")
        .arg(&attached)
        .arg("FROM-ARG");

    let mut child = cmd.spawn().expect("spawn run with piped stdin");
    {
        let mut stdin = child.stdin.take().expect("stdin pipe");
        stdin.write_all(b"FROM-STDIN").expect("write stdin");
        stdin.flush().expect("flush stdin");
    }
    let output = child.wait_with_output().expect("wait run");
    assert!(
        output.status.success(),
        "stdin + file run failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("COMBINED-OK"));

    let files = collect_session_files(&session_dir);
    assert_eq!(files.len(), 1, "expected 1 session file: {files:?}");
    let contents = std::fs::read_to_string(&files[0]).expect("read session");
    assert!(
        contents.contains("FROM-STDIN"),
        "missing FROM-STDIN: {contents}"
    );
    assert!(
        contents.contains("FROM-FILE"),
        "missing FROM-FILE: {contents}"
    );
    assert!(
        contents.contains("FROM-ARG"),
        "missing FROM-ARG: {contents}"
    );
}

fn run_standalone_with_script(
    agent_dir: &Path,
    work_dir: &Path,
    session_dir: &Path,
    script: &Value,
    extra_args: &[&str],
) -> std::process::Output {
    let mut cmd = base_cli_command(agent_dir, work_dir);
    cmd.env("RESEC_FAUX_SCRIPT", script.to_string())
        .args(["run", "--session-dir"])
        .arg(session_dir)
        .args(extra_args)
        .output()
        .expect("run standalone resec")
}

fn assert_standalone_agent_selection(agent_dir: &Path, work_dir: &Path) {
    let explore = base_cli_command(agent_dir, work_dir)
        .env(
            "RESEC_FAUX_SCRIPT",
            json!({ "responses": [{ "systemPrompt": true }] }).to_string(),
        )
        .args(["run", "--no-session", "--agent", "explore", "find files"])
        .output()
        .expect("agent explore");
    assert!(
        explore.status.success(),
        "agent explore failed: {}",
        String::from_utf8_lossy(&explore.stderr)
    );
    let explore_stdout = String::from_utf8_lossy(&explore.stdout);
    assert!(
        explore_stdout.contains("file search specialist"),
        "expected explore system prompt in output: {explore_stdout}"
    );

    let unknown_agent = base_cli_command(agent_dir, work_dir)
        .env(
            "RESEC_FAUX_SCRIPT",
            json!({ "responses": ["unused"] }).to_string(),
        )
        .args(["run", "--no-session", "--agent", "does-not-exist", "hi"])
        .output()
        .expect("unknown agent");
    assert_eq!(unknown_agent.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&unknown_agent.stderr);
    assert!(stderr.contains("not found"), "expected not found: {stderr}");
}

#[test]
fn run_standalone_session_continue_fork_title_and_agent() {
    let home = tempfile::TempDir::new().expect("temp dir");
    let agent_dir = home.path().join(".resec");
    let work_dir = home.path().join("work");
    let session_dir = home.path().join("sessions");
    std::fs::create_dir_all(&agent_dir).expect("agent dir");
    std::fs::create_dir_all(&work_dir).expect("work dir");
    std::fs::create_dir_all(&session_dir).expect("session dir");

    let initial = run_standalone_with_script(
        &agent_dir,
        &work_dir,
        &session_dir,
        &json!({ "responses": ["FIRST-TURN"] }),
        &["--title", "Initial Title", "turn one"],
    );
    assert!(
        initial.status.success(),
        "initial failed: {}",
        String::from_utf8_lossy(&initial.stderr)
    );
    assert!(String::from_utf8_lossy(&initial.stdout).contains("FIRST-TURN"));
    let files_after_first = collect_session_files(&session_dir);
    assert_eq!(files_after_first.len(), 1);
    let first_contents = std::fs::read_to_string(&files_after_first[0]).expect("read first");
    assert!(first_contents.contains("Initial Title"));

    let cont = run_standalone_with_script(
        &agent_dir,
        &work_dir,
        &session_dir,
        &json!({ "responses": ["SECOND-TURN"] }),
        &["--continue", "turn two"],
    );
    assert!(
        cont.status.success(),
        "continue failed: {}",
        String::from_utf8_lossy(&cont.stderr)
    );
    assert!(String::from_utf8_lossy(&cont.stdout).contains("SECOND-TURN"));
    assert_eq!(collect_session_files(&session_dir).len(), 1);

    let forked = run_standalone_with_script(
        &agent_dir,
        &work_dir,
        &session_dir,
        &json!({ "responses": ["FORKED-TURN"] }),
        &[
            "--continue",
            "--fork",
            "--title",
            "Forked Run",
            "turn three",
        ],
    );
    assert!(
        forked.status.success(),
        "fork failed: {}",
        String::from_utf8_lossy(&forked.stderr)
    );
    assert!(String::from_utf8_lossy(&forked.stdout).contains("FORKED-TURN"));

    let files_after_fork = collect_session_files(&session_dir);
    assert_eq!(files_after_fork.len(), 2);
    let forked_file = files_after_fork
        .iter()
        .find(|p| *p != &files_after_first[0])
        .expect("forked file");
    let forked_contents = std::fs::read_to_string(forked_file).expect("read forked");
    assert!(forked_contents.contains("parentSession"));
    assert!(forked_contents.contains("Forked Run"));
    assert!(forked_contents.contains("FIRST-TURN"));

    assert_standalone_agent_selection(&agent_dir, &work_dir);
}

async fn run_cli_async(
    agent_dir: PathBuf,
    work_dir: PathBuf,
    script_path: Option<PathBuf>,
    args: Vec<String>,
) -> std::process::Output {
    tokio::task::spawn_blocking(move || {
        let mut cmd = base_cli_command(&agent_dir, &work_dir);
        if let Some(script) = script_path {
            cmd.env("RESEC_FAUX_SCRIPT", script);
        }
        cmd.args(&args)
            .output()
            .expect("execute resec run --attach")
    })
    .await
    .expect("join blocking CLI task")
}

async fn assert_attached_continue_json(
    agent_dir: &Path,
    work_dir: &Path,
    script_path: &Path,
    base: &str,
) {
    let cont_json = run_cli_async(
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
            "run-secret".into(),
            "--continue".into(),
            "--format".into(),
            "json".into(),
            "turn two".into(),
        ],
    )
    .await;
    assert!(
        cont_json.status.success(),
        "attached json continue failed: {}",
        String::from_utf8_lossy(&cont_json.stderr)
    );
    let cont_stdout = String::from_utf8_lossy(&cont_json.stdout);
    let sse_frames: Vec<Value> = cont_stdout
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str::<Value>(line).expect("valid attached NDJSON line"))
        .collect();
    assert!(
        sse_frames
            .iter()
            .any(|ev| ev["type"] == "message.part.updated"
                && ev["properties"]["part"]["text"] == "ATTACHED-2"),
        "expected streamed ATTACHED-2 event: {cont_stdout}"
    );
    assert!(
        sse_frames.iter().any(|ev| ev["type"] == "session.idle"),
        "expected session.idle frame: {cont_stdout}"
    );
}

async fn assert_attached_fork_and_bad_agent(
    agent_dir: &Path,
    work_dir: &Path,
    script_path: &Path,
    base: &str,
    sid: &str,
    http: &reqwest::Client,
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
            "run-secret".into(),
            "--session".into(),
            sid.to_string(),
            "--fork".into(),
            "--title".into(),
            "Attached Fork".into(),
            "turn fork".into(),
        ],
    )
    .await;
    assert!(
        forked.status.success(),
        "attached fork failed: {}",
        String::from_utf8_lossy(&forked.stderr)
    );
    let forked_stdout = String::from_utf8_lossy(&forked.stdout);
    assert!(
        forked_stdout.contains("ATTACHED-3"),
        "expected ATTACHED-3 in forked stdout: {forked_stdout}"
    );

    let after_fork: Value = http
        .get(format!("{base}/session"))
        .basic_auth("user", Some("run-secret"))
        .send()
        .await
        .expect("list after fork")
        .json()
        .await
        .expect("sessions json");
    let rows = after_fork.as_array().expect("sessions array");
    assert_eq!(rows.len(), 2, "expected 2 sessions: {after_fork}");
    assert!(rows.iter().any(|row| row["title"] == "Attached One"));
    assert!(rows.iter().any(|row| row["title"] == "Attached Fork"));

    let bad_agent = run_cli_async(
        agent_dir.to_path_buf(),
        work_dir.to_path_buf(),
        None,
        vec![
            "run".into(),
            "--attach".into(),
            base.to_string(),
            "--username".into(),
            "user".into(),
            "--password".into(),
            "run-secret".into(),
            "--agent".into(),
            "nonexistent".into(),
            "fail".into(),
        ],
    )
    .await;
    assert_eq!(bad_agent.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&bad_agent.stderr).contains("not found"));
}

async fn assert_attached_auth_and_first_turn(
    agent_dir: &Path,
    work_dir: &Path,
    script_path: &Path,
    note_path: &Path,
    base: &str,
    http: &reqwest::Client,
) -> String {
    let unauth = run_cli_async(
        agent_dir.to_path_buf(),
        work_dir.to_path_buf(),
        Some(script_path.to_path_buf()),
        vec![
            "run".into(),
            "--attach".into(),
            base.to_string(),
            "blocked".into(),
        ],
    )
    .await;
    assert_eq!(unauth.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&unauth.stderr).contains("401"));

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
            "run-secret".into(),
            "--title".into(),
            "Attached One".into(),
            "-f".into(),
            note_path.to_string_lossy().to_string(),
            "turn one".into(),
        ],
    )
    .await;
    assert!(
        first.status.success(),
        "attached first failed: {}",
        String::from_utf8_lossy(&first.stderr)
    );
    assert!(String::from_utf8_lossy(&first.stdout).contains("ATTACHED-1"));

    let sessions: Value = http
        .get(format!("{base}/session"))
        .basic_auth("user", Some("run-secret"))
        .send()
        .await
        .expect("list sessions")
        .json()
        .await
        .expect("sessions json");
    let list = sessions.as_array().expect("session array");
    assert_eq!(list.len(), 1);
    assert_eq!(list[0]["title"], "Attached One");
    list[0]["id"].as_str().expect("sid").to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn run_attach_default_json_continue_session_fork_title_and_auth() {
    let dir = tempfile::TempDir::new().expect("temp dir");
    let agent_dir = dir.path().join("home").join(".resec");
    let sessions_dir = agent_dir.join("sessions");
    let work_dir = dir.path().join("work");
    std::fs::create_dir_all(&sessions_dir).expect("sessions dir");
    std::fs::create_dir_all(&work_dir).expect("work dir");

    let script_path = dir.path().join("worker-script.json");
    std::fs::write(
        &script_path,
        json!({
            "responses": [
                { "text": "ATTACHED-1" },
                { "text": "ATTACHED-2", "delayMs": 120 },
                { "text": "ATTACHED-3" }
            ]
        })
        .to_string(),
    )
    .expect("write worker script");
    let note_path = work_dir.join("note.txt");
    std::fs::write(&note_path, "ATTACHED-FILE\n").expect("write note");

    let socket = daemon_endpoint(dir.path());
    let mut daemon = DaemonGuard::spawn(&socket, &agent_dir);
    daemon.wait_ready().await;

    let auth = BasicAuthConfig {
        username: "user".to_string(),
        password: "run-secret".to_string(),
    };
    let cfg = ServerConfig::new(work_dir.clone(), agent_dir.clone(), socket)
        .with_port(0)
        .with_auth(Some(auth));
    let handle = start_server(cfg).await.expect("start http server");
    let base = handle.base_url();

    let http = reqwest::Client::new();
    let sid = assert_attached_auth_and_first_turn(
        &agent_dir,
        &work_dir,
        &script_path,
        &note_path,
        &base,
        &http,
    )
    .await;
    assert_attached_continue_json(&agent_dir, &work_dir, &script_path, &base).await;
    assert_attached_fork_and_bad_agent(&agent_dir, &work_dir, &script_path, &base, &sid, &http)
        .await;

    handle.shutdown().await;
}
