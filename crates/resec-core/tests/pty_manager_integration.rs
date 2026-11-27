//! Cross-platform integration tests for `resec_core::pty`.

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use resec_core::pty::{
    PtyCreateInput, PtyError, PtyEvent, PtyManager, PtyRunState, PtySize, PtyUpdateInput,
};
use resec_sandbox::which::which;

fn python_command() -> String {
    which("python3").or_else(|| which("python")).map_or_else(
        || "python".to_string(),
        |p| p.to_string_lossy().into_owned(),
    )
}

async fn wait_for_output_contains(
    manager: &PtyManager,
    id: &str,
    cursor: Option<u64>,
    needle: &str,
) -> resec_core::pty::PtyOutputSlice {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let slice = manager.read_output(id, cursor).expect("read_output");
        if slice.data.contains(needle) {
            return slice;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for `{needle}` in PTY output `{}`",
            slice.data
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn wait_for_exit(manager: &PtyManager, id: &str) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if manager.get(id).expect("get").status == PtyRunState::Exited {
            return;
        }
        assert!(Instant::now() < deadline, "timed out waiting for PTY exit");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[tokio::test]
async fn pty_containment_and_blocked_env_validation() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let workspace = dir.path().join("workspace");
    let outside = dir.path().join("outside");
    std::fs::create_dir_all(&workspace).expect("mkdir workspace");
    std::fs::create_dir_all(&outside).expect("mkdir outside");

    let manager = PtyManager::new(workspace);
    assert!(manager
        .create(PtyCreateInput {
            cwd: Some(outside),
            ..PtyCreateInput::default()
        })
        .await
        .is_err_and(|e| matches!(e, PtyError::ForbiddenCwd(_))));

    let mut bad_env = BTreeMap::new();
    bad_env.insert("LD_PRELOAD".to_string(), "/tmp/evil.so".to_string());
    assert!(manager
        .create(PtyCreateInput {
            env: bad_env,
            ..PtyCreateInput::default()
        })
        .await
        .is_err_and(|e| matches!(e, PtyError::InvalidInput(_))));
}

#[tokio::test]
async fn pty_interactive_echo_cursor_update_and_exit() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let workspace = dir.path().join("workspace");
    std::fs::create_dir_all(&workspace).expect("mkdir workspace");

    let manager = PtyManager::new(workspace);
    let mut events = manager.subscribe_events();

    let script = "import sys\nfor line in sys.stdin:\n    s=line.strip()\n    if s=='QUIT':\n        print('BYE', flush=True)\n        break\n    print('ECHO:'+s, flush=True)";
    let info = manager
        .create(PtyCreateInput {
            title: Some("py-repl".to_string()),
            command: Some(python_command()),
            args: vec!["-u".to_string(), "-c".to_string(), script.to_string()],
            rows: Some(30),
            cols: Some(100),
            ..PtyCreateInput::default()
        })
        .await
        .expect("create python pty");
    assert_eq!(info.status, PtyRunState::Running);

    manager
        .write_input(&info.id, b"alpha\n")
        .await
        .expect("write alpha");
    let first = wait_for_output_contains(&manager, &info.id, None, "ECHO:alpha").await;
    assert!(!first.truncated);

    manager
        .write_input(&info.id, b"beta\n")
        .await
        .expect("write beta");
    let second =
        wait_for_output_contains(&manager, &info.id, Some(first.next_cursor), "ECHO:beta").await;
    assert!(!second.data.contains("ECHO:alpha"));

    let updated = manager
        .update(
            &info.id,
            &PtyUpdateInput {
                title: Some("renamed-repl".to_string()),
                size: Some(PtySize {
                    rows: 45,
                    cols: 120,
                }),
                ..PtyUpdateInput::default()
            },
        )
        .expect("update pty");
    assert_eq!(updated.title, "renamed-repl");
    assert_eq!(updated.rows, 45);

    manager
        .write_input(&info.id, b"QUIT\n")
        .await
        .expect("write QUIT");
    wait_for_output_contains(&manager, &info.id, Some(second.next_cursor), "BYE").await;
    wait_for_exit(&manager, &info.id).await;

    assert!(manager
        .write_input(&info.id, b"late\n")
        .await
        .is_err_and(|e| matches!(e, PtyError::AlreadyExited(_))));

    manager.remove(&info.id).await.expect("remove pty");
    assert!(manager.list().is_empty());

    let mut seen_created = false;
    let mut seen_exited = false;
    while let Ok(ev) = events.try_recv() {
        match ev {
            PtyEvent::Created { .. } => seen_created = true,
            PtyEvent::Exited { exit_code, .. } => {
                assert_eq!(exit_code, Some(0));
                seen_exited = true;
            }
            PtyEvent::Updated { .. } | PtyEvent::Deleted { .. } => {}
        }
    }
    assert!(seen_created && seen_exited);
}

#[tokio::test]
async fn pty_ring_buffer_truncates_old_bytes_and_shutdown_cleans_up() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let workspace = dir.path().join("workspace");
    std::fs::create_dir_all(&workspace).expect("mkdir workspace");

    let manager = PtyManager::new(workspace).with_buffer_limit(32);
    let info = manager
        .create(PtyCreateInput {
            command: Some(python_command()),
            args: vec![
                "-u".to_string(),
                "-c".to_string(),
                "import time; print('0123456789ABCDEF0123456789ABCDEFZZZZZZZZ', flush=True); time.sleep(30)".to_string(),
            ],
            ..PtyCreateInput::default()
        })
        .await
        .expect("create burst pty");

    let tail = wait_for_output_contains(&manager, &info.id, None, "ZZZZ").await;
    assert!(tail.data.len() <= 32);

    let truncated_read = manager
        .read_output(&info.id, Some(0))
        .expect("read cursor 0");
    assert!(truncated_read.truncated);
    assert!(truncated_read.cursor > 0);
    assert!(truncated_read.data.trim_end().ends_with("ZZZZ"));

    manager.shutdown().await;
    assert!(manager.list().is_empty());
}
