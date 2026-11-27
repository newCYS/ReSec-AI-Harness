//! P08-U01 integration tests: live `resec-runtime` REPL protocol, interrupt
//! handling, `RESEC-KERNEL-SNAPSHOT-V2` snapshot/restore (with `pickle`
//! fallback), and `rlm.kg` / `rlm.env` host requests.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use resec_core::kernel::bootstrap::{build_rlm_bootstrap_code, resolve_runtime_identity};
use resec_core::kernel::cancellation::AbortSignal;
use resec_core::kernel::manager::{KernelStartOptions, ReplKernelManager};
use resec_core::kernel::shared::{
    host_handler, ExecuteOptions, ExecuteStatus, HostRequestHandlers, KernelManagerOptions,
    KernelShutdownOptions, KernelSnapshotConfig,
};
use resec_core::kernel::state_snapshot::{manifest_path_in, snapshot_path_in};
use serde_json::{json, Value};

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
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
    panic!("no Python >=3.10 interpreter found for p08_u01 integration tests");
}

fn build_manager_options(
    extra_pythonpath: Option<&Path>,
    snapshot_dir: Option<&Path>,
    host_handlers: HostRequestHandlers,
) -> KernelManagerOptions {
    let runtime_src = workspace_root().join("resec-runtime").join("src");
    let joined_pythonpath = match extra_pythonpath {
        Some(extra) => {
            std::env::join_paths([extra, runtime_src.as_path()]).expect("join PYTHONPATH")
        }
        None => std::env::join_paths([runtime_src.as_path()]).expect("join PYTHONPATH"),
    };
    let mut env = HashMap::new();
    env.insert(
        "PYTHONPATH".to_string(),
        joined_pythonpath.to_string_lossy().into_owned(),
    );
    KernelManagerOptions {
        python: Some(find_python_executable()),
        cwd: Some(workspace_root()),
        env,
        session_id: Some("p08-u01-test".to_string()),
        host_handlers,
        python_skills: Vec::new(),
        snapshot: snapshot_dir.map(|dir| KernelSnapshotConfig {
            path: snapshot_path_in(dir),
            manifest_path: manifest_path_in(dir),
            max_bytes: None,
            max_variable_bytes: None,
            debounce_ms: Some(10_000),
        }),
        bootstrap_code: Some(build_rlm_bootstrap_code(&[])),
        stderr_log_path: None,
        on_background_work_settled: None,
    }
}

#[test]
fn runtime_identity_resolves_source_and_python_ready_check() {
    let identity = resolve_runtime_identity();
    assert!(
        identity.starts_with("sha256:"),
        "expected source sha256 runtime identity, got {identity}"
    );
    let runtime_src = workspace_root().join("resec-runtime").join("src");
    let out = std::process::Command::new(find_python_executable())
        .env("PYTHONPATH", &runtime_src)
        .args([
            "-c",
            "import rlm, rlm.kg, rlm.env, rlm.factory, rlm.repl; assert rlm.repl.PROTOCOL_VERSION == 3; assert rlm.factory.cli_dispatch({'op': 'list'})['ok']",
        ])
        .output()
        .expect("spawn python check");
    assert!(
        out.status.success(),
        "resec-runtime import check failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[tokio::test]
async fn live_repl_executes_await_and_interrupts_cleanly() {
    let manager = ReplKernelManager::new(build_manager_options(
        None,
        None,
        HostRequestHandlers::new(),
    ));
    manager
        .start(KernelStartOptions::default())
        .await
        .expect("start kernel");

    let cell1 = manager
        .execute(
            "x = 21\nprint('hello-resec')\nx * 2",
            ExecuteOptions::default(),
        )
        .await
        .expect("cell1");
    assert_eq!(cell1.status, ExecuteStatus::Ok, "{:?}", cell1.error);
    assert!(cell1.stdout.contains("hello-resec"));
    assert_eq!(cell1.result.as_deref(), Some("42"));

    let cell2 = manager
        .execute(
            "import asyncio\nawait asyncio.sleep(0)\n'async-ok'",
            ExecuteOptions::default(),
        )
        .await
        .expect("cell2");
    assert_eq!(cell2.status, ExecuteStatus::Ok, "{:?}", cell2.error);
    assert_eq!(cell2.result.as_deref(), Some("'async-ok'"));

    let signal = AbortSignal::new();
    let trigger = signal.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(200)).await;
        trigger.abort();
    });
    let blocked = tokio::time::timeout(
        Duration::from_secs(10),
        manager.execute(
            "import asyncio\nawait asyncio.sleep(30)",
            ExecuteOptions {
                signal: Some(signal),
                ..ExecuteOptions::default()
            },
        ),
    )
    .await
    .expect("interrupt must settle promptly")
    .expect("execute returns outcome");
    assert_ne!(blocked.status, ExecuteStatus::Ok);

    let after = manager
        .execute("x + 1", ExecuteOptions::default())
        .await
        .expect("cell after interrupt");
    assert_eq!(after.status, ExecuteStatus::Ok, "{:?}", after.error);
    assert_eq!(after.result.as_deref(), Some("22"));

    let _ = manager.shutdown(KernelShutdownOptions::default()).await;
}

#[tokio::test]
async fn snapshot_and_restore_survive_restart_without_dill() {
    let temp = tempfile::tempdir().expect("tempdir");
    let shadow_no_dill = temp.path().join("no_dill");
    let snap_dir = temp.path().join("snap");
    std::fs::create_dir_all(&shadow_no_dill).expect("mkdir");
    std::fs::write(
        shadow_no_dill.join("dill.py"),
        "raise ImportError('forced pickle fallback')\n",
    )
    .expect("write shadow dill.py");

    let mgr1 = ReplKernelManager::new(build_manager_options(
        Some(&shadow_no_dill),
        Some(&snap_dir),
        HostRequestHandlers::new(),
    ));
    mgr1.start(KernelStartOptions::default())
        .await
        .expect("start mgr1");
    let seed = mgr1
        .execute(
            "counter = 99\nitems = ['alpha', 'beta']",
            ExecuteOptions::default(),
        )
        .await
        .expect("seed vars");
    assert_eq!(seed.status, ExecuteStatus::Ok);

    let snap = mgr1.snapshot_state().await.expect("snapshot result");
    assert!(snap.saved.iter().any(|name| name == "counter"));
    assert!(snap.saved.iter().any(|name| name == "items"));
    let payload = std::fs::read(&snap.path).expect("read snapshot file");
    assert!(payload.starts_with(b"RESEC-KERNEL-SNAPSHOT-V2\n"));
    let _ = mgr1.shutdown(KernelShutdownOptions::default()).await;

    let mgr2 = ReplKernelManager::new(build_manager_options(
        Some(&shadow_no_dill),
        Some(&snap_dir),
        HostRequestHandlers::new(),
    ));
    mgr2.start(KernelStartOptions::default())
        .await
        .expect("start mgr2");
    let restored = mgr2.restore_state().await.expect("restore result");
    assert!(restored.restored.iter().any(|name| name == "counter"));
    assert!(restored.restored.iter().any(|name| name == "items"));

    let check = mgr2
        .execute(
            "f\"{counter}:{','.join(items)}\"",
            ExecuteOptions::default(),
        )
        .await
        .expect("check restored");
    assert_eq!(check.status, ExecuteStatus::Ok, "{:?}", check.error);
    assert_eq!(check.result.as_deref(), Some("'99:alpha,beta'"));
    let _ = mgr2.shutdown(KernelShutdownOptions::default()).await;
}

#[tokio::test]
async fn rlm_kg_and_env_dispatch_typed_host_requests() {
    let seen: Arc<Mutex<Vec<(String, Value)>>> = Arc::new(Mutex::new(Vec::new()));
    let mut handlers = HostRequestHandlers::new();
    for (req_type, reply) in [
        (
            "kg.add_entity",
            json!({"entityId": "ent-1", "created": true}),
        ),
        ("kg.query", json!({"matches": ["ent-1"], "count": 1})),
        (
            "env.list",
            json!({"envs": [{"id": "env-1", "status": "ready"}]}),
        ),
        ("env.exec", json!({"exitCode": 0, "stdout": "ok"})),
    ] {
        let log = Arc::clone(&seen);
        let key = req_type.to_string();
        handlers.register(
            key.clone(),
            host_handler(move |payload| {
                let log = Arc::clone(&log);
                let key = key.clone();
                let reply = reply.clone();
                async move {
                    log.lock().expect("lock").push((key, payload.data));
                    Ok(reply)
                }
            }),
        );
    }

    let mgr = ReplKernelManager::new(build_manager_options(None, None, handlers));
    mgr.start(KernelStartOptions::default())
        .await
        .expect("start");
    let boot = mgr
        .execute(&build_rlm_bootstrap_code(&[]), ExecuteOptions::default())
        .await
        .expect("execute bootstrap");
    assert_eq!(
        boot.status,
        ExecuteStatus::Ok,
        "{:?}\n{}",
        boot.error,
        boot.stderr
    );
    let code = r#"
e = await rlm.kg.add_entity("service", "auth-api", properties={"port": 8443})
q = await rlm.kg.query("auth-api")
envs = await rlm.env.list_envs()
ex = await rlm.env.exec_command("env-1", "id")
(e["entityId"], q["count"], envs["envs"][0]["id"], ex["exitCode"])
"#;
    let res = mgr
        .execute(code, ExecuteOptions::default())
        .await
        .expect("execute kg/env");
    assert_eq!(
        res.status,
        ExecuteStatus::Ok,
        "{:?}\n{}",
        res.error,
        res.stderr
    );
    assert_eq!(res.result.as_deref(), Some("('ent-1', 1, 'env-1', 0)"));

    let recorded = seen.lock().expect("lock").clone();
    assert_eq!(recorded.len(), 4);
    assert_eq!(recorded[0].0, "kg.add_entity");
    assert_eq!(recorded[1].0, "kg.query");
    assert_eq!(recorded[2].0, "env.list");
    assert_eq!(recorded[3].0, "env.exec");
    let _ = mgr.shutdown(KernelShutdownOptions::default()).await;
}
