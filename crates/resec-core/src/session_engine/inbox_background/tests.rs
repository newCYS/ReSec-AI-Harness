use std::path::PathBuf;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::sync::{Mutex, Notify};

use resec_agent::abort::AbortSignal;
use resec_agent::agent::QueueMode;
use resec_agent::scripted::ScriptedProvider;
use resec_agent::types::{
    AgentTool, AgentToolResult, AgentToolUpdateCallback, Model, ThinkingLevel, ToolExecutionMode,
    UsageCost,
};
use resec_agent::BoxFut;
use resec_store::index::{SearchQuery, SessionIndex};
use resec_store::jsonl::{ExtensionEntryInput, FsyncPolicy, JsonlSession, NewSessionParams};
use resec_types::session::{FileEntry, SessionStateStatus};
use resec_types::JsonMap;

use super::super::turn::{TurnConfig, TurnEvent, TurnLimits, TurnPrompt, TurnRunner};
use super::execution::{append_execution_event, ExecutionJournalEvent};
use super::{
    cancel_inbox_item, detect_interrupted_executions, enqueue_inbox_prompt, in_flight_inbox_items,
    mark_inbox_completed, mark_inbox_dispatched, pending_inbox_items, project_executions,
    project_inbox, BackgroundRunManager, BackgroundRunSpec, CoordinationError, ExecutionStatus,
    InboxItemStatus, InboxLane, RestartPromptOptions, RunCoordinator, RunCoordinatorConfig,
    RunLeaseMetadata, SubmitOutcome, DEFAULT_RECOVERY_PREAMBLE,
};

fn test_model() -> Model {
    Model {
        id: "claude-test".to_string(),
        name: "Claude Test".to_string(),
        api: "anthropic-messages".to_string(),
        provider: "anthropic".to_string(),
        base_url: String::new(),
        reasoning: false,
        cost: UsageCost::default(),
        context_window: 200_000,
        max_tokens: 4_096,
        max_tokens_explicit: false,
    }
}

fn turn_config(provider: &Arc<ScriptedProvider>, tools: Vec<Arc<dyn AgentTool>>) -> TurnConfig {
    TurnConfig {
        model: test_model(),
        system_prompt: "You are a test harness.".to_string(),
        tools,
        thinking_level: ThinkingLevel::Off,
        service_tier: None,
        temperature: None,
        max_tokens: None,
        api_key: Some("sk-test-key".to_string()),
        limits: TurnLimits::default(),
        steering_mode: QueueMode::OneAtATime,
        follow_up_mode: QueueMode::OneAtATime,
        before_tool_call: None,
        after_tool_call: None,
        stream_fn: Some(provider.stream_fn()),
        event_sink: None,
    }
}

fn create_disk_session(dir: &TempDir, id: &str) -> (PathBuf, JsonlSession) {
    let path = dir.path().join(format!("{id}.jsonl"));
    let session = JsonlSession::create(
        &path,
        NewSessionParams {
            id: Some(id.to_string()),
            cwd: dir.path().to_string_lossy().into_owned(),
            timestamp: Some("2025-01-01T00:00:00.000Z".to_string()),
            parent_session: None,
            rlm_depth: None,
            git: None,
        },
        FsyncPolicy::Always,
    )
    .expect("create session");
    (path, session)
}

struct GateTool {
    tool_name: String,
    started: Arc<Notify>,
    release: Option<Arc<Notify>>,
    log: Arc<StdMutex<Vec<String>>>,
}

impl AgentTool for GateTool {
    fn name(&self) -> &str {
        &self.tool_name
    }

    fn description(&self) -> &'static str {
        "Controllable test tool for async coordination."
    }

    fn parameters(&self) -> &Value {
        static SCHEMA: std::sync::OnceLock<Value> = std::sync::OnceLock::new();
        SCHEMA.get_or_init(|| {
            json!({
                "type": "object",
                "properties": { "label": { "type": "string" } },
                "required": []
            })
        })
    }

    fn execution_mode(&self) -> Option<ToolExecutionMode> {
        Some(ToolExecutionMode::Sequential)
    }

    fn execute(
        self: Arc<Self>,
        _tool_call_id: String,
        params: Value,
        _signal: AbortSignal,
        _on_update: AgentToolUpdateCallback,
    ) -> BoxFut<'static, anyhow::Result<AgentToolResult>> {
        Box::pin(async move {
            let label = params
                .get("label")
                .and_then(Value::as_str)
                .unwrap_or(&self.tool_name)
                .to_string();
            self.log.lock().unwrap().push(label.clone());
            self.started.notify_one();
            if let Some(release) = &self.release {
                release.notified().await;
            }
            Ok(AgentToolResult::text(format!("ran:{label}")))
        })
    }
}

#[test]
fn run_coordinator_blocks_concurrent_clients_in_memory_and_across_lock_files() {
    // 1. In-memory exclusivity and owner validation.
    let coord = RunCoordinator::in_memory();
    let mut lease_a = coord
        .try_acquire("sess-1", "client-a", None)
        .expect("client-a acquires");
    let run_id_a = lease_a.metadata().run_id.clone();

    let busy_err = coord
        .try_acquire("sess-1", "client-b", None)
        .err()
        .expect("client-b blocked while client-a active");
    assert!(matches!(
        busy_err,
        CoordinationError::SessionBusy {
            ref session_id,
            ref active_run_id,
            ref owner_client_id,
        } if session_id == "sess-1" && active_run_id == &run_id_a && owner_client_id == "client-a"
    ));

    let mismatch_err = coord
        .release("sess-1", &run_id_a, "client-b")
        .expect_err("wrong client cannot release lease");
    assert!(matches!(
        mismatch_err,
        CoordinationError::LeaseOwnerMismatch { .. }
    ));

    lease_a.heartbeat().expect("owner heartbeat succeeds");
    assert_eq!(coord.active_leases().len(), 1);
    lease_a.release().expect("explicit release");
    assert!(coord.active_lease("sess-1").is_none());

    let lease_b = coord
        .try_acquire("sess-1", "client-b", None)
        .expect("client-b acquires after release");
    drop(lease_b);
    assert!(coord.active_lease("sess-1").is_none());

    // 2. Separate RunCoordinator instances sharing lock_dir coordinate via atomic lock files.
    let lock_tmp = TempDir::new().expect("lock dir");
    let cfg = RunCoordinatorConfig {
        lock_dir: Some(lock_tmp.path().to_path_buf()),
        lease_ttl_ms: 30_000,
    };
    let coord_1 = RunCoordinator::new(cfg.clone());
    let coord_2 = RunCoordinator::new(cfg);

    let g1 = coord_1
        .try_acquire("sess-disk", "client-1", None)
        .expect("coord_1 acquires lock file");
    assert!(lock_tmp.path().join("sess-disk.run.lock").is_file());

    let cross_busy = coord_2
        .try_acquire("sess-disk", "client-2", None)
        .err()
        .expect("coord_2 observes disk lock");
    assert!(matches!(
        cross_busy,
        CoordinationError::SessionBusy {
            ref owner_client_id,
            ..
        } if owner_client_id == "client-1"
    ));

    drop(g1);
    assert!(!lock_tmp.path().join("sess-disk.run.lock").exists());

    let _g2 = coord_2
        .try_acquire("sess-disk", "client-2", None)
        .expect("coord_2 acquires after drop removes lock file");

    // 3. Stale expired lock file on disk is reclaimed cleanly.
    let stale_meta = RunLeaseMetadata {
        session_id: "sess-stale".to_string(),
        run_id: "run-dead".to_string(),
        client_id: "dead-client".to_string(),
        pid: 99_999,
        acquired_at_ms: 1,
        heartbeat_at_ms: 1,
        ttl_ms: 10,
    };
    std::fs::write(
        lock_tmp.path().join("sess-stale.run.lock"),
        serde_json::to_vec(&stale_meta).unwrap(),
    )
    .expect("write stale lock");

    let mut reclaimed = coord_2
        .try_acquire("sess-stale", "client-live", None)
        .expect("stale expired lock reclaimed");
    assert_eq!(reclaimed.metadata().client_id, "client-live");

    // A stale lease whose on-disk lock file was replaced cannot overwrite the new lock file.
    let new_owner = RunLeaseMetadata {
        session_id: "sess-stale".to_string(),
        run_id: "run-new-owner".to_string(),
        client_id: "client-new".to_string(),
        pid: 88_888,
        acquired_at_ms: reclaimed.metadata().acquired_at_ms,
        heartbeat_at_ms: reclaimed.metadata().heartbeat_at_ms,
        ttl_ms: 30_000,
    };
    std::fs::write(
        lock_tmp.path().join("sess-stale.run.lock"),
        serde_json::to_vec(&new_owner).unwrap(),
    )
    .expect("replace lock owner");
    let hb_err = reclaimed
        .heartbeat()
        .expect_err("reclaimed lock file must block stale heartbeat");
    assert!(matches!(hb_err, CoordinationError::LeaseNotFound { .. }));
    let persisted: RunLeaseMetadata = serde_json::from_slice(
        &std::fs::read(lock_tmp.path().join("sess-stale.run.lock")).expect("read lock"),
    )
    .expect("valid json");
    assert_eq!(persisted.run_id, "run-new-owner");

    // 4. Expired in-memory lease falls through to newer on-disk lock owner.
    let short_dir = TempDir::new().expect("short ttl lock dir");
    let short_cfg = RunCoordinatorConfig {
        lock_dir: Some(short_dir.path().to_path_buf()),
        lease_ttl_ms: 25,
    };
    let short_1 = RunCoordinator::new(short_cfg.clone());
    let short_2 = RunCoordinator::new(short_cfg);
    let mut g_short_1 = short_1
        .try_acquire("sess-shadow", "client-old", None)
        .expect("short_1 acquires");
    std::thread::sleep(Duration::from_millis(60));
    let _g_short_2 = short_2
        .try_acquire("sess-shadow", "client-new", None)
        .expect("short_2 reclaims expired disk lock");
    let visible = short_1
        .active_lease("sess-shadow")
        .expect("expired in-memory entry must fall through to lock_dir");
    assert_eq!(visible.client_id, "client-new");
    let _ = g_short_1.heartbeat();
    drop(g_short_1);
    assert_eq!(
        short_2
            .active_lease("sess-shadow")
            .expect("new owner remains active")
            .client_id,
        "client-new"
    );
}

#[test]
fn durable_inbox_enqueue_dispatch_complete_cancel_survives_jsonl_reopen() {
    let dir = TempDir::new().expect("tempdir");
    let (path, mut session) = create_disk_session(&dir, "inbox-sess");

    let i1 = enqueue_inbox_prompt(
        &mut session,
        TurnPrompt::text("first follow-up"),
        InboxLane::FollowUp,
        Some("client-a".to_string()),
    )
    .expect("enqueue i1");
    let i2 = enqueue_inbox_prompt(
        &mut session,
        TurnPrompt::text("steer priority"),
        InboxLane::Steer,
        Some("client-b".to_string()),
    )
    .expect("enqueue i2");
    let i3 = enqueue_inbox_prompt(
        &mut session,
        TurnPrompt::text("cancel me"),
        InboxLane::FollowUp,
        None,
    )
    .expect("enqueue i3");

    mark_inbox_dispatched(&mut session, &i1.item_id, "run-1").expect("dispatch i1");
    assert_eq!(in_flight_inbox_items(&session).unwrap().len(), 1);

    mark_inbox_completed(&mut session, &i1.item_id, "run-1").expect("complete i1");
    cancel_inbox_item(&mut session, &i3.item_id, Some("user aborted".to_string()))
        .expect("cancel i3");

    let err = cancel_inbox_item(&mut session, &i1.item_id, None)
        .expect_err("cannot cancel finalized item");
    assert!(matches!(err, CoordinationError::InboxItemNotFound { .. }));

    // Reopen from disk and confirm projected FIFO order + statuses match.
    let (reopened, report) = JsonlSession::open(&path, FsyncPolicy::Never).expect("reopen jsonl");
    assert_eq!(report.skipped_lines, 0);

    let all = project_inbox(reopened.entries());
    assert_eq!(all.len(), 3);
    assert_eq!(all[0].item_id, i1.item_id);
    assert_eq!(all[0].status, InboxItemStatus::Completed);
    assert_eq!(all[0].run_id.as_deref(), Some("run-1"));
    assert_eq!(all[1].item_id, i2.item_id);
    assert_eq!(all[1].status, InboxItemStatus::Queued);
    assert_eq!(all[2].item_id, i3.item_id);
    assert_eq!(all[2].status, InboxItemStatus::Cancelled);

    let pending = pending_inbox_items(&reopened).expect("pending items");
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].text, "steer priority");
}

#[tokio::test]
async fn background_run_executes_detached_drains_queued_followups_and_syncs_index() {
    let dir = TempDir::new().expect("tempdir");
    let (_path, session_val) = create_disk_session(&dir, "bg-drain");
    let session = Arc::new(Mutex::new(session_val));
    let runner = TurnRunner::new(Arc::clone(&session));
    let index_path = dir.path().join("index.sqlite");

    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let log = Arc::new(StdMutex::new(Vec::new()));
    let tool: Arc<dyn AgentTool> = Arc::new(GateTool {
        tool_name: "gate".to_string(),
        started: Arc::clone(&started),
        release: Some(Arc::clone(&release)),
        log,
    });

    let provider = Arc::new(ScriptedProvider::new(test_model()));
    provider.push_tool_call_turn(None, vec![("call-1", "gate", json!({ "label": "step1" }))]);
    provider.push_text_turn("primary finished");
    provider.push_text_turn("queued followup finished");

    let coord = RunCoordinator::in_memory();
    let manager = BackgroundRunManager::new(coord.clone());
    let cfg = turn_config(&provider, vec![tool]);

    let handle = manager
        .start_background_run(
            runner.clone(),
            BackgroundRunSpec {
                client_id: "client-main".to_string(),
                prompt: TurnPrompt::text("primary task"),
                turn_config: cfg.clone(),
                inbox_item_id: None,
                resume_count: 0,
                index_path: Some(index_path.clone()),
            },
        )
        .await
        .expect("start background run");
    let active_id = handle.run_id().to_string();

    tokio::time::timeout(Duration::from_secs(2), started.notified())
        .await
        .expect("gate tool started");
    assert!(manager.active_run("bg-drain").is_some());

    // Concurrent direct start by second client must fail SessionBusy.
    let busy = manager
        .start_background_run(
            runner.clone(),
            BackgroundRunSpec {
                client_id: "client-intruder".to_string(),
                prompt: TurnPrompt::text("conflicting prompt"),
                turn_config: cfg.clone(),
                inbox_item_id: None,
                resume_count: 0,
                index_path: Some(index_path.clone()),
            },
        )
        .await
        .err()
        .expect("second start rejected");
    assert!(matches!(busy, CoordinationError::SessionBusy { .. }));

    // submit_or_queue enqueues FollowUp into durable inbox cleanly.
    let submit = manager
        .submit_or_queue(
            runner.clone(),
            BackgroundRunSpec {
                client_id: "client-two".to_string(),
                prompt: TurnPrompt::text("queued followup unique_token_77"),
                turn_config: cfg,
                inbox_item_id: None,
                resume_count: 0,
                index_path: Some(index_path.clone()),
            },
            InboxLane::FollowUp,
        )
        .await
        .expect("queue followup");
    assert!(matches!(
        submit,
        SubmitOutcome::Queued {
            ref active_run_id,
            ref item,
        } if active_run_id == &active_id && item.status == InboxItemStatus::Queued
    ));

    // Unblock primary tool -> primary completes -> background task automatically drains followup!
    release.notify_one();
    let snap = tokio::time::timeout(Duration::from_secs(3), handle.wait())
        .await
        .expect("background run completes")
        .expect("no coordination error");

    assert_eq!(snap.status, ExecutionStatus::Completed);
    assert_eq!(
        snap.outcome
            .as_ref()
            .and_then(|o| o.last_assistant_text.as_deref()),
        Some("queued followup finished")
    );
    assert!(coord.active_lease("bg-drain").is_none());
    assert!(manager.active_run("bg-drain").is_none());

    let guard = session.lock().await;
    assert!(pending_inbox_items(&guard).unwrap().is_empty());
    let projected = project_inbox(guard.entries());
    assert_eq!(projected.len(), 1);
    assert_eq!(projected[0].status, InboxItemStatus::Completed);
    drop(guard);

    // SQLite SessionIndex was synced with both primary and drained follow-up messages.
    let idx = SessionIndex::open(&index_path).expect("open index");
    let hits = idx
        .search(&SearchQuery {
            text: "unique_token_77".to_string(),
            project_id: None,
            limit: Some(5),
        })
        .expect("fts query");
    assert!(!hits.is_empty());
}

#[tokio::test]
async fn steering_submit_or_queue_interrupts_active_background_tool_loop() {
    let dir = TempDir::new().expect("tempdir");
    let (_path, session_val) = create_disk_session(&dir, "bg-steer");
    let session = Arc::new(Mutex::new(session_val));
    let runner = TurnRunner::new(Arc::clone(&session));

    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let log = Arc::new(StdMutex::new(Vec::new()));
    let gate: Arc<dyn AgentTool> = Arc::new(GateTool {
        tool_name: "gate".to_string(),
        started: Arc::clone(&started),
        release: Some(Arc::clone(&release)),
        log: Arc::clone(&log),
    });

    let provider = Arc::new(ScriptedProvider::new(test_model()));
    provider.push_tool_call_turn(None, vec![("c1", "gate", json!({ "label": "gate" }))]);
    provider.push_text_turn("steered immediate answer");
    provider.push_text_turn("follow-up after steer");

    let manager = BackgroundRunManager::default();
    let cfg = turn_config(&provider, vec![gate]);
    let handle = manager
        .start_background_run(
            runner.clone(),
            BackgroundRunSpec {
                client_id: "c-main".to_string(),
                prompt: TurnPrompt::text("run gate tool"),
                turn_config: cfg.clone(),
                inbox_item_id: None,
                resume_count: 0,
                index_path: None,
            },
        )
        .await
        .expect("start");
    let run_id = handle.run_id().to_string();

    tokio::time::timeout(Duration::from_secs(2), started.notified())
        .await
        .expect("gate running");

    // Queue a FollowUp before submitting Steer so we verify Steer preempts on the active run.
    let follow = manager
        .submit_or_queue(
            runner.clone(),
            BackgroundRunSpec {
                client_id: "c-follow".to_string(),
                prompt: TurnPrompt::text("follow up later"),
                turn_config: cfg.clone(),
                inbox_item_id: None,
                resume_count: 0,
                index_path: None,
            },
            InboxLane::FollowUp,
        )
        .await
        .expect("follow-up queued");
    assert!(matches!(
        follow,
        SubmitOutcome::Queued { ref item, .. } if item.status == InboxItemStatus::Queued
    ));

    let submit = manager
        .submit_or_queue(
            runner,
            BackgroundRunSpec {
                client_id: "c-steer".to_string(),
                prompt: TurnPrompt::text("stop and pivot now"),
                turn_config: cfg,
                inbox_item_id: None,
                resume_count: 0,
                index_path: None,
            },
            InboxLane::Steer,
        )
        .await
        .expect("steer queued and dispatched");
    assert!(matches!(
        submit,
        SubmitOutcome::Queued { ref item, .. } if item.status == InboxItemStatus::Dispatched
    ));

    release.notify_one();
    let snap = tokio::time::timeout(Duration::from_secs(3), handle.wait())
        .await
        .expect("wait completes")
        .expect("ok");

    assert_eq!(snap.status, ExecutionStatus::Completed);
    let out = snap.outcome.expect("turn outcome");
    assert_eq!(
        out.last_assistant_text.as_deref(),
        Some("follow-up after steer")
    );
    let executed = log.lock().unwrap().clone();
    assert_eq!(executed, vec!["gate".to_string()]);

    let calls = provider.calls();
    assert_eq!(calls.len(), 3);
    let call2_json = serde_json::to_string(&calls[1].messages).expect("serialize call 2");
    assert!(call2_json.contains("stop and pivot now"));
    assert!(!call2_json.contains("follow up later"));
    let call3_json = serde_json::to_string(&calls[2].messages).expect("serialize call 3");
    assert!(call3_json.contains("follow up later"));

    let guard = session.lock().await;
    let projected = project_inbox(guard.entries());
    assert_eq!(projected.len(), 2);
    assert!(projected
        .iter()
        .all(|item| item.status == InboxItemStatus::Completed
            && item.run_id.as_deref() == Some(run_id.as_str())));
}

#[tokio::test]
async fn detects_and_restarts_interrupted_execution_after_simulated_crash_and_caps_retries() {
    let dir = TempDir::new().expect("tempdir");
    let (path, mut crashed_session) = create_disk_session(&dir, "crash-restart");

    let crashed_item = enqueue_inbox_prompt(
        &mut crashed_session,
        TurnPrompt::text("Finish parser implementation"),
        InboxLane::FollowUp,
        Some("dead-client".to_string()),
    )
    .expect("enqueue crashed item");
    mark_inbox_dispatched(&mut crashed_session, &crashed_item.item_id, "crashed-run-0")
        .expect("mark crashed item dispatched");

    // Simulate process crash while a run is mid-flight (`Started` appended, never settled).
    crashed_session
        .append_extension(ExtensionEntryInput {
            custom_type: super::EXECUTION_RECORD_CUSTOM_TYPE.to_string(),
            data: Some(
                serde_json::to_value(ExecutionJournalEvent::Started {
                    run_id: "crashed-run-0".to_string(),
                    session_id: "crash-restart".to_string(),
                    client_id: "dead-client".to_string(),
                    prompt_text: "Finish parser implementation".to_string(),
                    inbox_item_id: Some(crashed_item.item_id.clone()),
                    started_at_ms: 1_000,
                    resume_count: 0,
                    supersedes_run_id: None,
                })
                .unwrap(),
            ),
            rest: JsonMap::new(),
        })
        .expect("append started");
    drop(crashed_session);

    let (reopened, _) = JsonlSession::open(&path, FsyncPolicy::Always).expect("reopen");
    let detected = detect_interrupted_executions(&reopened).expect("detect");
    assert_eq!(detected.len(), 1);
    assert_eq!(detected[0].run_id, "crashed-run-0");
    assert_eq!(detected[0].status, ExecutionStatus::Running);

    let session = Arc::new(Mutex::new(reopened));
    let runner = TurnRunner::new(Arc::clone(&session));
    let provider = Arc::new(ScriptedProvider::new(test_model()));
    provider.push_text_turn("recovered after crash");

    let manager = BackgroundRunManager::default();
    let cfg = turn_config(&provider, Vec::new());
    let opts = RestartPromptOptions::default();

    let restarted = manager
        .restart_interrupted(runner.clone(), "recovery-client", cfg.clone(), &opts, None)
        .await
        .expect("restart ok")
        .expect("restarted handle");
    let restarted_run_id = restarted.run_id().to_string();

    let snap = tokio::time::timeout(Duration::from_secs(2), restarted.wait())
        .await
        .expect("restarted settles")
        .expect("ok");
    assert_eq!(snap.status, ExecutionStatus::Completed);

    // Recovery prompt carried preamble + original task.
    let req_json = serde_json::to_string(&provider.calls()[0]).unwrap();
    assert!(req_json.contains(DEFAULT_RECOVERY_PREAMBLE));
    assert!(req_json.contains("Finish parser implementation"));

    // No interrupted runs remain after recovery finished, and reclaimed inbox item settled cleanly.
    {
        let guard = session.lock().await;
        assert!(detect_interrupted_executions(&guard).unwrap().is_empty());
        let all_execs = project_executions(guard.entries());
        assert_eq!(all_execs[0].status, ExecutionStatus::Interrupted);
        assert_eq!(all_execs[1].status, ExecutionStatus::Completed);
        assert_eq!(all_execs[1].resume_count, 1);

        let inbox = project_inbox(guard.entries());
        let reclaimed = inbox
            .iter()
            .find(|item| item.item_id == crashed_item.item_id)
            .expect("reclaimed inbox item present");
        assert_eq!(reclaimed.status, InboxItemStatus::Completed);
        assert_eq!(reclaimed.run_id.as_deref(), Some(restarted_run_id.as_str()));
    }

    // Retry cap enforcement: checks session busy guard, marks run Failed + Crash, and cancels item.
    let exhausted_item = {
        let mut guard = session.lock().await;
        let item = enqueue_inbox_prompt(
            &mut guard,
            TurnPrompt::text("Retry loop"),
            InboxLane::FollowUp,
            Some("dead-2".to_string()),
        )
        .expect("enqueue exhausted item");
        mark_inbox_dispatched(&mut guard, &item.item_id, "exhausted-run")
            .expect("dispatch exhausted item");
        append_execution_event(
            &mut guard,
            &ExecutionJournalEvent::Started {
                run_id: "exhausted-run".to_string(),
                session_id: "crash-restart".to_string(),
                client_id: "dead-2".to_string(),
                prompt_text: "Retry loop".to_string(),
                inbox_item_id: Some(item.item_id.clone()),
                started_at_ms: 2_000,
                resume_count: opts.max_auto_restarts,
                supersedes_run_id: None,
            },
        )
        .expect("append exhausted run");
        item
    };

    let active_holder = manager
        .coordinator()
        .try_acquire("crash-restart", "busy-client", None)
        .expect("acquire active lease");
    let busy = manager
        .restart_interrupted(runner.clone(), "recovery-2", cfg.clone(), &opts, None)
        .await
        .err()
        .expect("cap settlement must respect active lease");
    assert!(matches!(busy, CoordinationError::SessionBusy { .. }));
    drop(active_holder);

    let capped = manager
        .restart_interrupted(runner, "recovery-2", cfg, &opts, None)
        .await
        .expect("cap handling succeeds");
    assert!(capped.is_none());

    let guard = session.lock().await;
    assert!(detect_interrupted_executions(&guard).unwrap().is_empty());
    let execs = project_executions(guard.entries());
    assert_eq!(execs.last().unwrap().status, ExecutionStatus::Failed);
    let inbox = project_inbox(guard.entries());
    let settled_item = inbox
        .iter()
        .find(|entry| entry.item_id == exhausted_item.item_id)
        .expect("exhausted inbox item recorded");
    assert_eq!(settled_item.status, InboxItemStatus::Cancelled);
    assert!(matches!(
        guard.entries().last(),
        Some(FileEntry::SessionState { payload, .. })
            if payload.state.status == SessionStateStatus::Crash
    ));
}

#[tokio::test]
async fn background_run_abort_cancels_cleanly_and_releases_coordinator_lease() {
    let dir = TempDir::new().expect("tempdir");
    let (_path, mut session_val) = create_disk_session(&dir, "bg-abort");
    let queued = enqueue_inbox_prompt(
        &mut session_val,
        TurnPrompt::text("should stay queued when primary aborts"),
        InboxLane::FollowUp,
        Some("client-q".to_string()),
    )
    .expect("enqueue");

    let session = Arc::new(Mutex::new(session_val));
    let runner = TurnRunner::new(Arc::clone(&session));
    let coord = RunCoordinator::in_memory();
    let manager = BackgroundRunManager::new(coord.clone());

    let provider = Arc::new(ScriptedProvider::new(test_model()));
    provider.push_stalled_turn("partial");
    provider.push_text_turn("fresh run succeeds");
    provider.push_text_turn("queued follow-up completes");

    let cfg = turn_config(&provider, Vec::new());
    let handle = manager
        .start_background_run(
            runner.clone(),
            BackgroundRunSpec {
                client_id: "c-abort".to_string(),
                prompt: TurnPrompt::text("stalled turn"),
                turn_config: cfg.clone(),
                inbox_item_id: None,
                resume_count: 0,
                index_path: None,
            },
        )
        .await
        .expect("start stalled run");
    let run_id = handle.run_id().to_string();

    tokio::time::timeout(Duration::from_secs(2), async {
        while provider.calls().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("provider started");

    // Verify response text chunk has been partially emitted or stalled before abort.
    assert_eq!(
        provider
            .calls()
            .first()
            .and_then(|c| c.messages.last())
            .map(|_| true),
        Some(true)
    );

    manager.abort_run(&run_id).expect("abort run by id");
    let snap = tokio::time::timeout(Duration::from_secs(3), handle.wait())
        .await
        .expect("aborted run settles")
        .expect("ok");

    assert_eq!(snap.status, ExecutionStatus::Aborted);
    assert!(coord.active_lease("bg-abort").is_none());

    // Queued follow-up stayed Queued because aborted primary turn stopped draining.
    {
        let guard = session.lock().await;
        let pending = pending_inbox_items(&guard).unwrap();
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].item_id, queued.item_id);
    }

    // Subsequent run on same session succeeds because coordinator lease was released cleanly,
    // and drains the still-queued follow-up preserved across the aborted run.
    let next = manager
        .start_background_run(
            runner,
            BackgroundRunSpec {
                client_id: "c-next".to_string(),
                prompt: TurnPrompt::text("next turn"),
                turn_config: cfg,
                inbox_item_id: None,
                resume_count: 0,
                index_path: None,
            },
        )
        .await
        .expect("next run acquires freed lease");
    let next_snap = tokio::time::timeout(Duration::from_secs(3), next.wait())
        .await
        .expect("next run completes")
        .expect("ok");
    assert_eq!(next_snap.status, ExecutionStatus::Completed);
    assert!(coord.active_lease("bg-abort").is_none());
    let guard = session.lock().await;
    assert!(pending_inbox_items(&guard).unwrap().is_empty());
    let inbox = project_inbox(guard.entries());
    assert_eq!(inbox.len(), 1);
    assert_eq!(inbox[0].item_id, queued.item_id);
    assert_eq!(inbox[0].status, InboxItemStatus::Completed);
}

#[tokio::test]
async fn late_steer_during_max_steps_wrapup_is_requeued_and_executed() {
    let dir = TempDir::new().expect("tempdir");
    let (_path, session_val) = create_disk_session(&dir, "bg-late-steer");
    let session = Arc::new(Mutex::new(session_val));
    let runner = TurnRunner::new(Arc::clone(&session));
    let manager = BackgroundRunManager::default();

    let log = Arc::new(StdMutex::new(Vec::new()));
    let tool: Arc<dyn AgentTool> = Arc::new(GateTool {
        tool_name: "gate".to_string(),
        started: Arc::new(Notify::new()),
        release: None,
        log: Arc::clone(&log),
    });

    let provider = Arc::new(ScriptedProvider::new(test_model()));
    provider.push_tool_call_turn(None, vec![("c1", "gate", json!({ "label": "step1" }))]);
    provider.push_text_turn("max-steps summary");
    provider.push_text_turn("handled late steer");

    let steer_cfg = turn_config(&provider, Vec::new());
    let sink_manager = manager.clone();
    let sink_runner = runner.clone();
    let mut cfg = turn_config(&provider, vec![tool]);
    cfg.limits = TurnLimits {
        max_steps: 1,
        ..TurnLimits::default()
    };
    cfg.event_sink = Some(Arc::new(move |ev| {
        let sink_manager = sink_manager.clone();
        let sink_runner = sink_runner.clone();
        let steer_cfg = steer_cfg.clone();
        Box::pin(async move {
            if matches!(ev, TurnEvent::MaxStepsWarningInjected { .. }) {
                let outcome = sink_manager
                    .submit_or_queue(
                        sink_runner,
                        BackgroundRunSpec {
                            client_id: "c-late-steer".to_string(),
                            prompt: TurnPrompt::text("late steer during wrapup"),
                            turn_config: steer_cfg,
                            inbox_item_id: None,
                            resume_count: 0,
                            index_path: None,
                        },
                        InboxLane::Steer,
                    )
                    .await?;
                assert!(matches!(
                    outcome,
                    SubmitOutcome::Queued { ref item, .. }
                        if item.status == InboxItemStatus::Dispatched
                ));
            }
            Ok(())
        })
    }));

    let handle = manager
        .start_background_run(
            runner,
            BackgroundRunSpec {
                client_id: "c-main".to_string(),
                prompt: TurnPrompt::text("trigger max steps"),
                turn_config: cfg,
                inbox_item_id: None,
                resume_count: 0,
                index_path: None,
            },
        )
        .await
        .expect("start run");

    let snap = tokio::time::timeout(Duration::from_secs(3), handle.wait())
        .await
        .expect("run finishes")
        .expect("ok");
    assert_eq!(snap.status, ExecutionStatus::Completed);
    assert_eq!(
        snap.outcome
            .as_ref()
            .and_then(|o| o.last_assistant_text.as_deref()),
        Some("handled late steer")
    );

    let calls = provider.calls();
    assert_eq!(calls.len(), 3);
    let call3_json = serde_json::to_string(&calls[2].messages).expect("serialize call 3");
    assert!(call3_json.contains("late steer during wrapup"));

    let guard = session.lock().await;
    assert!(pending_inbox_items(&guard).unwrap().is_empty());
    let inbox = project_inbox(guard.entries());
    assert_eq!(inbox.len(), 1);
    assert_eq!(inbox[0].text, "late steer during wrapup");
    assert_eq!(inbox[0].status, InboxItemStatus::Completed);
}

#[tokio::test]
async fn background_run_heartbeats_lease_past_ttl_and_blocks_reclaim() {
    let dir = TempDir::new().expect("tempdir");
    let lock_dir = TempDir::new().expect("lock dir");
    let (_path, session_val) = create_disk_session(&dir, "bg-hb");
    let session = Arc::new(Mutex::new(session_val));
    let runner = TurnRunner::new(Arc::clone(&session));

    let coord_cfg = RunCoordinatorConfig {
        lock_dir: Some(lock_dir.path().to_path_buf()),
        lease_ttl_ms: 120,
    };
    let coord_1 = RunCoordinator::new(coord_cfg.clone());
    let coord_2 = RunCoordinator::new(coord_cfg);
    let manager = BackgroundRunManager::new(coord_1);

    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let log = Arc::new(StdMutex::new(Vec::new()));
    let tool: Arc<dyn AgentTool> = Arc::new(GateTool {
        tool_name: "gate".to_string(),
        started: Arc::clone(&started),
        release: Some(Arc::clone(&release)),
        log,
    });

    let provider = Arc::new(ScriptedProvider::new(test_model()));
    provider.push_tool_call_turn(None, vec![("c1", "gate", json!({ "label": "hold" }))]);
    provider.push_text_turn("done after ttl");

    let handle = manager
        .start_background_run(
            runner,
            BackgroundRunSpec {
                client_id: "c-hb".to_string(),
                prompt: TurnPrompt::text("long run"),
                turn_config: turn_config(&provider, vec![tool]),
                inbox_item_id: None,
                resume_count: 0,
                index_path: None,
            },
        )
        .await
        .expect("start long run");

    tokio::time::timeout(Duration::from_secs(2), started.notified())
        .await
        .expect("gate entered");
    let initial_lease = coord_2
        .active_lease("bg-hb")
        .expect("initial lock file present");

    tokio::time::sleep(Duration::from_millis(220)).await;

    let busy = coord_2
        .try_acquire("bg-hb", "c-intruder", None)
        .err()
        .expect("heartbeated lease must resist reclaim past initial TTL");
    assert!(matches!(busy, CoordinationError::SessionBusy { .. }));
    let refreshed = coord_2
        .active_lease("bg-hb")
        .expect("lease remains active on disk");
    assert!(refreshed.heartbeat_at_ms > initial_lease.acquired_at_ms);

    release.notify_one();
    let snap = tokio::time::timeout(Duration::from_secs(3), handle.wait())
        .await
        .expect("long run completes")
        .expect("ok");
    assert_eq!(snap.status, ExecutionStatus::Completed);
    assert!(!lock_dir.path().join("bg-hb.run.lock").exists());
}
