use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use resec_agent::abort::AbortSignal;
use resec_agent::agent::QueueMode;
use resec_agent::scripted::{ScriptStep, ScriptedProvider, ScriptedTurn};
use resec_agent::stream::AssistantMessageEvent;
use resec_agent::types::{
    AgentTool, AgentToolResult, AgentToolUpdateCallback, AssistantContent, AssistantMessage,
    Message, Model, StopReason, TextContent, ThinkingLevel, ToolExecutionMode, Usage, UsageCost,
};
use resec_agent::BoxFut;
use resec_store::index::SessionIndex;
use resec_store::jsonl::{read_jsonl_tolerant, FsyncPolicy, JsonlSession, NewSessionParams};
use resec_types::session::FileEntry;
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::sync::{Barrier, Mutex};

use super::{
    TurnConfig, TurnControl, TurnError, TurnEvent, TurnLimits, TurnPrompt, TurnRunner,
    TurnStopReason, CONTINUE_AFTER_OUTPUT_LIMIT_PROMPT, MAX_STEPS_PROMPT,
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

fn base_config(provider: &Arc<ScriptedProvider>, tools: Vec<Arc<dyn AgentTool>>) -> TurnConfig {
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

fn create_test_session(dir: &TempDir) -> (std::path::PathBuf, Arc<Mutex<JsonlSession>>) {
    let path = dir.path().join("session.jsonl");
    let session = JsonlSession::create(
        &path,
        NewSessionParams {
            cwd: dir.path().to_string_lossy().into_owned(),
            ..NewSessionParams::default()
        },
        FsyncPolicy::Never,
    )
    .expect("create test session");
    (path, Arc::new(Mutex::new(session)))
}

struct BarrierTool {
    tool_name: String,
    mode: Option<ToolExecutionMode>,
    barrier: Option<Arc<Barrier>>,
    log: Arc<StdMutex<Vec<String>>>,
    on_start: Option<Arc<dyn Fn() + Send + Sync>>,
}

impl AgentTool for BarrierTool {
    fn name(&self) -> &str {
        &self.tool_name
    }

    fn description(&self) -> &'static str {
        "Test tool coordinating ordering or concurrency."
    }

    fn parameters(&self) -> &Value {
        static SCHEMA: std::sync::OnceLock<Value> = std::sync::OnceLock::new();
        SCHEMA.get_or_init(|| {
            json!({
                "type": "object",
                "properties": { "label": { "type": "string" } },
                "required": ["label"]
            })
        })
    }

    fn execution_mode(&self) -> Option<ToolExecutionMode> {
        self.mode
    }

    fn execute(
        self: Arc<Self>,
        _tool_call_id: String,
        params: Value,
        _signal: AbortSignal,
        _on_update: AgentToolUpdateCallback,
    ) -> BoxFut<'static, anyhow::Result<AgentToolResult>> {
        Box::pin(async move {
            let label = params["label"].as_str().unwrap_or("unlabeled").to_string();
            if let Some(callback) = &self.on_start {
                callback();
            }
            self.log
                .lock()
                .unwrap()
                .push(format!("start:{}:{label}", self.tool_name));
            if let Some(barrier) = &self.barrier {
                tokio::time::timeout(Duration::from_secs(2), barrier.wait())
                    .await
                    .expect("parallel tools must overlap at barrier");
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
            self.log
                .lock()
                .unwrap()
                .push(format!("end:{}:{label}", self.tool_name));
            Ok(AgentToolResult::text(format!(
                "done:{}:{label}",
                self.tool_name
            )))
        })
    }
}

fn length_truncated_turn(model: &Model, partial_text: &str) -> ScriptedTurn {
    let message = AssistantMessage {
        content: vec![AssistantContent::Text(TextContent {
            text: partial_text.to_string(),
            text_signature: None,
        })],
        api: model.api.clone(),
        provider: model.provider.clone(),
        model: model.id.clone(),
        response_model: None,
        response_id: None,
        diagnostics: None,
        usage: Usage::zero(),
        stop_reason: StopReason::Length,
        stop_reason_raw: Some("max_tokens".to_string()),
        error_message: None,
        timestamp: 1_700_000_000_000,
    };
    let steps = vec![
        ScriptStep::Event(Box::new(AssistantMessageEvent::Start {
            partial: message.clone(),
        })),
        ScriptStep::Event(Box::new(AssistantMessageEvent::Done {
            reason: StopReason::Length,
            message,
        })),
    ];
    ScriptedTurn::Events(steps)
}

#[tokio::test]
async fn basic_turn_streams_persists_to_jsonl_and_updates_index() {
    let dir = TempDir::new().expect("tempdir");
    let (session_path, session) = create_test_session(&dir);
    let runner = TurnRunner::new(Arc::clone(&session));
    let provider = Arc::new(ScriptedProvider::new(test_model()));
    provider.push_text_turn("Hello from the scripted model.");

    let events = Arc::new(StdMutex::new(Vec::<String>::new()));
    let events_ref = Arc::clone(&events);
    let mut config = base_config(&provider, Vec::new());
    config.event_sink = Some(Arc::new(move |ev| {
        let events_ref = Arc::clone(&events_ref);
        Box::pin(async move {
            let tag = match ev {
                TurnEvent::TurnStarted { .. } => "TurnStarted",
                TurnEvent::PromptAdmitted { .. } => "PromptAdmitted",
                TurnEvent::Agent(_) => "Agent",
                TurnEvent::MaxStepsWarningInjected { .. } => "MaxStepsWarningInjected",
                TurnEvent::MessagePersisted { .. } => "MessagePersisted",
                TurnEvent::TurnCompleted { .. } => "TurnCompleted",
            };
            events_ref.lock().unwrap().push(tag.to_string());
            Ok(())
        })
    }));

    let control = TurnControl::new();
    let mut index = SessionIndex::in_memory().expect("in-memory index");
    let outcome = runner
        .run_turn(&config, TurnPrompt::text("hi"), &control, Some(&mut index))
        .await
        .expect("turn succeeds");

    assert_eq!(outcome.stop_reason, TurnStopReason::Completed);
    assert_eq!(outcome.steps_executed, 1);
    assert!(!outcome.max_steps_finalized);
    assert_eq!(outcome.appended_entry_ids.len(), 2);
    assert_eq!(
        outcome.last_assistant_text.as_deref(),
        Some("Hello from the scripted model.")
    );

    let report = read_jsonl_tolerant(&session_path).expect("read persisted JSONL");
    assert_eq!(report.entries.len(), 2);
    let indexed = index
        .get_session(&report.header.id)
        .expect("index query")
        .expect("session indexed");
    assert_eq!(indexed.message_count, 2);

    let recorded = events.lock().unwrap().clone();
    assert_eq!(recorded.first().map(String::as_str), Some("TurnStarted"));
    assert_eq!(recorded.last().map(String::as_str), Some("TurnCompleted"));
    assert_eq!(
        recorded
            .iter()
            .filter(|t| t.as_str() == "MessagePersisted")
            .count(),
        2
    );
}

#[tokio::test]
async fn parallel_independent_tools_run_concurrently_and_sequential_tool_serializes() {
    // Part 1: Two independent tools under Parallel mode meet at a Barrier(2).
    let dir = TempDir::new().expect("tempdir");
    let (_, session) = create_test_session(&dir);
    let runner = TurnRunner::new(session);

    let par_log = Arc::new(StdMutex::new(Vec::new()));
    let barrier = Arc::new(Barrier::new(2));
    let tool_a: Arc<dyn AgentTool> = Arc::new(BarrierTool {
        tool_name: "tool_a".to_string(),
        mode: Some(ToolExecutionMode::Parallel),
        barrier: Some(Arc::clone(&barrier)),
        log: Arc::clone(&par_log),
        on_start: None,
    });
    let tool_b: Arc<dyn AgentTool> = Arc::new(BarrierTool {
        tool_name: "tool_b".to_string(),
        mode: Some(ToolExecutionMode::Parallel),
        barrier: Some(barrier),
        log: Arc::clone(&par_log),
        on_start: None,
    });

    let provider = Arc::new(ScriptedProvider::new(test_model()));
    provider.push_tool_call_turn(
        None,
        vec![
            ("c1", "tool_a", json!({"label": "first"})),
            ("c2", "tool_b", json!({"label": "second"})),
        ],
    );
    provider.push_text_turn("Parallel batch finished.");

    let config = base_config(&provider, vec![tool_a, tool_b]);
    let outcome = runner
        .run_turn(
            &config,
            TurnPrompt::text("run both"),
            &TurnControl::new(),
            None,
        )
        .await
        .expect("parallel turn succeeds");
    assert_eq!(outcome.stop_reason, TurnStopReason::Completed);
    assert_eq!(outcome.steps_executed, 2);

    let par_events = par_log.lock().unwrap().clone();
    assert_eq!(par_events.len(), 4);
    assert!(
        par_events[..2].iter().all(|e| e.starts_with("start:")),
        "both parallel tools must start before either completes: {par_events:?}"
    );

    // Part 2: Presence of a Sequential tool forces sequential batch ordering.
    let seq_dir = TempDir::new().expect("seq tempdir");
    let (_, seq_session) = create_test_session(&seq_dir);
    let seq_runner = TurnRunner::new(seq_session);
    let seq_log = Arc::new(StdMutex::new(Vec::new()));
    let seq_a: Arc<dyn AgentTool> = Arc::new(BarrierTool {
        tool_name: "seq_a".to_string(),
        mode: Some(ToolExecutionMode::Sequential),
        barrier: None,
        log: Arc::clone(&seq_log),
        on_start: None,
    });
    let par_tail: Arc<dyn AgentTool> = Arc::new(BarrierTool {
        tool_name: "par_tail".to_string(),
        mode: Some(ToolExecutionMode::Parallel),
        barrier: None,
        log: Arc::clone(&seq_log),
        on_start: None,
    });

    let seq_provider = Arc::new(ScriptedProvider::new(test_model()));
    seq_provider.push_tool_call_turn(
        None,
        vec![
            ("s1", "seq_a", json!({"label": "one"})),
            ("s2", "par_tail", json!({"label": "two"})),
        ],
    );
    seq_provider.push_text_turn("Sequential batch finished.");

    let seq_config = base_config(&seq_provider, vec![seq_a, par_tail]);
    seq_runner
        .run_turn(
            &seq_config,
            TurnPrompt::text("run sequential"),
            &TurnControl::new(),
            None,
        )
        .await
        .expect("sequential turn succeeds");

    assert_eq!(
        *seq_log.lock().unwrap(),
        vec![
            "start:seq_a:one",
            "end:seq_a:one",
            "start:par_tail:two",
            "end:par_tail:two",
        ]
    );
}

#[tokio::test]
async fn max_steps_disables_tools_and_injects_text_only_wrap_up() {
    let dir = TempDir::new().expect("tempdir");
    let (session_path, session) = create_test_session(&dir);
    let runner = TurnRunner::new(session);

    let log = Arc::new(StdMutex::new(Vec::new()));
    let worker: Arc<dyn AgentTool> = Arc::new(BarrierTool {
        tool_name: "worker".to_string(),
        mode: Some(ToolExecutionMode::Sequential),
        barrier: None,
        log,
        on_start: None,
    });

    let provider = Arc::new(ScriptedProvider::new(test_model()));
    // Step 1 & Step 2 both request tools; max_steps == 2 forces wrap-up on Step 3.
    provider.push_tool_call_turn(None, vec![("t1", "worker", json!({"label": "s1"}))]);
    provider.push_tool_call_turn(None, vec![("t2", "worker", json!({"label": "s2"}))]);
    provider.push_text_turn("Reached step cap; here is the summary.");

    let warning_seen = Arc::new(StdMutex::new(None));
    let warning_ref = Arc::clone(&warning_seen);
    let mut config = base_config(&provider, vec![worker]);
    config.limits.max_steps = 2;
    config.event_sink = Some(Arc::new(move |ev| {
        let warning_ref = Arc::clone(&warning_ref);
        Box::pin(async move {
            if let TurnEvent::MaxStepsWarningInjected { step, max_steps } = ev {
                *warning_ref.lock().unwrap() = Some((step, max_steps));
            }
            Ok(())
        })
    }));

    let outcome = runner
        .run_turn(
            &config,
            TurnPrompt::text("loop tools"),
            &TurnControl::new(),
            None,
        )
        .await
        .expect("max steps wraps up cleanly");

    assert_eq!(outcome.stop_reason, TurnStopReason::MaxStepsReached);
    assert!(outcome.max_steps_finalized);
    assert_eq!(outcome.steps_executed, 3);
    assert_eq!(*warning_seen.lock().unwrap(), Some((2, 2)));
    assert_eq!(
        outcome.last_assistant_text.as_deref(),
        Some("Reached step cap; here is the summary.")
    );

    let calls = provider.calls();
    assert_eq!(calls.len(), 3);
    assert!(!calls[0].tools.is_empty());
    assert!(
        calls[2].tools.is_empty(),
        "final max-steps wrap-up request must expose zero tools"
    );
    let last_msg = calls[2].messages.last().expect("wrap-up message");
    match last_msg {
        Message::User(user) => {
            let raw = serde_json::to_string(&user.content).expect("serialize content");
            assert!(
                raw.contains("Maximum execution steps reached"),
                "expected MAX_STEPS_PROMPT in wrap-up request, got: {raw}"
            );
        }
        other => panic!("expected synthetic user wrap-up prompt, got {other:?}"),
    }

    // Durable JSONL must NOT contain synthetic MAX_STEPS_PROMPT rows.
    let report = read_jsonl_tolerant(&session_path).expect("read persisted JSONL");
    let raw_entries = serde_json::to_string(&report.entries).expect("serialize entries");
    assert!(!raw_entries.contains(MAX_STEPS_PROMPT));
    // Initial user + 2*(assistant + toolResult) + final assistant summary = 6 rows.
    assert_eq!(report.entries.len(), 6);
}

#[tokio::test]
async fn steering_interrupts_tool_loop_and_follow_up_runs_after_completion() {
    let dir = TempDir::new().expect("tempdir");
    let (session_path, session) = create_test_session(&dir);
    let runner = TurnRunner::new(session);
    let control = TurnControl::new();

    let steer_control = control.clone();
    let follow_control = control.clone();
    let trigger_tool: Arc<dyn AgentTool> = Arc::new(BarrierTool {
        tool_name: "trigger".to_string(),
        mode: Some(ToolExecutionMode::Sequential),
        barrier: None,
        log: Arc::new(StdMutex::new(Vec::new())),
        on_start: Some(Arc::new(move || {
            steer_control.steer("steer right now");
            follow_control.follow_up("follow up after");
        })),
    });

    let provider = Arc::new(ScriptedProvider::new(test_model()));
    provider.push_tool_call_turn(None, vec![("c1", "trigger", json!({"label": "go"}))]);
    provider.push_text_turn("Handled steering instruction.");
    provider.push_text_turn("Handled follow-up instruction.");

    let admitted = Arc::new(StdMutex::new(Vec::new()));
    let admitted_ref = Arc::clone(&admitted);
    let mut config = base_config(&provider, vec![trigger_tool]);
    config.event_sink = Some(Arc::new(move |ev| {
        let admitted_ref = Arc::clone(&admitted_ref);
        Box::pin(async move {
            if let TurnEvent::PromptAdmitted { lane, text } = ev {
                admitted_ref.lock().unwrap().push((lane, text));
            }
            Ok(())
        })
    }));

    let outcome = runner
        .run_turn(&config, TurnPrompt::text("initial task"), &control, None)
        .await
        .expect("steering and follow-up succeed");

    assert_eq!(outcome.stop_reason, TurnStopReason::Completed);
    assert_eq!(outcome.steered_count, 1);
    assert_eq!(outcome.follow_up_count, 1);
    assert_eq!(outcome.steps_executed, 3);
    assert_eq!(
        outcome.last_assistant_text.as_deref(),
        Some("Handled follow-up instruction.")
    );
    assert_eq!(
        *admitted.lock().unwrap(),
        vec![
            (None, "initial task".to_string()),
            (
                Some(super::PromptQueueLane::Steer),
                "steer right now".to_string()
            ),
            (
                Some(super::PromptQueueLane::FollowUp),
                "follow up after".to_string()
            ),
        ]
    );

    let calls = provider.calls();
    assert_eq!(calls.len(), 3);
    let call2_json = serde_json::to_string(&calls[1].messages).expect("serialize call 2");
    assert!(call2_json.contains("steer right now"));
    assert!(!call2_json.contains("follow up after"));
    let call3_json = serde_json::to_string(&calls[2].messages).expect("serialize call 3");
    assert!(call3_json.contains("follow up after"));

    let report = read_jsonl_tolerant(&session_path).expect("read JSONL");
    assert_eq!(report.entries.len(), 7);
}

#[tokio::test]
async fn abort_cancels_stalled_stream_and_preserves_prior_persisted_steps() {
    let dir = TempDir::new().expect("tempdir");
    let (session_path, session) = create_test_session(&dir);
    let runner = TurnRunner::new(session);
    let control = TurnControl::new();

    let step1_tool: Arc<dyn AgentTool> = Arc::new(BarrierTool {
        tool_name: "quick".to_string(),
        mode: Some(ToolExecutionMode::Sequential),
        barrier: None,
        log: Arc::new(StdMutex::new(Vec::new())),
        on_start: None,
    });

    let provider = Arc::new(ScriptedProvider::new(test_model()));
    provider.push_tool_call_turn(None, vec![("c1", "quick", json!({"label": "step1"}))]);
    provider.push_stalled_turn("partial before abort");

    let abort_handle = control.clone();
    let turn_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut config = base_config(&provider, vec![step1_tool]);
    config.event_sink = Some(Arc::new(move |ev| {
        let abort_handle = abort_handle.clone();
        let turn_count = Arc::clone(&turn_count);
        Box::pin(async move {
            if matches!(
                &ev,
                TurnEvent::Agent(inner)
                    if matches!(**inner, resec_agent::types::AgentEvent::TurnStart)
            ) {
                let n = turn_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
                if n == 2 {
                    // Cancel deterministically once step 2 starts after step 1 persisted.
                    tokio::spawn(async move {
                        tokio::time::sleep(Duration::from_millis(25)).await;
                        abort_handle.abort();
                    });
                }
            }
            Ok(())
        })
    }));

    let outcome = runner
        .run_turn(
            &config,
            TurnPrompt::text("start then abort"),
            &control,
            None,
        )
        .await
        .expect("abort resolves into TurnOutcome");

    assert_eq!(outcome.stop_reason, TurnStopReason::Aborted);
    let report = read_jsonl_tolerant(&session_path).expect("read JSONL");
    // Step 1's user + assistant + tool_result rows must be durably on disk.
    assert!(
        report.entries.len() >= 3,
        "expected step 1 persisted entries on disk, got {}",
        report.entries.len()
    );
    assert!(matches!(report.entries[0], FileEntry::Message { .. }));
}

#[tokio::test]
async fn output_limit_continuation_and_busy_or_invalid_config_guards() {
    let dir = TempDir::new().expect("tempdir");
    let (session_path, session) = create_test_session(&dir);
    let runner = TurnRunner::new(session);

    // 1. max_steps == 0 fails with InvalidConfig.
    let invalid_provider = Arc::new(ScriptedProvider::new(test_model()));
    let mut invalid_cfg = base_config(&invalid_provider, Vec::new());
    invalid_cfg.limits.max_steps = 0;
    let err = runner
        .run_turn(
            &invalid_cfg,
            TurnPrompt::text("x"),
            &TurnControl::new(),
            None,
        )
        .await
        .expect_err("zero max_steps rejected");
    assert!(matches!(err, TurnError::InvalidConfig { .. }));

    // 2. Output limit exhaustion after 1 continuation when still hitting Length.
    let len_provider = Arc::new(ScriptedProvider::new(test_model()));
    len_provider.push_turn(length_truncated_turn(&test_model(), "part 1 "));
    len_provider.push_turn(length_truncated_turn(&test_model(), "part 2 "));
    let len_cfg = base_config(&len_provider, Vec::new());
    let exhausted = runner
        .run_turn(
            &len_cfg,
            TurnPrompt::text("write long"),
            &TurnControl::new(),
            None,
        )
        .await
        .expect("exhausted returns outcome");
    assert_eq!(exhausted.stop_reason, TurnStopReason::OutputLimitExhausted);
    assert_eq!(exhausted.steps_executed, 2);

    let len_calls = len_provider.calls();
    assert_eq!(len_calls.len(), 2);
    let second_req = serde_json::to_string(&len_calls[1].messages).expect("serialize req");
    assert!(
        second_req.contains("output token limit"),
        "expected CONTINUE_AFTER_OUTPUT_LIMIT_PROMPT in continuation request: {second_req}"
    );
    let persisted = read_jsonl_tolerant(&session_path).expect("read JSONL");
    let persisted_raw = serde_json::to_string(&persisted.entries).expect("serialize entries");
    assert!(!persisted_raw.contains(CONTINUE_AFTER_OUTPUT_LIMIT_PROMPT));

    // 3. Successful output-limit continuation finishes Completed.
    let ok_dir = TempDir::new().expect("ok tempdir");
    let (_, ok_session) = create_test_session(&ok_dir);
    let ok_runner = TurnRunner::new(ok_session);
    let ok_provider = Arc::new(ScriptedProvider::new(test_model()));
    ok_provider.push_turn(length_truncated_turn(&test_model(), "first half"));
    ok_provider.push_text_turn("second half complete.");
    let ok_cfg = base_config(&ok_provider, Vec::new());
    let completed = ok_runner
        .run_turn(
            &ok_cfg,
            TurnPrompt::text("finish"),
            &TurnControl::new(),
            None,
        )
        .await
        .expect("continuation completes");
    assert_eq!(completed.stop_reason, TurnStopReason::Completed);
    assert_eq!(completed.steps_executed, 2);

    // 4. Concurrent run_turn returns TurnError::Busy.
    let busy_dir = TempDir::new().expect("busy tempdir");
    let (_, busy_session) = create_test_session(&busy_dir);
    let busy_runner = Arc::new(TurnRunner::new(busy_session));
    let busy_control = TurnControl::new();
    let started_notify = Arc::new(tokio::sync::Notify::new());
    let notify_sink = Arc::clone(&started_notify);

    let busy_provider = Arc::new(ScriptedProvider::new(test_model()));
    busy_provider.push_stalled_turn("holding runner lock");
    let mut busy_cfg = base_config(&busy_provider, Vec::new());
    busy_cfg.event_sink = Some(Arc::new(move |ev| {
        let notify_sink = Arc::clone(&notify_sink);
        Box::pin(async move {
            if matches!(ev, TurnEvent::TurnStarted { .. }) {
                notify_sink.notify_waiters();
            }
            Ok(())
        })
    }));

    let task_runner = Arc::clone(&busy_runner);
    let task_control = busy_control.clone();
    let first_handle = tokio::spawn(async move {
        task_runner
            .run_turn(&busy_cfg, TurnPrompt::text("slow"), &task_control, None)
            .await
    });
    started_notify.notified().await;
    while !busy_runner.is_running() {
        tokio::task::yield_now().await;
    }

    let second_cfg = base_config(&busy_provider, Vec::new());
    let busy_err = busy_runner
        .run_turn(
            &second_cfg,
            TurnPrompt::text("concurrent"),
            &TurnControl::new(),
            None,
        )
        .await
        .expect_err("second concurrent turn must fail with Busy");
    assert!(matches!(busy_err, TurnError::Busy));

    busy_control.abort();
    let _ = first_handle.await.expect("first task joined");
}
