//! Phase P04 exit-gate end-to-end golden replay tests verifying:
//! 1. Durable session persistence, reopen/resume, SQLite FTS5 index rebuild, and `resec-core::stats`
//! 2. Session fork/move, `/btw` non-mutating side questions, sanitized bundle export/import, and HTML export
//! 3. Per-turn workspace snapshots, staged revert/commit/clear, `/undo`/`/redo`, and file diffs
//! 4. Non-destructive tool-result pruning, durable compaction + lifecycle events, and full history recovery
//! 5. Crash recovery: torn tail repair, stale `.run.lock` reclamation, interrupted restart, follow-up drain, and retry cap

#![forbid(unsafe_code)]

use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use base64::Engine as _;
use serde_json::{json, Value};
use tempfile::TempDir;
use tokio::sync::Mutex;

use resec_agent::abort::AbortSignal;
use resec_agent::agent::QueueMode;
use resec_agent::scripted::{text_turn_steps, ScriptStep, ScriptedProvider, ScriptedTurn};
use resec_agent::stream::AssistantMessageEvent;
use resec_agent::types::{
    AgentTool, AgentToolResult, AgentToolUpdateCallback, AssistantContent, Message, Model,
    ThinkingLevel, ToolExecutionMode, Usage, UsageCost,
};
use resec_agent::BoxFut;
use resec_core::session::build_session_context;
use resec_core::session::fork_move::{
    export_session_bundle_to_file, export_session_html, fork_session_at_message,
    import_session_bundle_from_file, move_session, ConflictPolicy, ForkRequest, HtmlExportOptions,
    ImportRequest, MoveRequest, SanitizeMode, SESSION_BUNDLE_VERSION, SESSION_MOVED_CUSTOM_TYPE,
};
use resec_core::session::revert::{
    parse_revert_command, RevertCommand, RevertError, RevertMessageRole, RevertStore,
    RevertTurnRecord, StageMode,
};
use resec_core::session_engine::compaction::{
    check_threshold_compaction, compact_jsonl_session, prune_tool_results,
    recover_history_before_compaction, recover_session_history, CompactionEndStatus,
    CompactionError, CompactionEvent, CompactionEventSink, CompactionReason, CompactionRunOptions,
    CompactionRunOutcome, CompactionSettings, CompactionSummarizer, SummaryCallKind,
    SummaryCallRequest, ToolResultPruneConfig, PRUNED_TOOL_OUTPUT_PLACEHOLDER,
};
use resec_core::session_engine::compaction_exec::SummarySlice;
use resec_core::session_engine::context::{
    assemble_session_context, SessionContextRequest, SessionEnvironmentStore, SessionRoleConfig,
};
use resec_core::session_engine::inbox_background::{
    detect_interrupted_executions, enqueue_inbox_prompt, pending_inbox_items, project_executions,
    BackgroundRunManager, ExecutionStatus, InboxLane, RestartPromptOptions, RunCoordinator,
    RunCoordinatorConfig, RunLeaseMetadata, DEFAULT_RECOVERY_PREAMBLE,
    EXECUTION_RECORD_CUSTOM_TYPE,
};
use resec_core::session_engine::side_question::{
    parse_btw_command, BtwCommand, SideQuestionRequest, SideQuestionSink, SideQuestionStatus,
    SideQuestionThread,
};
use resec_core::session_engine::turn::{
    TurnConfig, TurnControl, TurnLimits, TurnPrompt, TurnRunner, TurnStopReason,
};
use resec_core::stats::{
    collect_stats, format_stats_json, format_stats_text, StatsFormatOptions, StatsQuery,
    StatsSource, StatsSyncMode,
};
use resec_store::index::{SearchQuery, SessionIndex, SessionRecord};
use resec_store::jsonl::{
    repair_jsonl_file, DamageFlags, ExtensionEntryInput, FsyncPolicy, JsonlSession,
    NewSessionParams,
};
use resec_types::ai::{
    AssistantContentBlock as WireAssistantBlock, AssistantMessage as WireAssistantMessage,
    Model as WireModel, ModelThinkingLevel, StopReason as WireStopReason,
    TextContent as WireTextContent, ToolCall as WireToolCall, ToolResultMessage,
    Usage as WireUsage, UsageCost as WireUsageCost, UserContent, UserContentBlock, UserMessage,
};
use resec_types::session::{AgentMessage as SessionAgentMessage, FileEntry};
use resec_types::JsonMap;

fn test_loop_model() -> Model {
    Model {
        id: "claude-golden".to_string(),
        name: "Claude Golden".to_string(),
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
        model: test_loop_model(),
        system_prompt: "You are the P04 golden test harness.".to_string(),
        tools,
        thinking_level: ThinkingLevel::Off,
        service_tier: None,
        temperature: None,
        max_tokens: None,
        api_key: Some("sk-test-golden-harness".to_string()),
        limits: TurnLimits::default(),
        steering_mode: QueueMode::OneAtATime,
        follow_up_mode: QueueMode::OneAtATime,
        before_tool_call: None,
        after_tool_call: None,
        stream_fn: Some(provider.stream_fn()),
        event_sink: None,
    }
}

fn text_turn_with_usage(
    model: &Model,
    text: &str,
    input: u64,
    output: u64,
    total_cost: f64,
) -> ScriptedTurn {
    let mut steps = text_turn_steps(model, text);
    for step in &mut steps {
        if let ScriptStep::Event(event) = step {
            if let AssistantMessageEvent::Done { message, .. } = &mut **event {
                message.usage = Usage {
                    input,
                    output,
                    cache_read: 0,
                    cache_write: 0,
                    total_tokens: input + output,
                    cost: UsageCost {
                        input: total_cost * 0.4,
                        output: total_cost * 0.6,
                        cache_read: 0.0,
                        cache_write: 0.0,
                        total: total_cost,
                    },
                };
            }
        }
    }
    ScriptedTurn::Events(steps)
}

struct CountingEchoTool {
    calls: Arc<AtomicUsize>,
}

impl AgentTool for CountingEchoTool {
    fn name(&self) -> &'static str {
        "echo"
    }

    fn description(&self) -> &'static str {
        "Deterministic echo tool for exit-gate verification."
    }

    fn parameters(&self) -> &Value {
        static SCHEMA: std::sync::OnceLock<Value> = std::sync::OnceLock::new();
        SCHEMA.get_or_init(|| {
            json!({
                "type": "object",
                "properties": { "note": { "type": "string" } },
                "required": ["note"]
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
            self.calls.fetch_add(1, Ordering::SeqCst);
            let note = params["note"].as_str().unwrap_or("");
            Ok(AgentToolResult::text(format!("echoed:{note}")))
        })
    }
}

fn extract_context_texts(messages: &[Message]) -> String {
    let mut joined = String::new();
    for msg in messages {
        match msg {
            Message::User(user) => match &user.content {
                resec_agent::types::UserContent::Text(text) => {
                    joined.push_str(text);
                    joined.push('\n');
                }
                resec_agent::types::UserContent::Parts(parts) => {
                    for part in parts {
                        if let resec_agent::types::UserPart::Text(t) = part {
                            joined.push_str(&t.text);
                            joined.push('\n');
                        }
                    }
                }
            },
            Message::Assistant(asst) => {
                for block in &asst.content {
                    if let AssistantContent::Text(t) = block {
                        joined.push_str(&t.text);
                        joined.push('\n');
                    }
                }
            }
            Message::ToolResult(tool_res) => {
                for part in &tool_res.content {
                    if let resec_agent::types::ToolResultContent::Text(t) = part {
                        joined.push_str(&t.text);
                        joined.push('\n');
                    }
                }
            }
        }
    }
    joined
}

fn new_disk_session(
    path: &Path,
    cwd: &Path,
    explicit_id: Option<&str>,
) -> Arc<Mutex<JsonlSession>> {
    let session = JsonlSession::create(
        path,
        NewSessionParams {
            id: explicit_id.map(str::to_string),
            cwd: cwd.to_string_lossy().into_owned(),
            ..NewSessionParams::default()
        },
        FsyncPolicy::Never,
    )
    .expect("create JSONL session");
    Arc::new(Mutex::new(session))
}

async fn verify_context_prefix_stability(
    workspace: &Path,
    agent_dir: &Path,
    home_dir: &Path,
) -> String {
    fs::write(
        workspace.join("AGENTS.md"),
        "# Project Rules\nFollow strict golden replay verification.\n",
    )
    .expect("write AGENTS.md");
    fs::write(
        workspace.join("resec.json"),
        r#"{ "default_agent": "build" }"#,
    )
    .expect("write resec.json");

    let env_store = SessionEnvironmentStore::new();
    env_store.set_var("sess-ctx-a", "CUSTOM_ENV_KEY", "secret-val");
    let build_req = |sid: &str| {
        let mut req = SessionContextRequest::new(workspace, agent_dir);
        req.home_dir = Some(home_dir.to_path_buf());
        req.include_global_config = false;
        req.session_id = Some(sid.to_string());
        req.role = SessionRoleConfig::default();
        req
    };

    let ctx_a = assemble_session_context(&build_req("sess-ctx-a"), Some(&env_store))
        .await
        .expect("assemble first context");
    let ctx_b = assemble_session_context(&build_req("sess-ctx-b"), Some(&env_store))
        .await
        .expect("assemble second context");

    let prefix_len = ctx_a.breakdown.cached_prefix_len;
    assert!(prefix_len > 0, "expected non-empty static cached prefix");
    assert_eq!(prefix_len, ctx_b.breakdown.cached_prefix_len);
    assert_eq!(
        &ctx_a.system_prompt()[..prefix_len],
        &ctx_b.system_prompt()[..prefix_len]
    );
    assert!(ctx_a
        .system_prompt()
        .contains("Follow strict golden replay verification."));
    assert!(!ctx_a.system_prompt().contains("secret-val"));
    ctx_a.system_prompt().to_string()
}

fn verify_rebuilt_index_and_stats(
    sessions_dir: &Path,
    index_path: &Path,
    session_id: &str,
    pre_delete: &SessionRecord,
) {
    fs::remove_file(index_path).expect("delete index database");
    let mut rebuilt = SessionIndex::open(index_path).expect("recreate index");
    let sync = rebuilt
        .rebuild_from_dir(sessions_dir)
        .expect("rebuild from JSONL");
    assert_eq!(sync.added, 1);
    assert_eq!(sync.skipped_corrupt, 0);

    let after = rebuilt
        .get_session(session_id)
        .expect("query rebuilt")
        .expect("session restored");
    assert_eq!(after.id, pre_delete.id);
    assert_eq!(after.message_count, pre_delete.message_count);
    assert_eq!(after.tool_call_count, 1);
    assert_eq!(after.total_tokens, pre_delete.total_tokens);
    assert!((after.total_cost_usd - pre_delete.total_cost_usd).abs() < 1e-9);

    for marker in ["GoldenMarkerTurnOne", "GoldenMarkerTurnTwo"] {
        let hits = rebuilt
            .search(&SearchQuery {
                text: marker.to_string(),
                project_id: None,
                limit: None,
            })
            .expect("search rebuilt index");
        assert!(!hits.is_empty(), "missing FTS5 hit for {marker}");
    }

    let readonly_stats = collect_stats(
        &StatsSource {
            sessions_dir: sessions_dir.to_path_buf(),
            index_path: Some(index_path.to_path_buf()),
            sync_mode: StatsSyncMode::ReadOnly,
        },
        &StatsQuery::default(),
        1_800_000_000_000,
    )
    .expect("readonly stats");
    let rebuilt_stats = collect_stats(
        &StatsSource {
            sessions_dir: sessions_dir.to_path_buf(),
            index_path: None,
            sync_mode: StatsSyncMode::Rebuild,
        },
        &StatsQuery::default(),
        1_800_000_000_000,
    )
    .expect("ephemeral stats");

    assert_eq!(readonly_stats.sessions, 1);
    assert_eq!(readonly_stats.tool_calls, 1);
    assert_eq!(readonly_stats.total_tokens, rebuilt_stats.total_tokens);
    assert!((readonly_stats.total_cost_usd - 0.01).abs() < 1e-9);

    let formatted_text = format_stats_text(&readonly_stats, &StatsFormatOptions::default());
    assert!(formatted_text.contains("Session Usage Statistics"));
    let formatted_json =
        format_stats_json(&readonly_stats, &StatsFormatOptions::default()).expect("stats json");
    let parsed: Value = serde_json::from_str(&formatted_json).expect("valid stats JSON");
    assert_eq!(parsed["sessions"].as_u64(), Some(1));
}

#[tokio::test]
async fn golden_replay_resume_and_index_rebuild() {
    let temp = TempDir::new().expect("tempdir");
    let workspace = temp.path().join("workspace");
    let agent_dir = temp.path().join("agent");
    let home_dir = temp.path().join("home");
    let sessions_dir = temp.path().join("sessions");
    for dir in [&workspace, &agent_dir, &home_dir, &sessions_dir] {
        fs::create_dir_all(dir).expect("create dir");
    }

    let system_prompt = verify_context_prefix_stability(&workspace, &agent_dir, &home_dir).await;
    let session_path = sessions_dir.join("resume-golden.jsonl");
    let index_path = temp.path().join("sessions-index.db");
    let tool_calls = Arc::new(AtomicUsize::new(0));
    let echo_tool: Arc<dyn AgentTool> = Arc::new(CountingEchoTool {
        calls: Arc::clone(&tool_calls),
    });

    let model = test_loop_model();
    let provider_one = Arc::new(ScriptedProvider::new(model.clone()));
    provider_one.push_tool_call_turn(None, vec![("call-1", "echo", json!({ "note": "step1" }))]);
    provider_one.push_turn(text_turn_with_usage(
        &model,
        "Turn one completed cleanly GoldenReplyOne.",
        100,
        50,
        0.004,
    ));

    let session_id = {
        let session = new_disk_session(&session_path, &workspace, None);
        let id = session.lock().await.header().id.clone();
        let runner = TurnRunner::new(session);
        let mut index = SessionIndex::open(&index_path).expect("open index");
        let mut cfg = turn_config(&provider_one, vec![Arc::clone(&echo_tool)]);
        cfg.system_prompt.clone_from(&system_prompt);
        let outcome = runner
            .run_turn(
                &cfg,
                TurnPrompt::text("Investigate workspace GoldenMarkerTurnOne"),
                &TurnControl::new(),
                Some(&mut index),
            )
            .await
            .expect("turn 1 runs");
        assert_eq!(outcome.stop_reason, TurnStopReason::Completed);
        assert_eq!(outcome.steps_executed, 2);
        assert_eq!(tool_calls.load(Ordering::SeqCst), 1);
        id
    };

    let (reopened, read_report) =
        JsonlSession::open(&session_path, FsyncPolicy::Never).expect("reopen session");
    assert!(!read_report.damage.any());
    let reopened = Arc::new(Mutex::new(reopened));
    let provider_two = Arc::new(ScriptedProvider::new(model.clone()));
    provider_two.push_turn(text_turn_with_usage(
        &model,
        "Resumed cleanly GoldenReplyTwo.",
        140,
        60,
        0.006,
    ));

    let pre_delete = {
        let runner = TurnRunner::new(Arc::clone(&reopened));
        let mut index = SessionIndex::open(&index_path).expect("reopen index");
        let mut cfg = turn_config(&provider_two, vec![echo_tool]);
        cfg.system_prompt = system_prompt;
        let outcome = runner
            .run_turn(
                &cfg,
                TurnPrompt::text("Resume work GoldenMarkerTurnTwo"),
                &TurnControl::new(),
                Some(&mut index),
            )
            .await
            .expect("turn 2 runs");
        assert_eq!(outcome.stop_reason, TurnStopReason::Completed);

        let recorded_calls = provider_two.calls();
        assert_eq!(recorded_calls.len(), 1);
        let ctx_text = extract_context_texts(&recorded_calls[0].messages);
        for snippet in [
            "GoldenMarkerTurnOne",
            "echoed:step1",
            "GoldenReplyOne",
            "GoldenMarkerTurnTwo",
        ] {
            assert!(ctx_text.contains(snippet), "missing `{snippet}` on resume");
        }
        assert_eq!(
            reopened
                .lock()
                .await
                .active_branch()
                .expect("active branch")
                .len(),
            6
        );
        index
            .get_session(&session_id)
            .expect("query session")
            .expect("indexed session")
    };

    verify_rebuilt_index_and_stats(&sessions_dir, &index_path, &session_id, &pre_delete);
}

struct BundleCheckPaths<'a> {
    temp_root: &'a Path,
    sessions_dir: &'a Path,
    agent_dir: &'a Path,
    parent_path: &'a Path,
    parent_id: &'a str,
    workspace_a: &'a Path,
    workspace_b: &'a Path,
}

fn verify_sanitized_bundle_and_html(ctx: &BundleCheckPaths<'_>, index: &mut SessionIndex) {
    let bundle_path = ctx.temp_root.join("parent-bundle.json");
    let bundle = export_session_bundle_to_file(
        ctx.parent_path,
        &bundle_path,
        SanitizeMode::RedactSecretsAndPaths,
    )
    .expect("export sanitized bundle");
    assert_eq!(bundle.format_version, SESSION_BUNDLE_VERSION);
    assert!(bundle.sanitized);

    let bundle_text = fs::read_to_string(&bundle_path).expect("read bundle");
    assert!(bundle_text.contains("[REDACTED]"));
    assert!(bundle_text.contains("<workspace>"));
    assert!(!bundle_text.contains("sk-test-fixture-token-9999"));
    assert!(!bundle_text.contains(ctx.workspace_a.to_string_lossy().as_ref()));

    let reimported = import_session_bundle_from_file(
        &bundle_path,
        &ImportRequest {
            dest_path: ctx.sessions_dir.join("reimported.jsonl"),
            target_cwd: Some(ctx.workspace_b.to_path_buf()),
            conflict_policy: ConflictPolicy::MintNewSessionId,
            fsync: FsyncPolicy::Never,
        },
        Some(index),
    )
    .expect("import bundle");
    assert!(reimported.reminted_id);
    assert_ne!(reimported.session_id, ctx.parent_id);
    assert_eq!(reimported.original_session_id, ctx.parent_id);
    assert!(index
        .get_session(&reimported.session_id)
        .expect("lookup imported")
        .is_some());

    let html_path = ctx.temp_root.join("export").join("session.html");
    export_session_html(
        ctx.parent_path,
        &HtmlExportOptions {
            output_path: Some(html_path.clone()),
            theme_name: None,
            agent_dir: ctx.agent_dir.to_path_buf(),
            sanitize: SanitizeMode::RedactSecretsAndPaths,
            system_prompt: Some(format!(
                "Root: {}; token: sk-test-fixture-token-9999",
                ctx.workspace_a.display()
            )),
        },
    )
    .expect("export HTML");
    let html = fs::read_to_string(&html_path).expect("read HTML");
    assert!(html.contains("<html"));
    assert!(!html.contains("sk-test-fixture-token-9999"));
    let marker = "session-data\" type=\"application/json\">";
    let start = html.find(marker).expect("embedded session JSON");
    let encoded = html[start + marker.len()..]
        .split('<')
        .next()
        .expect("closing tag")
        .trim();
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .expect("decode embedded session JSON");
    let decoded_json: Value = serde_json::from_slice(&decoded).expect("parse embedded JSON");
    assert!(decoded_json["systemPrompt"]
        .as_str()
        .is_some_and(|p| p.contains("[REDACTED]") && !p.contains("sk-test-fixture-token-9999")));
}

async fn verify_side_question_read_only(parent: &Arc<Mutex<JsonlSession>>, parent_path: &Path) {
    let parent_bytes = fs::read(parent_path).expect("read parent bytes before btw");
    assert_eq!(
        parse_btw_command(" /btw summarize what was audited "),
        Some(BtwCommand::Ask("summarize what was audited".to_string()))
    );
    let side_provider = Arc::new(ScriptedProvider::new(test_loop_model()));
    side_provider.push_text_turn("Audited src/main.rs in workspace-alpha.");
    let mut thread = SideQuestionThread::new();
    let req = SideQuestionRequest::new("summarize what was audited", test_loop_model());
    let sink: SideQuestionSink = Arc::new(|_| true);
    let side_res = thread
        .ask_on_session(
            &*parent.lock().await,
            &req,
            side_provider.stream_fn(),
            &AbortSignal::never(),
            &sink,
        )
        .await
        .expect("side question executes");
    assert_eq!(side_res.status, SideQuestionStatus::Complete);
    assert_eq!(side_res.answer, "Audited src/main.rs in workspace-alpha.");
    assert_eq!(thread.turns().len(), 1);
    assert_eq!(fs::read(parent_path).expect("parent btw"), parent_bytes);
}

#[tokio::test]
async fn golden_replay_fork_move_transfer_html_and_side_question() {
    let temp = TempDir::new().expect("tempdir");
    let workspace_a = temp.path().join("workspace-alpha");
    let workspace_b = temp.path().join("workspace-beta");
    let sessions_dir = temp.path().join("sessions");
    let agent_dir = temp.path().join("agent");
    for dir in [&workspace_a, &workspace_b, &sessions_dir, &agent_dir] {
        fs::create_dir_all(dir).expect("create dir");
    }

    let parent_path = sessions_dir.join("parent.jsonl");
    let parent = new_disk_session(&parent_path, &workspace_a, None);
    let mut index = SessionIndex::in_memory().expect("in-memory index");

    let provider = Arc::new(ScriptedProvider::new(test_loop_model()));
    provider.push_text_turn("Turn 1 recorded cleanly.");
    provider.push_text_turn("Turn 2 parent continuation.");
    let runner = TurnRunner::new(Arc::clone(&parent));
    let cfg = turn_config(&provider, Vec::new());

    let turn1_prompt = format!(
        "Audit {} using sk-test-fixture-token-9999 before refactoring",
        workspace_a.join("src/main.rs").display()
    );
    runner
        .run_turn(
            &cfg,
            TurnPrompt::text(turn1_prompt),
            &TurnControl::new(),
            Some(&mut index),
        )
        .await
        .expect("parent turn 1");
    let turn1_leaf_id = parent
        .lock()
        .await
        .leaf_id()
        .expect("turn 1 leaf")
        .to_string();
    runner
        .run_turn(
            &cfg,
            TurnPrompt::text("OriginalParentBranchOnly turn two"),
            &TurnControl::new(),
            Some(&mut index),
        )
        .await
        .expect("parent turn 2");

    let parent_id = parent.lock().await.header().id.clone();
    let child_path = sessions_dir.join("child-fork.jsonl");
    verify_fork_divergence(
        &parent_path,
        &parent_id,
        &turn1_leaf_id,
        &child_path,
        &mut index,
    )
    .await;

    verify_side_question_read_only(&parent, &parent_path).await;

    let moved_path = sessions_dir.join("child-moved.jsonl");
    let moved = move_session(
        &MoveRequest {
            source_path: child_path,
            target_cwd: workspace_b.clone(),
            dest_session_path: Some(moved_path.clone()),
            workspace_id: Some("ws-beta".to_string()),
            git: None,
            fsync: FsyncPolicy::Never,
        },
        Some(&mut index),
    )
    .expect("move child session");
    let (moved_sess, _) = JsonlSession::open(&moved_path, FsyncPolicy::Never).expect("open moved");
    assert_eq!(moved_sess.header().id, moved.session_id);
    assert!(moved_sess.entries().iter().any(|entry| matches!(
        entry,
        FileEntry::Custom { payload, .. } if payload.custom_type == SESSION_MOVED_CUSTOM_TYPE
    )));

    verify_sanitized_bundle_and_html(
        &BundleCheckPaths {
            temp_root: temp.path(),
            sessions_dir: &sessions_dir,
            agent_dir: &agent_dir,
            parent_path: &parent_path,
            parent_id: &parent_id,
            workspace_a: &workspace_a,
            workspace_b: &workspace_b,
        },
        &mut index,
    );
}

async fn verify_fork_divergence(
    parent_path: &Path,
    parent_id: &str,
    turn1_leaf_id: &str,
    child_path: &Path,
    index: &mut SessionIndex,
) {
    let forked = fork_session_at_message(
        &ForkRequest {
            source_path: parent_path.to_path_buf(),
            from_entry_id: turn1_leaf_id.to_string(),
            dest_path: child_path.to_path_buf(),
            fsync: FsyncPolicy::Never,
        },
        Some(index),
    )
    .expect("fork session at turn 1");
    assert_eq!(forked.parent_session_id, parent_id);
    assert_eq!(forked.forked_from_entry_id, turn1_leaf_id);

    let parent_bytes = fs::read(parent_path).expect("read parent bytes");
    let (child_sess, _) = JsonlSession::open(child_path, FsyncPolicy::Never).expect("child");
    let child_arc = Arc::new(Mutex::new(child_sess));
    let child_provider = Arc::new(ScriptedProvider::new(test_loop_model()));
    child_provider.push_text_turn("DivergedChildReply");
    TurnRunner::new(Arc::clone(&child_arc))
        .run_turn(
            &turn_config(&child_provider, Vec::new()),
            TurnPrompt::text("ForkedChildBranchOnly prompt"),
            &TurnControl::new(),
            Some(index),
        )
        .await
        .expect("child diverging turn");
    let child_branch =
        serde_json::to_string(&child_arc.lock().await.active_branch().expect("branch"))
            .expect("serialize child branch");
    assert!(!child_branch.contains("OriginalParentBranchOnly"));
    assert!(child_branch.contains("DivergedChildReply"));
    assert_eq!(
        fs::read(parent_path).expect("parent unchanged"),
        parent_bytes
    );
}

#[test]
fn golden_replay_revert_undo_redo_and_diffs() {
    let work_dir = TempDir::new().expect("worktree tempdir");
    let store_dir = TempDir::new().expect("store tempdir");
    let work = work_dir.path();
    let store = RevertStore::new(store_dir.path().join("revert-objects"));

    fs::write(work.join("app.txt"), "line1\n").expect("write v0 app");
    fs::write(work.join("keep.txt"), "keep-v0\n").expect("write v0 keep");
    let snap0 = store.capture(work).expect("capture snap0");
    store.record_snapshot(snap0.id.clone()).expect("rec snap0");

    fs::write(work.join("app.txt"), "line1\nturn1\n").expect("write v1 app");
    fs::write(work.join("added.txt"), "new-file\n").expect("write v1 added");
    let snap1 = store.capture(work).expect("capture snap1");
    store.record_snapshot(snap1.id.clone()).expect("rec snap1");

    fs::write(work.join("app.txt"), "line1\nturn1\nturn2\n").expect("write v2 app");
    fs::remove_file(work.join("keep.txt")).expect("delete keep in v2");
    let snap2 = store.capture(work).expect("capture snap2");
    store.record_snapshot(snap2.id.clone()).expect("rec snap2");

    let turns = [
        RevertTurnRecord {
            message_id: "user-1".to_string(),
            role: RevertMessageRole::User,
            start_snapshot: None,
            files: Vec::new(),
        },
        RevertTurnRecord {
            message_id: "asst-1".to_string(),
            role: RevertMessageRole::Assistant,
            start_snapshot: Some(snap0.id.clone()),
            files: vec!["app.txt".to_string(), "added.txt".to_string()],
        },
        RevertTurnRecord {
            message_id: "user-2".to_string(),
            role: RevertMessageRole::User,
            start_snapshot: None,
            files: Vec::new(),
        },
        RevertTurnRecord {
            message_id: "asst-2".to_string(),
            role: RevertMessageRole::Assistant,
            start_snapshot: Some(snap1.id),
            files: vec!["app.txt".to_string(), "keep.txt".to_string()],
        },
    ];

    let staged = store
        .stage(work, "user-2", &turns, StageMode::RestoreFiles)
        .expect("stage revert");
    assert_eq!(staged.message_id, "user-2");
    assert!(!staged.committed);
    assert!(!staged.files.is_empty());
    assert_eq!(
        fs::read_to_string(work.join("app.txt")).expect("app"),
        "line1\nturn1\n"
    );
    assert_eq!(
        fs::read_to_string(work.join("keep.txt")).expect("keep"),
        "keep-v0\n"
    );

    store.clear(work).expect("clear staged revert");
    assert!(store.state().expect("read state").is_none());
    assert_eq!(
        fs::read_to_string(work.join("app.txt")).expect("app v2"),
        "line1\nturn1\nturn2\n"
    );
    assert!(!work.join("keep.txt").exists());

    store
        .stage(work, "user-2", &turns, StageMode::RestoreFiles)
        .expect("re-stage");
    assert!(store.commit().expect("commit").expect("state").committed);
    store.clear(work).expect("restore v2 baseline");

    verify_undo_redo_cycle(&store, work);

    let diff_all = store.diff(&snap0.id, &snap2.id, &[]).expect("diff");
    let diff_files: Vec<&str> = diff_all.iter().map(|d| d.file.as_str()).collect();
    assert!(diff_files.contains(&"app.txt"));
    assert!(diff_files.contains(&"added.txt"));
    assert!(diff_files.contains(&"keep.txt"));
}

fn verify_undo_redo_cycle(store: &RevertStore, work: &Path) {
    assert_eq!(
        parse_revert_command("/undo").expect("cmd"),
        RevertCommand::Undo
    );
    assert_eq!(
        parse_revert_command("/redo").expect("cmd"),
        RevertCommand::Redo
    );

    store.undo(work).expect("undo snap2 -> snap1");
    assert_eq!(
        fs::read_to_string(work.join("app.txt")).expect("app snap1"),
        "line1\nturn1\n"
    );
    assert!(work.join("keep.txt").exists());

    store.undo(work).expect("undo snap1 -> snap0");
    assert_eq!(
        fs::read_to_string(work.join("app.txt")).expect("app snap0"),
        "line1\n"
    );
    assert!(!work.join("added.txt").exists());
    assert!(matches!(store.undo(work), Err(RevertError::EmptyStack)));

    store.redo(work).expect("redo snap0 -> snap1");
    store.redo(work).expect("redo snap1 -> snap2");
    assert_eq!(
        fs::read_to_string(work.join("app.txt")).expect("app redone"),
        "line1\nturn1\nturn2\n"
    );
    assert!(!work.join("keep.txt").exists());
}

struct FixedCompactionSummarizer;

impl CompactionSummarizer for FixedCompactionSummarizer {
    fn summarize(
        &self,
        request: SummaryCallRequest,
    ) -> impl std::future::Future<Output = Result<SummarySlice, CompactionError>> + Send {
        let text = match request.kind {
            SummaryCallKind::History => "## Goal\nGolden replay summary completed.\n".to_string(),
            SummaryCallKind::TurnPrefix => "## Turn Prefix\nEarly split turn context.".to_string(),
        };
        if let Some(sink) = request.on_delta {
            sink(&text);
        }
        std::future::ready(Ok(SummarySlice {
            summary: text,
            usage: Some(WireUsage {
                input: 90,
                output: 30,
                cache_read: 0,
                cache_write: 0,
                total_tokens: 120,
                cost: WireUsageCost::default(),
            }),
        }))
    }
}

fn wire_user(text: &str, ts: u64) -> SessionAgentMessage {
    SessionAgentMessage::User(UserMessage {
        content: UserContent::Text(text.to_string()),
        timestamp: ts,
        rest: JsonMap::new(),
    })
}

fn wire_assistant_tool(call_id: &str, tool_name: &str, ts: u64) -> SessionAgentMessage {
    let mut args = JsonMap::new();
    args.insert("cmd".to_string(), json!("ls"));
    SessionAgentMessage::Assistant(WireAssistantMessage {
        content: vec![WireAssistantBlock::ToolCall(WireToolCall {
            id: call_id.to_string(),
            name: tool_name.to_string(),
            arguments: args,
            thought_signature: None,
            rest: JsonMap::new(),
        })],
        api: "openai-completions".to_string(),
        provider: "openai".to_string(),
        model: "gpt-4o".to_string(),
        response_model: None,
        response_id: None,
        diagnostics: None,
        usage: WireUsage {
            input: 200,
            output: 20,
            cache_read: 0,
            cache_write: 0,
            total_tokens: 220,
            cost: WireUsageCost::default(),
        },
        stop_reason: WireStopReason::ToolUse,
        stop_reason_raw: None,
        error_message: None,
        timestamp: ts,
        rest: JsonMap::new(),
    })
}

fn wire_tool_result(call_id: &str, tool_name: &str, text: &str, ts: u64) -> SessionAgentMessage {
    SessionAgentMessage::ToolResult(ToolResultMessage {
        tool_call_id: call_id.to_string(),
        tool_name: tool_name.to_string(),
        content: vec![UserContentBlock::Text(WireTextContent {
            text: text.to_string(),
            text_signature: None,
            rest: JsonMap::new(),
        })],
        details: None,
        is_error: false,
        timestamp: ts,
        rest: JsonMap::new(),
    })
}

fn wire_assistant_reply(text: &str, usage_tokens: u64, ts: u64) -> SessionAgentMessage {
    SessionAgentMessage::Assistant(WireAssistantMessage {
        content: vec![WireAssistantBlock::Text(WireTextContent {
            text: text.to_string(),
            text_signature: None,
            rest: JsonMap::new(),
        })],
        api: "openai-completions".to_string(),
        provider: "openai".to_string(),
        model: "gpt-4o".to_string(),
        response_model: None,
        response_id: None,
        diagnostics: None,
        usage: WireUsage {
            input: usage_tokens,
            output: 20,
            cache_read: 0,
            cache_write: 0,
            total_tokens: usage_tokens + 20,
            cost: WireUsageCost::default(),
        },
        stop_reason: WireStopReason::Stop,
        stop_reason_raw: None,
        error_message: None,
        timestamp: ts,
        rest: JsonMap::new(),
    })
}

fn seed_compaction_session(session_path: &Path, cwd: &Path) -> JsonlSession {
    let mut session = JsonlSession::create(
        session_path,
        NewSessionParams {
            cwd: cwd.to_string_lossy().into_owned(),
            ..NewSessionParams::default()
        },
        FsyncPolicy::Never,
    )
    .expect("create compaction session");

    let large_shell = format!("SENTINEL_RAW_SHELL_OUTPUT_TURN1 {}", "A".repeat(3_600));
    let protected_skill = format!("SENTINEL_PROTECTED_SKILL_TURN2 {}", "B".repeat(2_000));
    let messages = [
        wire_user("turn 1 shell inspection", 1_000),
        wire_assistant_tool("c1", "shell", 2_000),
        wire_tool_result("c1", "shell", &large_shell, 3_000),
        wire_assistant_reply("Done shell inspection.", 300, 4_000),
        wire_user("turn 2 load skill", 5_000),
        wire_assistant_tool("c2", "skill", 6_000),
        wire_tool_result("c2", "skill", &protected_skill, 7_000),
        wire_assistant_reply("Loaded skill context.", 500, 8_000),
        wire_user("turn 3 recent question", 9_000),
        wire_assistant_reply("Recent answer three.", 700, 10_000),
        wire_user(
            "turn 4 current request with detailed prompt context.",
            11_000,
        ),
        wire_assistant_reply("Current high-usage response.", 11_000, 12_000),
    ];
    for msg in messages {
        session.append_message(msg).expect("append message");
    }
    session
}

fn verify_non_destructive_pruning(session: &JsonlSession, session_path: &Path) {
    let active_before = build_session_context(session.entries(), session.leaf_id());
    let prune_report = prune_tool_results(
        &active_before.messages,
        &ToolResultPruneConfig {
            enabled: true,
            protect_tokens: 150,
            minimum_reclaim_tokens: 100,
            protect_recent_user_turns: 2,
            protected_tools: vec!["skill".to_string()],
        },
    );
    assert!(!prune_report.pruned.is_empty());
    let pruned_serialized = serde_json::to_string(&prune_report.messages).expect("serialize");
    assert!(pruned_serialized.contains(PRUNED_TOOL_OUTPUT_PLACEHOLDER));
    assert!(!pruned_serialized.contains("SENTINEL_RAW_SHELL_OUTPUT_TURN1"));
    assert!(pruned_serialized.contains("SENTINEL_PROTECTED_SKILL_TURN2"));
    assert!(fs::read_to_string(session_path)
        .expect("read disk JSONL")
        .contains("SENTINEL_RAW_SHELL_OUTPUT_TURN1"));
}

#[tokio::test]
async fn golden_replay_compaction_pruning_and_full_history_recovery() {
    let temp = TempDir::new().expect("tempdir");
    let session_path = temp.path().join("compact-golden.jsonl");
    let mut session = seed_compaction_session(&session_path, temp.path());
    verify_non_destructive_pruning(&session, &session_path);

    let model: WireModel = serde_json::from_value(json!({
        "id": "gpt-4o",
        "name": "gpt-4o",
        "api": "openai-completions",
        "provider": "openai",
        "baseUrl": "http://localhost",
        "reasoning": false,
        "input": ["text"],
        "cost": { "input": 0, "output": 0, "cacheRead": 0, "cacheWrite": 0 },
        "contextWindow": 16_000,
        "maxTokens": 2_000
    }))
    .expect("valid wire model");
    let settings = CompactionSettings {
        enabled: true,
        reserve_tokens: 4_096,
        keep_recent_tokens: 80,
    };
    assert!(
        check_threshold_compaction(&session, &model, ModelThinkingLevel::Off, &settings)
            .expect("threshold check")
    );

    let events = Arc::new(StdMutex::new(Vec::<CompactionEvent>::new()));
    let sink_ref = Arc::clone(&events);
    let event_sink: CompactionEventSink = Arc::new(move |ev| {
        sink_ref
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(ev);
    });

    let mut index = SessionIndex::in_memory().expect("in-memory index");
    let mut opts = CompactionRunOptions::new(model.clone());
    opts.reason = CompactionReason::Manual;
    opts.settings = settings;
    opts.event_sink = Some(event_sink);
    let outcome = compact_jsonl_session(
        &mut session,
        Some(&mut index),
        &opts,
        &FixedCompactionSummarizer,
    )
    .await
    .expect("compaction succeeds");

    let CompactionRunOutcome::Compacted(report) = outcome else {
        panic!("expected Compacted outcome, got {outcome:?}");
    };
    assert!(report.tokens_after < report.entry.tokens_before);
    assert!(
        !check_threshold_compaction(&session, &model, ModelThinkingLevel::Off, &settings)
            .expect("threshold cleared after compaction")
    );
    let emitted = events.lock().expect("lock events");
    assert!(emitted
        .iter()
        .any(|e| matches!(e, CompactionEvent::Started { .. })));
    assert!(emitted
        .iter()
        .any(|e| matches!(e, CompactionEvent::SummaryDelta { .. })));
    assert!(emitted.iter().any(|e| matches!(
        e,
        CompactionEvent::Completed {
            status: CompactionEndStatus::Compacted,
            ..
        }
    )));

    let post_ctx = build_session_context(session.entries(), session.leaf_id());
    assert!(matches!(
        post_ctx.messages.first(),
        Some(SessionAgentMessage::CompactionSummary(s))
            if s.summary.contains("Golden replay summary completed.")
    ));

    let (reopened, _) =
        JsonlSession::open(&session_path, FsyncPolicy::Never).expect("reopen compacted");
    let recovered = recover_session_history(&reopened).expect("recover full history");
    assert_eq!(recovered.checkpoints.len(), 1);
    assert_eq!(recovered.checkpoints[0].entry_id, report.entry_id);
    assert!(!recovered.compacted_prefix_messages.is_empty());
    assert!(!recovered.retained_tail_messages.is_empty());
    let recovered_text = serde_json::to_string(&recovered.all_messages).expect("serialize");
    assert!(recovered_text.contains("SENTINEL_RAW_SHELL_OUTPUT_TURN1"));
    assert!(recovered_text.contains("SENTINEL_PROTECTED_SKILL_TURN2"));

    let before_ckpt = recover_history_before_compaction(reopened.entries(), &report.entry_id)
        .expect("recover at checkpoint");
    assert_eq!(before_ckpt.all_messages.len(), recovered.all_messages.len());
}

fn simulate_mid_run_crash(session_path: &Path, lock_dir: &Path, session_id: &str) {
    let (mut sess, _) =
        JsonlSession::open(session_path, FsyncPolicy::Never).expect("reopen to inject crash");
    sess.append_extension(ExtensionEntryInput {
        custom_type: EXECUTION_RECORD_CUSTOM_TYPE.to_string(),
        data: Some(json!({
            "event": "started",
            "run_id": "run-crashed-001",
            "session_id": session_id,
            "client_id": "dead-worker",
            "prompt_text": "finish P04 migration",
            "inbox_item_id": null,
            "started_at_ms": 1_700_000_000_000u64,
            "resume_count": 0,
            "supersedes_run_id": null
        })),
        rest: JsonMap::new(),
    })
    .expect("append unsettled Started");
    enqueue_inbox_prompt(
        &mut sess,
        TurnPrompt::text("verify rebuilt index"),
        InboxLane::FollowUp,
        Some("cli-client".to_string()),
    )
    .expect("enqueue followup");

    let expired_lock = RunLeaseMetadata {
        session_id: session_id.to_string(),
        run_id: "run-crashed-001".to_string(),
        client_id: "dead-worker".to_string(),
        pid: 999_999,
        acquired_at_ms: 1,
        heartbeat_at_ms: 1,
        ttl_ms: 100,
    };
    fs::write(
        lock_dir.join(format!("{session_id}.run.lock")),
        serde_json::to_vec_pretty(&expired_lock).expect("serialize expired lock"),
    )
    .expect("write expired lock");

    let mut raw = OpenOptions::new()
        .append(true)
        .open(session_path)
        .expect("open for torn write");
    raw.write_all(br#"{"type":"message","id":"torn-001","message":{"role":"ass"#)
        .expect("append torn tail");
}

#[tokio::test]
async fn golden_replay_crash_recovery_tail_repair_and_interrupted_restart() {
    let temp = TempDir::new().expect("tempdir");
    let sessions_dir = temp.path().join("sessions");
    let lock_dir = temp.path().join("locks");
    fs::create_dir_all(&sessions_dir).expect("sessions dir");
    fs::create_dir_all(&lock_dir).expect("lock dir");
    let session_path = sessions_dir.join("crash-golden.jsonl");
    let index_path = temp.path().join("index.db");
    let session_id = "p04-exit-crash-sess-01";

    {
        let sess = new_disk_session(&session_path, temp.path(), Some(session_id));
        let provider = Arc::new(ScriptedProvider::new(test_loop_model()));
        provider.push_text_turn("Baseline turn before crash.");
        let mut index = SessionIndex::open(&index_path).expect("open index");
        TurnRunner::new(sess)
            .run_turn(
                &turn_config(&provider, Vec::new()),
                TurnPrompt::text("Initial baseline task"),
                &TurnControl::new(),
                Some(&mut index),
            )
            .await
            .expect("baseline turn");
    }

    simulate_mid_run_crash(&session_path, &lock_dir, session_id);

    let (_damaged, damage_report) =
        JsonlSession::open(&session_path, FsyncPolicy::Never).expect("tolerant reopen");
    assert!(damage_report
        .damage
        .contains(DamageFlags::UNTERMINATED_TAIL));
    assert!(damage_report.damage.contains(DamageFlags::MALFORMED_JSON));
    assert_eq!(damage_report.skipped_lines, 1);

    repair_jsonl_file(&session_path).expect("repair torn tail");
    let (reopened_sess, clean_report) =
        JsonlSession::open(&session_path, FsyncPolicy::Never).expect("reopen repaired");
    assert!(!clean_report.damage.any());

    let interrupted = detect_interrupted_executions(&reopened_sess).expect("detect interrupted");
    assert_eq!(interrupted.len(), 1);
    assert_eq!(interrupted[0].run_id, "run-crashed-001");

    let coordinator = RunCoordinator::new(RunCoordinatorConfig {
        lock_dir: Some(lock_dir),
        lease_ttl_ms: 5_000,
    });
    let manager = BackgroundRunManager::new(coordinator.clone());
    let provider = Arc::new(ScriptedProvider::new(test_loop_model()));
    provider.push_text_turn("Recovered interrupted task cleanly.");
    provider.push_text_turn("Drained queued follow-up task cleanly.");

    let shared_sess = Arc::new(Mutex::new(reopened_sess));
    let handle = manager
        .restart_interrupted(
            TurnRunner::new(Arc::clone(&shared_sess)),
            "recovery-worker",
            turn_config(&provider, Vec::new()),
            &RestartPromptOptions {
                max_auto_restarts: 2,
                ..RestartPromptOptions::default()
            },
            Some(index_path.clone()),
        )
        .await
        .expect("restart interrupted")
        .expect("should spawn recovery run");

    let snap = handle.wait().await.expect("recovery run finishes");
    assert_eq!(snap.status, ExecutionStatus::Completed);

    verify_recovered_crash_execution(
        &shared_sess,
        &coordinator,
        &provider,
        session_id,
        &snap.run_id,
        &index_path,
    )
    .await;

    verify_retry_cap_enforcement(
        &manager,
        &shared_sess,
        &coordinator,
        &provider,
        session_id,
        index_path,
    )
    .await;
}

async fn verify_recovered_crash_execution(
    shared_sess: &Arc<Mutex<JsonlSession>>,
    coordinator: &RunCoordinator,
    provider: &Arc<ScriptedProvider>,
    session_id: &str,
    recovery_run_id: &str,
    index_path: &Path,
) {
    let calls = provider.calls();
    assert_eq!(calls.len(), 2);
    let first_prompt = extract_context_texts(&calls[0].messages);
    let second_prompt = extract_context_texts(&calls[1].messages);
    assert!(first_prompt.contains(DEFAULT_RECOVERY_PREAMBLE));
    assert!(first_prompt.contains("finish P04 migration"));
    assert!(second_prompt.contains("verify rebuilt index"));

    {
        let sess_guard = shared_sess.lock().await;
        assert!(detect_interrupted_executions(&sess_guard)
            .expect("no active interruptions")
            .is_empty());
        assert!(pending_inbox_items(&sess_guard)
            .expect("pending inbox")
            .is_empty());
        let records = project_executions(sess_guard.entries());
        assert!(records
            .iter()
            .any(|r| r.run_id == "run-crashed-001" && r.status == ExecutionStatus::Interrupted));
        assert!(records
            .iter()
            .any(|r| r.run_id == recovery_run_id && r.status == ExecutionStatus::Completed));
    }
    assert!(coordinator.active_lease(session_id).is_none());

    let idx_after = SessionIndex::open(index_path).expect("reopen synced index");
    assert!(
        idx_after
            .get_session(session_id)
            .expect("query session")
            .expect("indexed after recovery")
            .message_count
            >= 6
    );
}

async fn verify_retry_cap_enforcement(
    manager: &BackgroundRunManager,
    shared_sess: &Arc<Mutex<JsonlSession>>,
    coordinator: &RunCoordinator,
    provider: &Arc<ScriptedProvider>,
    session_id: &str,
    index_path: std::path::PathBuf,
) {
    shared_sess
        .lock()
        .await
        .append_extension(ExtensionEntryInput {
            custom_type: EXECUTION_RECORD_CUSTOM_TYPE.to_string(),
            data: Some(json!({
                "event": "started",
                "run_id": "run-exhausted-002",
                "session_id": session_id,
                "client_id": "dead-worker-2",
                "prompt_text": "exhausted chain task",
                "inbox_item_id": null,
                "started_at_ms": 1_700_000_000_500u64,
                "resume_count": 2,
                "supersedes_run_id": null
            })),
            rest: JsonMap::new(),
        })
        .expect("append exhausted run");

    let capped = manager
        .restart_interrupted(
            TurnRunner::new(Arc::clone(shared_sess)),
            "recovery-worker-2",
            turn_config(provider, Vec::new()),
            &RestartPromptOptions {
                max_auto_restarts: 2,
                ..RestartPromptOptions::default()
            },
            Some(index_path),
        )
        .await
        .expect("retry cap handled cleanly");
    assert!(capped.is_none());
    assert!(coordinator.active_lease(session_id).is_none());
    assert!(project_executions(shared_sess.lock().await.entries())
        .iter()
        .any(|r| r.run_id == "run-exhausted-002" && r.status == ExecutionStatus::Failed));
}
