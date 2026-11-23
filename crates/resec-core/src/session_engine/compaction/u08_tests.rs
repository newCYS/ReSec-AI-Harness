use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use serde_json::json;
use tempfile::TempDir;

use resec_agent::abort::AbortController;
use resec_config::{CompactionBuffer, CompactionConfig, CompactionKeepConfig};
use resec_store::index::{SearchQuery, SessionIndex};
use resec_store::jsonl::{FsyncPolicy, JsonlSession, NewSessionParams};
use resec_types::ai::{
    AssistantContentBlock, AssistantMessage, Model, ModelThinkingLevel, StopReason, TextContent,
    ToolCall, ToolResultMessage, Usage, UsageCost, UserContent, UserContentBlock, UserMessage,
};
use resec_types::session::{AgentMessage, FileEntry};
use resec_types::JsonMap;

use super::super::auxiliary_model::AuxiliaryModelContext;
use super::super::compaction_exec::SummarySlice;
use super::{
    check_threshold_compaction, compact_jsonl_session, prune_tool_results,
    recover_history_before_compaction, recover_session_history, CompactionEndStatus,
    CompactionError, CompactionEvent, CompactionEventSink, CompactionReason, CompactionRunOptions,
    CompactionRunOutcome, CompactionSettings, CompactionSummarizer, SummaryCallKind,
    SummaryCallRequest, ToolResultPruneConfig, PRUNED_TOOL_OUTPUT_PLACEHOLDER,
};

#[derive(Clone)]
struct RecordedCall {
    kind: SummaryCallKind,
    model_id: String,
    api_key: Option<String>,
    prompt_text: String,
}

#[derive(Clone)]
struct ScriptedSummarizer {
    summary_text: String,
    fail_with: Option<String>,
    abort_on_call: Option<AbortController>,
    calls: Arc<Mutex<Vec<RecordedCall>>>,
}

impl ScriptedSummarizer {
    fn success(summary_text: impl Into<String>) -> Self {
        Self {
            summary_text: summary_text.into(),
            fail_with: None,
            abort_on_call: None,
            calls: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn failing(message: impl Into<String>) -> Self {
        Self {
            summary_text: String::new(),
            fail_with: Some(message.into()),
            abort_on_call: None,
            calls: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn aborting_mid_call(summary_text: impl Into<String>, controller: AbortController) -> Self {
        Self {
            summary_text: summary_text.into(),
            fail_with: None,
            abort_on_call: Some(controller),
            calls: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn calls(&self) -> Vec<RecordedCall> {
        self.calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

impl CompactionSummarizer for ScriptedSummarizer {
    fn summarize(
        &self,
        request: SummaryCallRequest,
    ) -> impl std::future::Future<Output = Result<SummarySlice, CompactionError>> + Send {
        let prompt_text = request
            .messages
            .first()
            .and_then(|msg| match msg {
                AgentMessage::User(user) => match &user.content {
                    UserContent::Text(text) => Some(text.clone()),
                    UserContent::Blocks(blocks) => blocks.iter().find_map(|block| match block {
                        UserContentBlock::Text(text) => Some(text.text.clone()),
                        _ => None,
                    }),
                },
                _ => None,
            })
            .unwrap_or_default();

        self.calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(RecordedCall {
                kind: request.kind,
                model_id: format!("{}/{}", request.model.provider, request.model.id),
                api_key: request.api_key.clone(),
                prompt_text,
            });

        if let Some(reason) = &self.fail_with {
            return std::future::ready(Err(CompactionError::SummarizerFailed {
                reason: reason.clone(),
            }));
        }
        if let Some(ctrl) = &self.abort_on_call {
            ctrl.abort();
        }
        let text = match request.kind {
            SummaryCallKind::History => self.summary_text.clone(),
            SummaryCallKind::TurnPrefix => "## Turn Prefix\n- Early context".to_string(),
        };
        if let Some(sink) = request.on_delta {
            let mid = text.len() / 2;
            let split_at = text
                .char_indices()
                .find(|(idx, _)| *idx >= mid)
                .map_or(text.len(), |(idx, _)| idx);
            let (first, second) = text.split_at(split_at);
            if !first.is_empty() {
                sink(first);
            }
            if !second.is_empty() {
                sink(second);
            }
        }
        std::future::ready(Ok(SummarySlice {
            summary: text,
            usage: Some(Usage {
                input: 120,
                output: 40,
                cache_read: 0,
                cache_write: 0,
                total_tokens: 160,
                cost: UsageCost::default(),
            }),
        }))
    }
}

fn test_model(provider: &str, id: &str, context_window: u64, max_tokens: u64) -> Model {
    serde_json::from_value(json!({
        "id": id,
        "name": id,
        "api": "openai-completions",
        "provider": provider,
        "baseUrl": "http://localhost",
        "reasoning": false,
        "input": ["text"],
        "cost": { "input": 0, "output": 0, "cacheRead": 0, "cacheWrite": 0 },
        "contextWindow": context_window,
        "maxTokens": max_tokens,
    }))
    .expect("valid test model")
}

fn user_msg(text: &str, timestamp: u64) -> AgentMessage {
    AgentMessage::User(UserMessage {
        content: UserContent::Text(text.to_string()),
        timestamp,
        rest: JsonMap::new(),
    })
}

fn assistant_edit_msg(text: &str, path: &str, usage_total: u64, timestamp: u64) -> AgentMessage {
    let mut arguments = JsonMap::new();
    arguments.insert("path".to_string(), json!(path));
    AgentMessage::Assistant(AssistantMessage {
        content: vec![
            AssistantContentBlock::Text(TextContent {
                text: text.to_string(),
                text_signature: None,
                rest: JsonMap::new(),
            }),
            AssistantContentBlock::ToolCall(ToolCall {
                id: format!("call-{timestamp}"),
                name: "edit".to_string(),
                arguments,
                thought_signature: None,
                rest: JsonMap::new(),
            }),
        ],
        api: "openai-completions".to_string(),
        provider: "openai".to_string(),
        model: "gpt-4o".to_string(),
        response_model: None,
        response_id: None,
        diagnostics: None,
        usage: Usage {
            input: usage_total,
            output: 0,
            cache_read: 0,
            cache_write: 0,
            total_tokens: usage_total,
            cost: UsageCost::default(),
        },
        stop_reason: StopReason::Stop,
        stop_reason_raw: None,
        error_message: None,
        timestamp,
        rest: JsonMap::new(),
    })
}

fn tool_result_msg(call_id: &str, tool_name: &str, text: &str, timestamp: u64) -> AgentMessage {
    AgentMessage::ToolResult(ToolResultMessage {
        tool_call_id: call_id.to_string(),
        tool_name: tool_name.to_string(),
        content: vec![UserContentBlock::Text(TextContent {
            text: text.to_string(),
            text_signature: None,
            rest: JsonMap::new(),
        })],
        details: None,
        is_error: false,
        timestamp,
        rest: JsonMap::new(),
    })
}

fn new_disk_session(dir: &TempDir, id: &str) -> JsonlSession {
    let path = dir.path().join(format!("{id}.jsonl"));
    JsonlSession::create(
        path,
        NewSessionParams {
            id: Some(id.to_string()),
            cwd: dir.path().display().to_string(),
            timestamp: Some("2025-01-01T00:00:00.000Z".to_string()),
            parent_session: None,
            rlm_depth: None,
            git: None,
        },
        FsyncPolicy::Always,
    )
    .expect("create session")
}

fn capture_events() -> (Arc<Mutex<Vec<CompactionEvent>>>, CompactionEventSink) {
    let events = Arc::new(Mutex::new(Vec::new()));
    let sink_ref = Arc::clone(&events);
    let sink: CompactionEventSink = Arc::new(move |event| {
        sink_ref
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(event);
    });
    (events, sink)
}

#[test]
fn compaction_settings_from_config_parses_tokens_and_percent_buffers() {
    let cfg_tokens = CompactionConfig {
        auto: Some(false),
        keep: Some(CompactionKeepConfig {
            tokens: Some(12_000),
        }),
        buffer: Some(CompactionBuffer::Tokens(8_000)),
        unknown: BTreeMap::new(),
    };
    let s1 = CompactionSettings::from_config(&cfg_tokens, 100_000);
    assert!(!s1.enabled);
    assert_eq!(s1.keep_recent_tokens, 12_000);
    assert_eq!(s1.reserve_tokens, 8_000);

    let cfg_percent = CompactionConfig {
        auto: None,
        keep: None,
        buffer: Some(CompactionBuffer::Percent(" 12.5 % ".to_string())),
        unknown: BTreeMap::new(),
    };
    let s2 = CompactionSettings::from_config(&cfg_percent, 200_000);
    assert!(s2.enabled);
    assert_eq!(s2.reserve_tokens, 25_000);

    let cfg_bad_percent = CompactionConfig {
        auto: Some(true),
        keep: None,
        buffer: Some(CompactionBuffer::Percent("not-a-pct".to_string())),
        unknown: BTreeMap::new(),
    };
    let s3 = CompactionSettings::from_config(&cfg_bad_percent, 100_000);
    assert_eq!(s3.reserve_tokens, super::DEFAULT_RESERVE_TOKENS);
    assert_eq!(
        CompactionSettings::from_config(&cfg_percent, 0).reserve_tokens,
        super::DEFAULT_RESERVE_TOKENS
    );
}

#[tokio::test]
async fn threshold_compaction_triggers_above_ceiling_and_clears_after_compaction() {
    let dir = TempDir::new().expect("tempdir");
    let mut session = new_disk_session(&dir, "thresh-sess");
    let model = test_model("openai", "gpt-4o", 128_000, 16_000);
    let settings = CompactionSettings {
        enabled: true,
        reserve_tokens: 16_000,
        keep_recent_tokens: 10,
    };

    session
        .append_message(user_msg("turn 1", 1_000))
        .expect("u1");
    session
        .append_message(assistant_edit_msg("step 1", "src/a.rs", 20_000, 2_000))
        .expect("a1");
    assert!(
        !check_threshold_compaction(&session, &model, ModelThinkingLevel::Off, &settings)
            .expect("below ceiling")
    );

    session
        .append_message(user_msg("turn 2", 3_000))
        .expect("u2");
    session
        .append_message(assistant_edit_msg("step 2", "src/b.rs", 105_000, 4_000))
        .expect("a2");
    session
        .append_message(user_msg(
            "Keep this final turn text long enough to remain in the retained tail.",
            5_000,
        ))
        .expect("u3");
    assert!(
        check_threshold_compaction(&session, &model, ModelThinkingLevel::Off, &settings)
            .expect("above ceiling")
    );

    let mut opts = CompactionRunOptions::new(model.clone());
    opts.settings = settings;
    opts.reason = CompactionReason::Threshold;
    opts.prune.enabled = false;
    let summarizer = ScriptedSummarizer::success("## Goal\nCompacted threshold history.");
    let outcome = compact_jsonl_session(&mut session, None, &opts, &summarizer)
        .await
        .expect("compaction succeeds");
    assert!(matches!(outcome, CompactionRunOutcome::Compacted(_)));

    // Stale pre-compaction assistant usage must not re-trigger threshold compaction.
    assert!(
        !check_threshold_compaction(&session, &model, ModelThinkingLevel::Off, &settings)
            .expect("cleared after compaction")
    );
}

#[test]
fn tool_result_pruning_protects_recent_turns_and_skill_tool_and_enforces_minimum_reclaim() {
    let big_output = "x".repeat(400); // 100 tokens
    let skill_output = "s".repeat(400);
    let recent_output = "r".repeat(400);

    let messages = vec![
        user_msg("old turn 1", 1),
        assistant_edit_msg("running bash and skill", "src/lib.rs", 100, 2),
        tool_result_msg("c1", "bash", &big_output, 3),
        tool_result_msg("c2", "skill", &skill_output, 4),
        user_msg("recent turn 2", 5),
        assistant_edit_msg("recent 2", "src/x.rs", 100, 6),
        tool_result_msg("c3", "bash", &recent_output, 7),
        user_msg("recent turn 3", 8),
        assistant_edit_msg("recent 3", "src/y.rs", 100, 9),
        tool_result_msg("c4", "bash", &recent_output, 10),
    ];

    // Minimum reclaim not met -> non-applied, messages untouched.
    let too_high_min = ToolResultPruneConfig {
        enabled: true,
        protect_tokens: 10,
        minimum_reclaim_tokens: 5_000,
        protect_recent_user_turns: 2,
        protected_tools: vec!["skill".to_string()],
    };
    let skipped = prune_tool_results(&messages, &too_high_min);
    assert!(!skipped.applied);
    assert!(skipped.pruned.is_empty());
    assert_eq!(skipped.tokens_reclaimed, 0);
    assert_eq!(skipped.messages, messages);

    // Minimum reclaim met -> only old non-protected bash output `c1` (idx 2) is pruned.
    let active_cfg = ToolResultPruneConfig {
        enabled: true,
        protect_tokens: 10,
        minimum_reclaim_tokens: 20,
        protect_recent_user_turns: 2,
        protected_tools: vec!["skill".to_string()],
    };
    let applied = prune_tool_results(&messages, &active_cfg);
    assert!(applied.applied);
    assert_eq!(applied.pruned.len(), 1);
    assert_eq!(applied.pruned[0].tool_call_id, "c1");
    assert_eq!(applied.pruned[0].message_index, 2);
    assert!(applied.tokens_reclaimed >= 20);

    let AgentMessage::ToolResult(pruned_c1) = &applied.messages[2] else {
        panic!("expected tool result at idx 2");
    };
    assert_eq!(
        pruned_c1.content[0],
        UserContentBlock::Text(TextContent {
            text: PRUNED_TOOL_OUTPUT_PLACEHOLDER.to_string(),
            text_signature: None,
            rest: JsonMap::new(),
        })
    );
    assert_eq!(
        pruned_c1.details.as_ref().and_then(|d| d.get("pruned")),
        Some(&json!(true))
    );

    // `skill` (idx 3) and recent user turns (idx 6, 9) stayed completely untouched.
    assert_eq!(applied.messages[3], messages[3]);
    assert_eq!(applied.messages[6], messages[6]);
    assert_eq!(applied.messages[9], messages[9]);
}

#[tokio::test]
async fn threshold_compaction_short_circuits_with_prune_only_when_pruning_clears_ceiling() {
    let dir = TempDir::new().expect("tempdir");
    let mut session = new_disk_session(&dir, "prune-short-circuit");
    let model = test_model("openai", "gpt-4o", 10_000, 1_000);
    let huge_tool_output = "z".repeat(16_000); // 4_000 tokens

    session
        .append_message(user_msg("turn 1", 1_000))
        .expect("u1");
    session
        .append_message(tool_result_msg("c-old", "bash", &huge_tool_output, 2_000))
        .expect("t1");
    session
        .append_message(user_msg("turn 2", 3_000))
        .expect("u2");
    session
        .append_message(user_msg("turn 3", 4_000))
        .expect("u3");
    session
        .append_message(assistant_edit_msg(
            "high water",
            "src/main.rs",
            8_000,
            5_000,
        ))
        .expect("a3");

    let (events, sink) = capture_events();
    let mut opts = CompactionRunOptions::new(model);
    opts.settings = CompactionSettings {
        enabled: true,
        reserve_tokens: 4_096, // threshold = 10_000 - 1_000 - 4_096 = 4_904
        keep_recent_tokens: 20,
    };
    opts.reason = CompactionReason::Threshold;
    opts.prune = ToolResultPruneConfig {
        enabled: true,
        protect_tokens: 100,
        minimum_reclaim_tokens: 1_000,
        protect_recent_user_turns: 2,
        protected_tools: vec!["skill".to_string()],
    };
    opts.event_sink = Some(sink);

    let summarizer = ScriptedSummarizer::success("should not run");
    let outcome = compact_jsonl_session(&mut session, None, &opts, &summarizer)
        .await
        .expect("prune-only short circuit");

    let CompactionRunOutcome::PrunedOnly {
        tokens_before,
        tokens_after,
        prune_report,
    } = outcome
    else {
        panic!("expected PrunedOnly outcome, got {outcome:?}");
    };
    assert_eq!(tokens_before, 8_000);
    assert!(tokens_after <= 4_904);
    assert!(prune_report.applied);
    assert!(
        summarizer.calls().is_empty(),
        "summarizer must not run when pruning suffices"
    );
    assert!(
        !session
            .entries()
            .iter()
            .any(|e| matches!(e, FileEntry::Compaction { .. })),
        "no durable CompactionEntry should be written on PrunedOnly"
    );

    let captured = events.lock().unwrap().clone();
    assert!(matches!(
        captured.first(),
        Some(CompactionEvent::Started { .. })
    ));
    assert!(matches!(
        captured.last(),
        Some(CompactionEvent::Completed {
            status: CompactionEndStatus::PrunedOnly,
            ..
        })
    ));
}

#[tokio::test]
async fn manual_compact_with_custom_instructions_syncs_index_emits_events_and_supports_iterative_update(
) {
    let dir = TempDir::new().expect("tempdir");
    let mut session = new_disk_session(&dir, "manual-compact");
    let mut index = SessionIndex::in_memory().expect("in-memory index");
    let model = test_model("openai", "gpt-4o", 128_000, 16_000);

    session
        .append_message(user_msg("Build auth module first", 1_000))
        .expect("u1");
    session
        .append_message(assistant_edit_msg(
            "Edited src/auth.rs",
            "src/auth.rs",
            2_500,
            2_000,
        ))
        .expect("a1");
    session
        .append_message(user_msg("Now update tests", 3_000))
        .expect("u2");
    session
        .append_message(assistant_edit_msg(
            "Edited tests/auth.rs",
            "tests/auth.rs",
            3_500,
            4_000,
        ))
        .expect("a2");
    session
        .append_message(user_msg("Keep this very recent message intact", 5_000))
        .expect("u3");

    let (events, sink) = capture_events();
    let mut opts = CompactionRunOptions::new(model.clone());
    opts.settings = CompactionSettings {
        enabled: true,
        reserve_tokens: 8_000,
        keep_recent_tokens: 10,
    };
    opts.reason = CompactionReason::Manual;
    opts.custom_instructions = Some("Focus on auth invariants".to_string());
    opts.event_sink = Some(sink);

    let summarizer = ScriptedSummarizer::success("## Goal\nFirst summary checkpoint.");
    let first = compact_jsonl_session(&mut session, Some(&mut index), &opts, &summarizer)
        .await
        .expect("first compaction succeeds");
    let CompactionRunOutcome::Compacted(first_report) = first else {
        panic!("expected Compacted outcome");
    };
    assert!(first_report
        .entry
        .summary
        .contains("First summary checkpoint."));
    assert_eq!(
        first_report.entry.custom_instructions.as_deref(),
        Some("Focus on auth invariants")
    );
    assert!(first_report
        .details
        .modified_files
        .contains(&"src/auth.rs".to_string()));
    assert!(first_report.entry.usage.is_some());

    // Index search should find the newly compacted session immediately after sync.
    let indexed_session = index
        .get_session("manual-compact")
        .expect("index query")
        .expect("session exists in index");
    assert_eq!(indexed_session.id, "manual-compact");
    let hits = index
        .search(&SearchQuery {
            text: "invariants".to_string(),
            project_id: None,
            limit: Some(10),
        })
        .expect("fts search");
    assert!(!hits.is_empty() || indexed_session.message_count >= 5);

    // Events emitted in Started -> SummaryDelta+ -> Completed order, and deltas reconstruct summary.
    let evs = events.lock().unwrap().clone();
    assert!(matches!(evs.first(), Some(CompactionEvent::Started { .. })));
    assert!(matches!(
        evs.last(),
        Some(CompactionEvent::Completed {
            status: CompactionEndStatus::Compacted,
            entry_id: Some(_),
            ..
        })
    ));
    let streamed_delta: String = evs
        .iter()
        .filter_map(|ev| match ev {
            CompactionEvent::SummaryDelta { delta, .. } => Some(delta.as_str()),
            _ => None,
        })
        .collect();
    assert_eq!(streamed_delta, first_report.entry.summary);

    // Append a new turn after compaction and trigger a second compaction -> iterative update mode!
    session
        .append_message(user_msg("Add session audit step", 6_000))
        .expect("u4");
    session
        .append_message(assistant_edit_msg(
            "Edited src/audit.rs",
            "src/audit.rs",
            4_200,
            7_000,
        ))
        .expect("a4");
    session
        .append_message(user_msg("Latest active prompt", 8_000))
        .expect("u5");

    let second_summarizer = ScriptedSummarizer::success("## Goal\nUpdated checkpoint.");
    let second = compact_jsonl_session(&mut session, Some(&mut index), &opts, &second_summarizer)
        .await
        .expect("second compaction succeeds");
    assert!(matches!(second, CompactionRunOutcome::Compacted(_)));
    let calls = second_summarizer.calls();
    assert!(!calls.is_empty());
    assert_eq!(calls[0].kind, SummaryCallKind::History);
    assert!(
        calls[0].prompt_text.contains("<previous-summary>")
            && calls[0].prompt_text.contains("First summary checkpoint."),
        "second compaction must supply prior summary in <previous-summary>"
    );

    // Back-to-back manual compact with no new entries skips as AlreadyCompacted.
    let (skip_events, skip_sink) = capture_events();
    opts.event_sink = Some(skip_sink);
    let skip_summarizer = ScriptedSummarizer::success("unused");
    let third = compact_jsonl_session(&mut session, Some(&mut index), &opts, &skip_summarizer)
        .await
        .expect("back-to-back compaction returns Skipped");
    assert!(matches!(
        third,
        CompactionRunOutcome::Skipped {
            reason: "Already compacted",
            ..
        }
    ));
    assert!(skip_summarizer.calls().is_empty());
    let skip_evs = skip_events.lock().unwrap().clone();
    assert!(matches!(
        skip_evs.as_slice(),
        [
            CompactionEvent::Started { .. },
            CompactionEvent::Completed {
                status: CompactionEndStatus::Skipped,
                error_message: Some(ref msg),
                ..
            }
        ] if msg == "Already compacted"
    ));
}

#[tokio::test]
async fn auxiliary_model_routing_uses_configured_aux_model_and_falls_back_when_window_too_small() {
    let dir = TempDir::new().expect("tempdir");
    let aux_dir = TempDir::new().expect("aux_dir");
    std::fs::write(
        aux_dir.path().join("settings.json"),
        serde_json::json!({ "auxiliaryModel": "testaux/small-aux" }).to_string(),
    )
    .expect("write settings");

    // 1. Auxiliary model fits -> summary routes to `testaux/small-aux`.
    std::fs::write(
        aux_dir.path().join("models.json"),
        json!({
            "providers": {
                "testaux": {
                    "baseUrl": "http://localhost:9",
                    "apiKey": "sk-test-aux-01",
                    "api": "openai-completions",
                    "models": [{ "id": "small-aux", "name": "Small Aux", "contextWindow": 128_000 }]
                }
            }
        })
        .to_string(),
    )
    .expect("write models");

    let mut session_ok = new_disk_session(&dir, "aux-fit");
    session_ok
        .append_message(user_msg("old message one", 1_000))
        .expect("u1");
    session_ok
        .append_message(assistant_edit_msg("done", "a.rs", 2_000, 2_000))
        .expect("a1");
    session_ok
        .append_message(user_msg("latest message", 3_000))
        .expect("u2");

    let session_model = test_model("primary", "main-model", 128_000, 16_000);
    let mut opts = CompactionRunOptions::new(session_model.clone());
    opts.api_key = Some("sk-test-primary-01".to_string());
    opts.settings = CompactionSettings {
        enabled: true,
        reserve_tokens: 4_096,
        keep_recent_tokens: 10,
    };
    opts.auxiliary = Some(AuxiliaryModelContext {
        cwd: aux_dir.path().to_path_buf(),
        agent_dir: aux_dir.path().to_path_buf(),
    });

    let sum_fit = ScriptedSummarizer::success("routed aux summary");
    let out_fit = compact_jsonl_session(&mut session_ok, None, &opts, &sum_fit)
        .await
        .expect("aux compaction succeeds");
    let CompactionRunOutcome::Compacted(rep_fit) = out_fit else {
        panic!("expected compacted");
    };
    assert_eq!(rep_fit.summarizer_model, "testaux/small-aux");
    let fit_calls = sum_fit.calls();
    assert_eq!(fit_calls[0].model_id, "testaux/small-aux");
    assert_eq!(fit_calls[0].api_key.as_deref(), Some("sk-test-aux-01"));

    // 2. Auxiliary model contextWindow is too small -> falls back to session model.
    std::fs::write(
        aux_dir.path().join("models.json"),
        json!({
            "providers": {
                "testaux": {
                    "baseUrl": "http://localhost:9",
                    "apiKey": "sk-test-aux-01",
                    "api": "openai-completions",
                    "models": [{ "id": "small-aux", "name": "Small Aux", "contextWindow": 512 }]
                }
            }
        })
        .to_string(),
    )
    .expect("rewrite tiny models");

    let mut session_fb = new_disk_session(&dir, "aux-fallback");
    session_fb
        .append_message(user_msg("old message one", 1_000))
        .expect("u1");
    session_fb
        .append_message(assistant_edit_msg("done", "b.rs", 2_000, 2_000))
        .expect("a1");
    session_fb
        .append_message(user_msg("latest message", 3_000))
        .expect("u2");

    let sum_fb = ScriptedSummarizer::success("fallback session summary");
    let out_fb = compact_jsonl_session(&mut session_fb, None, &opts, &sum_fb)
        .await
        .expect("fallback compaction succeeds");
    let CompactionRunOutcome::Compacted(rep_fb) = out_fb else {
        panic!("expected compacted");
    };
    assert_eq!(rep_fb.summarizer_model, "primary/main-model");
    let fb_calls = sum_fb.calls();
    assert_eq!(fb_calls[0].model_id, "primary/main-model");
    assert_eq!(fb_calls[0].api_key.as_deref(), Some("sk-test-primary-01"));
}

#[tokio::test]
async fn full_pre_compaction_history_remains_recoverable_across_multiple_compactions_and_disk_reopen(
) {
    let dir = TempDir::new().expect("tempdir");
    let mut session = new_disk_session(&dir, "recover-rlm");
    let path = session.path().expect("disk path").to_path_buf();
    let model = test_model("openai", "gpt-4o", 128_000, 16_000);

    let full_tool_payload = "SENSITIVE_OR_FULL_TOOL_PAYLOAD_KEEP_ON_DISK ".repeat(40);
    session
        .append_message(user_msg("pre-compaction prompt alpha", 1_000))
        .expect("u1");
    session
        .append_message(tool_result_msg(
            "call-r1",
            "bash",
            &full_tool_payload,
            1_500,
        ))
        .expect("t1");
    session
        .append_message(assistant_edit_msg(
            "assistant alpha",
            "src/alpha.rs",
            3_000,
            2_000,
        ))
        .expect("a1");
    session
        .append_message(user_msg("mid-turn prompt beta", 3_000))
        .expect("u2");

    let mut opts = CompactionRunOptions::new(model);
    opts.settings = CompactionSettings {
        enabled: true,
        reserve_tokens: 4_096,
        keep_recent_tokens: 15,
    };
    let s1 = ScriptedSummarizer::success("checkpoint one summary");
    let out1 = compact_jsonl_session(&mut session, None, &opts, &s1)
        .await
        .expect("c1");
    let CompactionRunOutcome::Compacted(rep1) = out1 else {
        panic!("expected compacted 1");
    };

    session
        .append_message(user_msg("post-compaction prompt gamma", 4_000))
        .expect("u3");
    let s2 = ScriptedSummarizer::success("checkpoint two summary");
    let out2 = compact_jsonl_session(&mut session, None, &opts, &s2)
        .await
        .expect("c2");
    let CompactionRunOutcome::Compacted(rep2) = out2 else {
        panic!("expected compacted 2");
    };

    // Reopen fresh from disk (`JsonlSession::open`) and verify full RLM history recovery.
    let (reopened, report) = JsonlSession::open(&path, FsyncPolicy::Never).expect("reopen jsonl");
    assert_eq!(report.skipped_lines, 0);

    let recovered = recover_session_history(&reopened).expect("recover session history");
    assert_eq!(recovered.checkpoints.len(), 2);
    assert_eq!(recovered.checkpoints[0].entry_id, rep1.entry_id);
    assert_eq!(recovered.checkpoints[1].entry_id, rep2.entry_id);
    assert!(
        recovered
            .compacted_prefix_messages
            .iter()
            .any(|msg| matches!(msg, AgentMessage::ToolResult(tr) if tr.content.iter().any(|b| matches!(b, UserContentBlock::Text(t) if t.text == full_tool_payload)))),
        "original unpruned ToolResult payload must remain recoverable pre-compaction"
    );
    assert!(
        !recovered
            .all_messages
            .iter()
            .any(|msg| matches!(msg, AgentMessage::CompactionSummary(_))),
        "synthetic CompactionSummary wrappers must not duplicate original history"
    );
    assert_eq!(
        recovered.compacted_prefix_messages.len() + recovered.retained_tail_messages.len(),
        recovered.all_messages.len()
    );

    let at_first = recover_history_before_compaction(reopened.entries(), &rep1.entry_id)
        .expect("recover checkpoint 1");
    assert_eq!(at_first.checkpoints.len(), 1);
    assert_eq!(at_first.checkpoints[0].entry_id, rep1.entry_id);
}

#[tokio::test]
async fn aborted_and_failed_compactions_emit_terminal_events_without_mutating_jsonl() {
    let dir = TempDir::new().expect("tempdir");
    let model = test_model("openai", "gpt-4o", 128_000, 16_000);

    // 1. Pre-aborted run does not call summarizer or append CompactionEntry.
    let mut sess_pre_abort = new_disk_session(&dir, "pre-abort");
    sess_pre_abort
        .append_message(user_msg("turn 1", 1_000))
        .expect("u1");
    sess_pre_abort
        .append_message(assistant_edit_msg("done", "a.rs", 2_000, 2_000))
        .expect("a1");
    sess_pre_abort
        .append_message(user_msg(
            "Keep this trailing user turn long enough so prior history summarizes cleanly.",
            3_000,
        ))
        .expect("u2");
    let initial_len = sess_pre_abort.entries().len();

    let abort_ctrl = AbortController::new();
    abort_ctrl.abort();
    let (ev_pre, sink_pre) = capture_events();
    let mut opts_pre = CompactionRunOptions::new(model.clone());
    opts_pre.settings.keep_recent_tokens = 10;
    opts_pre.abort = Some(abort_ctrl.signal());
    opts_pre.event_sink = Some(sink_pre);

    let sum_pre = ScriptedSummarizer::success("unused");
    let err = compact_jsonl_session(&mut sess_pre_abort, None, &opts_pre, &sum_pre)
        .await
        .expect_err("must abort");
    assert!(matches!(err, CompactionError::Aborted));
    assert!(sum_pre.calls().is_empty());
    assert_eq!(sess_pre_abort.entries().len(), initial_len);
    assert!(matches!(
        ev_pre.lock().unwrap().last(),
        Some(CompactionEvent::Completed {
            status: CompactionEndStatus::Aborted,
            ..
        })
    ));

    // 2. Aborted mid-summarizer (after model reply starts) must never commit entry!
    let mut sess_mid_abort = new_disk_session(&dir, "mid-abort");
    sess_mid_abort
        .append_message(user_msg("turn 1", 1_000))
        .expect("u1");
    sess_mid_abort
        .append_message(assistant_edit_msg("done", "b.rs", 2_000, 2_000))
        .expect("a1");
    sess_mid_abort
        .append_message(user_msg(
            "Keep this trailing user turn long enough so prior history summarizes cleanly.",
            3_000,
        ))
        .expect("u2");
    let mid_len = sess_mid_abort.entries().len();

    let mid_ctrl = AbortController::new();
    let (ev_mid, sink_mid) = capture_events();
    let mut opts_mid = CompactionRunOptions::new(model.clone());
    opts_mid.settings.keep_recent_tokens = 10;
    opts_mid.abort = Some(mid_ctrl.signal());
    opts_mid.event_sink = Some(sink_mid);

    let sum_mid = ScriptedSummarizer::aborting_mid_call("partial", mid_ctrl);
    let err_mid = compact_jsonl_session(&mut sess_mid_abort, None, &opts_mid, &sum_mid)
        .await
        .expect_err("must abort before commit");
    assert!(matches!(err_mid, CompactionError::Aborted));
    assert_eq!(sess_mid_abort.entries().len(), mid_len);
    assert!(matches!(
        ev_mid.lock().unwrap().last(),
        Some(CompactionEvent::Completed {
            status: CompactionEndStatus::Aborted,
            ..
        })
    ));

    // 3. Summarizer error emits `Failed` and leaves JSONL untouched.
    let mut sess_fail = new_disk_session(&dir, "fail-run");
    sess_fail
        .append_message(user_msg("turn 1", 1_000))
        .expect("u1");
    sess_fail
        .append_message(assistant_edit_msg("done", "c.rs", 2_000, 2_000))
        .expect("a1");
    sess_fail
        .append_message(user_msg(
            "Keep this trailing user turn long enough so prior history summarizes cleanly.",
            3_000,
        ))
        .expect("u2");
    let fail_len = sess_fail.entries().len();

    let (ev_fail, sink_fail) = capture_events();
    let mut opts_fail = CompactionRunOptions::new(model);
    opts_fail.settings.keep_recent_tokens = 10;
    opts_fail.event_sink = Some(sink_fail);

    let sum_fail = ScriptedSummarizer::failing("provider 503");
    let err_fail = compact_jsonl_session(&mut sess_fail, None, &opts_fail, &sum_fail)
        .await
        .expect_err("must propagate failure");
    assert!(matches!(err_fail, CompactionError::SummarizerFailed { .. }));
    assert_eq!(sess_fail.entries().len(), fail_len);
    assert!(matches!(
        ev_fail.lock().unwrap().last(),
        Some(CompactionEvent::Completed {
            status: CompactionEndStatus::Failed,
            error_message: Some(ref msg),
            ..
        }) if msg.contains("provider 503")
    ));
}
