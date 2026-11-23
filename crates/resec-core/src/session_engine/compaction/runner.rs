//! Durable `JSONL` compaction runner with threshold/manual triggers,
//! non-destructive tool-result pruning, auxiliary model routing, abort safety,
//! optional `SQLite` index synchronization, and typed lifecycle events.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use resec_agent::abort::AbortSignal;
use resec_store::index::{IndexError, SessionIndex};
use resec_store::jsonl::{JsonlSession, JsonlStoreError};
use resec_types::ai::{Model, ModelThinkingLevel};
use resec_types::session::{AgentMessage, CompactionEntry, FileEntry};

use crate::session::build_session_context;

use super::super::auxiliary_model::{resolve_auxiliary_model, AuxiliaryModelContext};
use super::super::compact_session::{
    estimate_summary_request_tokens, history_summary_completion_budget, message_from_entry,
    prepare_compaction, turn_prefix_summary_completion_budget, CompactionPreparation,
};
use super::super::compaction_exec::{
    build_summarization_request, build_turn_prefix_request, compaction_entry_for,
    complete_summary_call, details_for, file_ops_block, split_summary, summed_usage,
    CompactionDetails, CompactionResult, SummaryDeltaSink, SummarySlice, NO_PRIOR_HISTORY,
};
use super::{
    estimate_context_tokens, estimate_tokens, prune_tool_results, recover_full_history,
    request_output_budget, should_compact, threshold_compaction_due, CompactionSettings,
    RecoveredHistory, ToolResultPruneConfig, ToolResultPruneReport,
};

/// Cause triggering a compaction run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompactionReason {
    /// Operator-initiated `/compact [instructions]`.
    Manual,
    /// Automatic threshold crossing (`context_tokens > compaction_threshold(...)`).
    Threshold,
    /// Provider context-window overflow recovery.
    Overflow,
}

impl CompactionReason {
    /// Canonical lowercase wire identifier (`"manual"`, `"threshold"`, `"overflow"`).
    #[must_use]
    pub const fn wire(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::Threshold => "threshold",
            Self::Overflow => "overflow",
        }
    }
}

/// Terminal disposition reported in [`CompactionEvent::Completed`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CompactionEndStatus {
    /// Summarized older history, persisted a [`CompactionEntry`], and rebuilt active context.
    Compacted,
    /// Non-destructive tool-result pruning alone dropped tokens below threshold (no entry appended).
    PrunedOnly,
    /// Nothing eligible to compact (`AlreadyCompacted` or `TooShort`).
    Skipped,
    /// Cancelled via [`AbortSignal`] before commit; session store left untouched.
    Aborted,
    /// Summarizer or persistence error prevented commit.
    Failed,
}

/// Structured compaction lifecycle event emitted to observers and logs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum CompactionEvent {
    /// Compaction evaluation or execution started.
    #[serde(rename = "compaction_start", rename_all = "camelCase")]
    Started {
        /// Session id being compacted.
        session_id: String,
        /// Trigger cause.
        reason: CompactionReason,
        /// Optional `/compact <instructions>` guidance.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        custom_instructions: Option<String>,
        /// Pre-compaction context token estimate.
        tokens_before: u64,
        /// Resolved `provider/model-id` executing the summary (or session model on skip/prune).
        model: String,
    },
    /// Incremental text chunk streamed by the summarization model.
    #[serde(rename = "compaction_summary_delta", rename_all = "camelCase")]
    SummaryDelta {
        /// Session id being compacted.
        session_id: String,
        /// Incremental text delta.
        delta: String,
    },
    /// Terminal outcome of a compaction invocation.
    #[serde(rename = "compaction_end", rename_all = "camelCase")]
    Completed {
        /// Session id being compacted.
        session_id: String,
        /// Trigger cause.
        reason: CompactionReason,
        /// Terminal status.
        status: CompactionEndStatus,
        /// Appended compaction entry id, if committed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        entry_id: Option<String>,
        /// First kept entry id on the active branch, if committed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        first_kept_entry_id: Option<String>,
        /// Pre-compaction context token estimate.
        tokens_before: u64,
        /// Post-compaction (or post-pruning) token estimate, when computed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tokens_after: Option<u64>,
        /// Number of tool-result payloads cleared in memory.
        pruned_tool_results: usize,
        /// Net tokens reclaimed by tool-result pruning.
        pruned_tokens_reclaimed: u64,
        /// Final committed summary text, if any.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        summary: Option<String>,
        /// Error or skip detail when not committed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error_message: Option<String>,
    },
}

/// Callback receiving [`CompactionEvent`] updates synchronously during compaction.
pub type CompactionEventSink = Arc<dyn Fn(CompactionEvent) + Send + Sync>;

/// Errors returned by compaction checks, runner execution, and history recovery.
#[derive(Debug, Error)]
pub enum CompactionError {
    /// Durable `JSONL` store failure.
    #[error("compaction JSONL store error: {0}")]
    Jsonl(#[from] JsonlStoreError),
    /// Rebuildable `SQLite` index sync failure.
    #[error("compaction index sync error: {0}")]
    Index(#[from] IndexError),
    /// Run was cancelled via [`AbortSignal`].
    #[error("compaction aborted")]
    Aborted,
    /// Summarizer request or response failed.
    #[error("compaction summarizer failed: {reason}")]
    SummarizerFailed {
        /// Human-readable error detail.
        reason: String,
    },
    /// Requested compaction checkpoint id does not exist in entries.
    #[error("compaction checkpoint `{entry_id}` not found")]
    CheckpointNotFound {
        /// Missing checkpoint entry id.
        entry_id: String,
    },
}

/// Which summarization slice a [`CompactionSummarizer`] call generates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SummaryCallKind {
    /// Summarizes historical turns since the prior compaction boundary.
    History,
    /// Summarizes the discarded prefix of a split turn.
    TurnPrefix,
}

/// Inputs supplied to [`CompactionSummarizer::summarize`].
pub struct SummaryCallRequest {
    /// Target model (`auxiliaryModel` if routed and compatible, else session model).
    pub model: Model,
    /// Optional resolved provider API key.
    pub api_key: Option<String>,
    /// Optional merged request headers resolved from model registry/auth storage.
    pub headers: Option<BTreeMap<String, String>>,
    /// Completion token budget for this summarization pass.
    pub max_tokens: u64,
    /// User message(s) holding serialized conversation and instructions.
    pub messages: Vec<AgentMessage>,
    /// Slice kind (`History` or `TurnPrefix`).
    pub kind: SummaryCallKind,
    /// Optional delta sink for live text streaming on history passes.
    pub on_delta: Option<SummaryDeltaSink>,
}

/// Asynchronous summarizer seam used by [`compact_jsonl_session`].
pub trait CompactionSummarizer: Send + Sync {
    /// Summarizes the conversation slice described by `request`.
    fn summarize(
        &self,
        request: SummaryCallRequest,
    ) -> impl Future<Output = Result<SummarySlice, CompactionError>> + Send;
}

/// Production [`CompactionSummarizer`] calling `resec_ai::complete_simple` / `stream_simple`.
#[derive(Debug, Clone, Copy, Default)]
pub struct DefaultCompactionSummarizer;

impl CompactionSummarizer for DefaultCompactionSummarizer {
    async fn summarize(
        &self,
        request: SummaryCallRequest,
    ) -> Result<SummarySlice, CompactionError> {
        let failure = match request.kind {
            SummaryCallKind::History => "Summarization failed",
            SummaryCallKind::TurnPrefix => "Turn prefix summarization failed",
        };
        complete_summary_call(
            &request.model,
            request.api_key,
            request.headers,
            request.max_tokens,
            request.messages,
            request.on_delta,
            failure,
        )
        .await
        .map_err(|err| CompactionError::SummarizerFailed {
            reason: err.to_string(),
        })
    }
}

/// Configuration and runtime controls for [`compact_jsonl_session`].
#[derive(Clone)]
pub struct CompactionRunOptions {
    /// Active session model (context window + output budget baseline + fallback summarizer).
    pub model: Model,
    /// Optional API key for `model`.
    pub api_key: Option<String>,
    /// Session thinking level (contributes to `request_output_budget` in threshold checks).
    pub thinking_level: ModelThinkingLevel,
    /// Threshold and retention settings.
    pub settings: CompactionSettings,
    /// Non-destructive tool-result pruning policy.
    pub prune: ToolResultPruneConfig,
    /// Trigger reason (`Manual`, `Threshold`, `Overflow`).
    pub reason: CompactionReason,
    /// Optional `/compact <instructions>` guidance.
    pub custom_instructions: Option<String>,
    /// Optional context used to route summarization onto `auxiliaryModel`.
    pub auxiliary: Option<AuxiliaryModelContext>,
    /// Optional abort handle checked before summarization and before durable commit.
    pub abort: Option<AbortSignal>,
    /// Optional event observer receiving [`CompactionEvent`] updates.
    pub event_sink: Option<CompactionEventSink>,
    /// When `true` on non-manual runs, short-circuit as [`CompactionRunOutcome::PrunedOnly`] if
    /// tool-result pruning alone lowers tokens at or below threshold.
    pub allow_prune_only_short_circuit: bool,
}

impl CompactionRunOptions {
    /// Constructs default manual compaction options for `model`.
    #[must_use]
    pub fn new(model: Model) -> Self {
        Self {
            model,
            api_key: None,
            thinking_level: ModelThinkingLevel::Off,
            settings: CompactionSettings::default(),
            prune: ToolResultPruneConfig::default(),
            reason: CompactionReason::Manual,
            custom_instructions: None,
            auxiliary: None,
            abort: None,
            event_sink: None,
            allow_prune_only_short_circuit: true,
        }
    }
}

/// Detailed report returned when a durable [`CompactionEntry`] is committed.
#[derive(Debug, Clone, PartialEq)]
pub struct JsonlCompactionReport {
    /// Entry id of the newly persisted [`FileEntry::Compaction`].
    pub entry_id: String,
    /// Persisted compaction payload.
    pub entry: CompactionEntry,
    /// Summary text, `first_kept_entry_id`, `tokens_before`, and summarizer billing usage.
    pub result: CompactionResult,
    /// Read/modified file operation lists carried in structured details.
    pub details: CompactionDetails,
    /// Active post-compaction messages (with non-destructive tail pruning applied).
    pub active_messages: Vec<AgentMessage>,
    /// Tool-result pruning report over the post-compaction retained tail.
    pub prune_report: ToolResultPruneReport,
    /// Estimated active context tokens after compaction and tail pruning.
    pub tokens_after: u64,
    /// Full pre-compaction history snapshot recoverable from `session`.
    pub recovered_history: RecoveredHistory,
    /// `provider/model-id` that generated the summary.
    pub summarizer_model: String,
    /// Whether the compaction cut split a turn mid-execution.
    pub is_split_turn: bool,
}

/// Outcome of calling [`compact_jsonl_session`].
#[derive(Debug, Clone, PartialEq)]
pub enum CompactionRunOutcome {
    /// Summarized older history and persisted a durable compaction checkpoint.
    Compacted(Box<JsonlCompactionReport>),
    /// Non-manual run avoided summarization because in-memory tool-result pruning sufficed.
    PrunedOnly {
        /// Estimated tokens before pruning.
        tokens_before: u64,
        /// Estimated tokens remaining after pruning.
        tokens_after: u64,
        /// Pruning report containing the updated in-memory message list.
        prune_report: ToolResultPruneReport,
    },
    /// Compaction was skipped (`AlreadyCompacted` or `TooShort`).
    Skipped {
        /// User-facing skip reason.
        reason: &'static str,
        /// Pre-compaction context token estimate.
        tokens_before: u64,
    },
}

/// Returns `true` when the active branch of `session` crosses the effective compaction threshold
/// for `model`, `thinking`, and `settings`.
///
/// Usage recorded on or before the latest `CompactionSummary` does not re-trigger compaction.
///
/// # Errors
///
/// Returns [`CompactionError::Jsonl`] if `session`'s active branch cannot be traversed.
pub fn check_threshold_compaction(
    session: &JsonlSession,
    model: &Model,
    thinking: ModelThinkingLevel,
    settings: &CompactionSettings,
) -> Result<bool, CompactionError> {
    let _ = session.active_branch()?;
    let context = build_session_context(session.entries(), session.leaf_id());
    let max_output = request_output_budget(model, thinking);
    Ok(threshold_compaction_due(
        &context.messages,
        model.context_window,
        max_output,
        settings,
    ))
}

/// Runs threshold or manual compaction against `session`, optionally updating `index`.
///
/// On success, appends a durable [`CompactionEntry`] while keeping all pre-compaction entries
/// recoverable via [`super::recover_session_history`]. For non-manual runs where
/// `allow_prune_only_short_circuit` is enabled, prunes old in-memory tool outputs first and
/// skips summarization if pruning alone resolves threshold pressure.
///
/// # Errors
///
/// Returns [`CompactionError::Aborted`] if cancelled before summarization or commit,
/// [`CompactionError::SummarizerFailed`] if the model call fails, or storage/index errors
/// on persistence failure.
pub async fn compact_jsonl_session<S: CompactionSummarizer>(
    session: &mut JsonlSession,
    index: Option<&mut SessionIndex>,
    options: &CompactionRunOptions,
    summarizer: &S,
) -> Result<CompactionRunOutcome, CompactionError> {
    let branch: Vec<FileEntry> = session.active_branch()?.into_iter().cloned().collect();
    let session_id = session.header().id.clone();
    let active_ctx = build_session_context(session.entries(), session.leaf_id());
    let tokens_before = estimate_context_tokens(&active_ctx.messages).tokens;
    let emitter = EventEmitter {
        sink: options.event_sink.as_ref(),
        session_id: &session_id,
        reason: options.reason,
        tokens_before,
    };

    if let Some(short_circuit) =
        try_prune_only_short_circuit(&active_ctx.messages, options, tokens_before, &emitter)?
    {
        return Ok(short_circuit);
    }

    let preparation = match prepare_compaction(&branch, options.settings.keep_recent_tokens) {
        Ok(prep) => prep,
        Err(skip) => {
            let model_label = format_model_id(&options.model);
            emitter.started(options.custom_instructions.as_deref(), &model_label);
            let reason = skip.user_message();
            emitter.skipped(reason);
            return Ok(CompactionRunOutcome::Skipped {
                reason,
                tokens_before,
            });
        }
    };

    let inputs = extract_attempt_inputs(&branch, &preparation);
    let routed = resolve_summarizer_target(options, &inputs).await;
    let model_label = format_model_id(&routed.model);
    emitter.started(options.custom_instructions.as_deref(), &model_label);

    if is_aborted(options.abort.as_ref()) {
        emitter.aborted("compaction aborted before summarization");
        return Err(CompactionError::Aborted);
    }

    let executed = match execute_summarizer(options, &inputs, &routed, &emitter, summarizer).await {
        Ok(executed) => executed,
        Err(CompactionError::Aborted) => {
            emitter.aborted("compaction aborted during summarization");
            return Err(CompactionError::Aborted);
        }
        Err(err) => {
            emitter.failed(&err.to_string());
            return Err(err);
        }
    };

    if is_aborted(options.abort.as_ref()) {
        emitter.aborted("compaction aborted before commit");
        return Err(CompactionError::Aborted);
    }

    let report = match commit_compaction(session, index, options, &inputs, executed, model_label) {
        Ok(report) => report,
        Err(err) => {
            emitter.failed(&err.to_string());
            return Err(err);
        }
    };

    emitter.completed_report(&report);
    Ok(CompactionRunOutcome::Compacted(Box::new(report)))
}

struct PreparedInputs {
    cut: super::CutPointResult,
    previous_summary: Option<String>,
    recent_state_anchor: Option<String>,
    first_kept_entry_id: String,
    history: Vec<AgentMessage>,
    turn_prefix_messages: Vec<AgentMessage>,
    details: CompactionDetails,
}

struct RoutedTarget {
    model: Model,
    api_key: Option<String>,
    headers: Option<BTreeMap<String, String>>,
}

struct ExecutedSummary {
    result: CompactionResult,
    entry: CompactionEntry,
}

struct EventEmitter<'a> {
    sink: Option<&'a CompactionEventSink>,
    session_id: &'a str,
    reason: CompactionReason,
    tokens_before: u64,
}

impl EventEmitter<'_> {
    fn emit(&self, event: CompactionEvent) {
        if let Some(sink) = self.sink {
            sink(event);
        }
    }

    fn started(&self, custom_instructions: Option<&str>, model: &str) {
        self.emit(CompactionEvent::Started {
            session_id: self.session_id.to_string(),
            reason: self.reason,
            custom_instructions: custom_instructions.map(str::to_string),
            tokens_before: self.tokens_before,
            model: model.to_string(),
        });
    }

    fn skipped(&self, skip_reason: &str) {
        self.emit(CompactionEvent::Completed {
            session_id: self.session_id.to_string(),
            reason: self.reason,
            status: CompactionEndStatus::Skipped,
            entry_id: None,
            first_kept_entry_id: None,
            tokens_before: self.tokens_before,
            tokens_after: None,
            pruned_tool_results: 0,
            pruned_tokens_reclaimed: 0,
            summary: None,
            error_message: Some(skip_reason.to_string()),
        });
    }

    fn aborted(&self, message: &str) {
        self.emit(CompactionEvent::Completed {
            session_id: self.session_id.to_string(),
            reason: self.reason,
            status: CompactionEndStatus::Aborted,
            entry_id: None,
            first_kept_entry_id: None,
            tokens_before: self.tokens_before,
            tokens_after: None,
            pruned_tool_results: 0,
            pruned_tokens_reclaimed: 0,
            summary: None,
            error_message: Some(message.to_string()),
        });
    }

    fn failed(&self, message: &str) {
        self.emit(CompactionEvent::Completed {
            session_id: self.session_id.to_string(),
            reason: self.reason,
            status: CompactionEndStatus::Failed,
            entry_id: None,
            first_kept_entry_id: None,
            tokens_before: self.tokens_before,
            tokens_after: None,
            pruned_tool_results: 0,
            pruned_tokens_reclaimed: 0,
            summary: None,
            error_message: Some(message.to_string()),
        });
    }

    fn pruned_only(&self, tokens_after: u64, prune_report: &ToolResultPruneReport) {
        self.emit(CompactionEvent::Completed {
            session_id: self.session_id.to_string(),
            reason: self.reason,
            status: CompactionEndStatus::PrunedOnly,
            entry_id: None,
            first_kept_entry_id: None,
            tokens_before: self.tokens_before,
            tokens_after: Some(tokens_after),
            pruned_tool_results: prune_report.pruned.len(),
            pruned_tokens_reclaimed: prune_report.tokens_reclaimed,
            summary: None,
            error_message: None,
        });
    }

    fn completed_report(&self, report: &JsonlCompactionReport) {
        self.emit(CompactionEvent::Completed {
            session_id: self.session_id.to_string(),
            reason: self.reason,
            status: CompactionEndStatus::Compacted,
            entry_id: Some(report.entry_id.clone()),
            first_kept_entry_id: Some(report.result.first_kept_entry_id.clone()),
            tokens_before: self.tokens_before,
            tokens_after: Some(report.tokens_after),
            pruned_tool_results: report.prune_report.pruned.len(),
            pruned_tokens_reclaimed: report.prune_report.tokens_reclaimed,
            summary: Some(report.entry.summary.clone()),
            error_message: None,
        });
    }

    fn delta_sink(&self) -> Option<SummaryDeltaSink> {
        let sink = Arc::clone(self.sink?);
        let session_id = self.session_id.to_string();
        Some(Arc::new(move |delta: &str| {
            sink(CompactionEvent::SummaryDelta {
                session_id: session_id.clone(),
                delta: delta.to_string(),
            });
        }))
    }
}

fn try_prune_only_short_circuit(
    active_messages: &[AgentMessage],
    options: &CompactionRunOptions,
    tokens_before: u64,
    emitter: &EventEmitter<'_>,
) -> Result<Option<CompactionRunOutcome>, CompactionError> {
    if options.reason == CompactionReason::Manual
        || !options.allow_prune_only_short_circuit
        || !options.prune.enabled
    {
        return Ok(None);
    }
    let prune_report = prune_tool_results(active_messages, &options.prune);
    if !prune_report.applied {
        return Ok(None);
    }
    let effective_after = tokens_before.saturating_sub(prune_report.tokens_reclaimed);
    let max_output = request_output_budget(&options.model, options.thinking_level);
    if should_compact(
        effective_after,
        options.model.context_window,
        max_output,
        &options.settings,
    ) {
        return Ok(None);
    }

    let model_label = format_model_id(&options.model);
    emitter.started(options.custom_instructions.as_deref(), &model_label);
    if is_aborted(options.abort.as_ref()) {
        emitter.aborted("compaction aborted before prune short-circuit");
        return Err(CompactionError::Aborted);
    }
    emitter.pruned_only(effective_after, &prune_report);
    Ok(Some(CompactionRunOutcome::PrunedOnly {
        tokens_before,
        tokens_after: effective_after,
        prune_report,
    }))
}

fn extract_attempt_inputs(
    branch: &[FileEntry],
    preparation: &CompactionPreparation,
) -> PreparedInputs {
    let cut = preparation.cut;
    let first_kept_entry_id = branch
        .get(cut.first_kept_entry_index)
        .and_then(|entry| entry.id())
        .unwrap_or_default()
        .to_string();
    let history_end = if cut.is_split_turn {
        cut.turn_start_index.unwrap_or(cut.first_kept_entry_index)
    } else {
        cut.first_kept_entry_index
    };
    let history: Vec<AgentMessage> = branch[preparation.boundary_start..history_end]
        .iter()
        .filter_map(message_from_entry)
        .collect();
    let turn_prefix_messages: Vec<AgentMessage> = branch[history_end..cut.first_kept_entry_index]
        .iter()
        .filter_map(message_from_entry)
        .collect();
    let prev_compaction_index = branch[..cut.first_kept_entry_index]
        .iter()
        .rposition(|entry| matches!(entry, FileEntry::Compaction { .. }));
    let mut file_op_messages = history.clone();
    file_op_messages.extend(turn_prefix_messages.iter().cloned());
    let details = details_for(&file_op_messages, branch, prev_compaction_index);

    PreparedInputs {
        cut,
        previous_summary: preparation.previous_summary.clone(),
        recent_state_anchor: preparation.recent_state_anchor.clone(),
        first_kept_entry_id,
        history,
        turn_prefix_messages,
        details,
    }
}

async fn resolve_summarizer_target(
    options: &CompactionRunOptions,
    inputs: &PreparedInputs,
) -> RoutedTarget {
    let Some(aux_context) = options.auxiliary.clone() else {
        return RoutedTarget {
            model: options.model.clone(),
            api_key: options.api_key.clone(),
            headers: None,
        };
    };

    let required = estimate_summary_request_tokens(
        &inputs.history,
        &inputs.turn_prefix_messages,
        inputs.cut.is_split_turn,
        inputs.previous_summary.as_deref(),
        inputs.recent_state_anchor.as_deref(),
        options.custom_instructions.as_deref(),
        options.settings.reserve_tokens,
    );
    let session_model = options.model.clone();
    let session_api_key = options.api_key.clone();
    let join = tokio::task::spawn_blocking(move || {
        resolve_auxiliary_model(
            &aux_context,
            "compaction summary",
            &session_model,
            session_api_key.as_deref(),
            Some(required),
        )
    })
    .await;

    match join {
        Ok(resolved) => RoutedTarget {
            model: resolved.model,
            api_key: resolved.api_key,
            headers: resolved.headers,
        },
        Err(_) => RoutedTarget {
            model: options.model.clone(),
            api_key: options.api_key.clone(),
            headers: None,
        },
    }
}

async fn execute_summarizer<S: CompactionSummarizer>(
    options: &CompactionRunOptions,
    inputs: &PreparedInputs,
    routed: &RoutedTarget,
    emitter: &EventEmitter<'_>,
    summarizer: &S,
) -> Result<ExecutedSummary, CompactionError> {
    let history_max_tokens = history_summary_completion_budget(options.settings.reserve_tokens);
    let turn_prefix_max_tokens =
        turn_prefix_summary_completion_budget(options.settings.reserve_tokens);
    let delta_sink = emitter.delta_sink();

    let history_call = async {
        if inputs.cut.is_split_turn
            && !inputs.turn_prefix_messages.is_empty()
            && inputs.history.is_empty()
        {
            if let Some(sink) = delta_sink.as_ref() {
                sink(NO_PRIOR_HISTORY);
            }
            return Ok(SummarySlice {
                summary: NO_PRIOR_HISTORY.to_string(),
                usage: None,
            });
        }
        let messages = build_summarization_request(
            &inputs.history,
            options.custom_instructions.as_deref(),
            inputs.previous_summary.as_deref(),
            inputs.recent_state_anchor.as_deref(),
            options.settings.reserve_tokens,
        );
        summarizer
            .summarize(SummaryCallRequest {
                model: routed.model.clone(),
                api_key: routed.api_key.clone(),
                headers: routed.headers.clone(),
                max_tokens: history_max_tokens,
                messages,
                kind: SummaryCallKind::History,
                on_delta: delta_sink.clone(),
            })
            .await
    };

    let turn_prefix_call = async {
        if !inputs.cut.is_split_turn || inputs.turn_prefix_messages.is_empty() {
            return Ok::<Option<SummarySlice>, CompactionError>(None);
        }
        let messages = build_turn_prefix_request(&inputs.turn_prefix_messages);
        let slice = summarizer
            .summarize(SummaryCallRequest {
                model: routed.model.clone(),
                api_key: routed.api_key.clone(),
                headers: routed.headers.clone(),
                max_tokens: turn_prefix_max_tokens,
                messages,
                kind: SummaryCallKind::TurnPrefix,
                on_delta: None,
            })
            .await?;
        Ok(Some(slice))
    };

    let (history_res, prefix_res) = tokio::join!(history_call, turn_prefix_call);
    let history_slice = history_res?;
    let turn_prefix_slice = prefix_res?;

    if is_aborted(options.abort.as_ref()) {
        return Err(CompactionError::Aborted);
    }

    if let Some(sink) = delta_sink.as_ref() {
        let mut remainder = match &turn_prefix_slice {
            Some(prefix) => split_summary("", &prefix.summary),
            None => String::new(),
        };
        remainder.push_str(&file_ops_block(
            &inputs.details.read_files,
            &inputs.details.modified_files,
        ));
        if !remainder.is_empty() {
            sink(&remainder);
        }
    }

    let mut summary = match &turn_prefix_slice {
        Some(prefix) => split_summary(&history_slice.summary, &prefix.summary),
        None => history_slice.summary.clone(),
    };
    summary.push_str(&file_ops_block(
        &inputs.details.read_files,
        &inputs.details.modified_files,
    ));

    let mut slices = vec![history_slice];
    if let Some(prefix) = turn_prefix_slice {
        slices.push(prefix);
    }
    let result = CompactionResult {
        summary,
        first_kept_entry_id: inputs.first_kept_entry_id.clone(),
        tokens_before: emitter.tokens_before,
        usage: summed_usage(&slices),
    };
    let entry = compaction_entry_for(
        &result,
        &inputs.details,
        options.custom_instructions.as_deref(),
        None,
        None,
    );
    Ok(ExecutedSummary { result, entry })
}

fn commit_compaction(
    session: &mut JsonlSession,
    index: Option<&mut SessionIndex>,
    options: &CompactionRunOptions,
    inputs: &PreparedInputs,
    executed: ExecutedSummary,
    summarizer_model: String,
) -> Result<JsonlCompactionReport, CompactionError> {
    let entry_id = session.append_compaction(executed.entry.clone())?;
    if let Some(idx) = index {
        if let Some(path) = session.path() {
            idx.upsert_from_jsonl(path)?;
        }
    }

    let post_ctx = build_session_context(session.entries(), session.leaf_id());
    let prune_report = prune_tool_results(&post_ctx.messages, &options.prune);
    let active_messages = prune_report.messages.clone();
    let tokens_after = active_messages.iter().map(estimate_tokens).sum();
    let recovered_history = recover_full_history(session.entries(), session.leaf_id());

    Ok(JsonlCompactionReport {
        entry_id,
        entry: executed.entry,
        result: executed.result,
        details: inputs.details.clone(),
        active_messages,
        prune_report,
        tokens_after,
        recovered_history,
        summarizer_model,
        is_split_turn: inputs.cut.is_split_turn,
    })
}

fn is_aborted(abort: Option<&AbortSignal>) -> bool {
    abort.is_some_and(AbortSignal::is_aborted)
}

fn format_model_id(model: &Model) -> String {
    format!("{}/{}", model.provider, model.id)
}
