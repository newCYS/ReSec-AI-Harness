//! Durable session turn loop over [`resec_agent::agent_loop`].
//!
//! Coordinates prompt admission, `resec-store::jsonl` tree reconstruction and
//! line-by-line message persistence, parallel/sequential tool execution, max-steps
//! text-only wrap-up, steering/follow-up queues, output-limit continuations,
//! cooperative abort, and optional `SQLite` index synchronization.

#![forbid(unsafe_code)]

#[cfg(test)]
mod tests;

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex as StdMutex};

use resec_agent::abort::{AbortController, AbortSignal};
use resec_agent::agent::QueueMode;
use resec_agent::agent_loop::{run_agent_loop, AfterToolCallFn, AgentLoopConfig, BeforeToolCallFn};
use resec_agent::stream::StreamFn;
use resec_agent::types::{
    AgentContext, AgentEvent, AgentMessage, AgentTool, BeforeToolCallResult, CustomAgentMessage,
    ImageContent, Message, Model, ServiceTier, StopReason, ThinkingLevel, ToolExecutionMode,
};
use resec_agent::BoxFut;
use resec_store::index::{IndexError, SessionIndex};
use resec_store::jsonl::{JsonlSession, JsonlStoreError};
use resec_types::session::{AgentMessage as SessionAgentMessage, CustomMessageEntry};
use thiserror::Error;
use tokio::sync::Mutex;

use super::messages::engine_convert_to_llm;
use super::{loop_message_to_session, now_millis, session_message_to_loop, user_prompt_message};
use crate::session::build_session_context;

/// Default maximum LLM steps permitted for one user prompt before triggering a
/// text-only wrap-up turn.
pub const DEFAULT_MAX_STEPS: u32 = 32;

/// Default maximum synthetic continuations issued after `StopReason::Length`.
pub const DEFAULT_MAX_OUTPUT_LIMIT_CONTINUATIONS: u32 = 1;

/// Synthetic instruction injected when `max_steps` is exhausted after tool usage.
pub const MAX_STEPS_PROMPT: &str = "\
Maximum execution steps reached for this prompt. Tools are now disabled until the next user input.\n\
Reply with plain text only containing:\n\
1. Notice that the maximum step limit was reached\n\
2. Summary of completed work so far\n\
3. Remaining unfinished tasks\n\
4. Recommended next actions\n\
Do not attempt tool calls.";

/// Synthetic instruction injected to continue after an output-token truncation.
pub const CONTINUE_AFTER_OUTPUT_LIMIT_PROMPT: &str = "\
Your previous response stopped because it hit the output token limit (`length`). \
Continue directly from where you stopped without apologizing, recapping, or repeating prior text, \
and split any remaining work into smaller pieces.";

const TURN_SYNTHETIC_PROMPT_CUSTOM_TYPE: &str = "__resec_turn_synthetic_prompt";

/// Queue lane for prompts injected while or after a turn is executing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum PromptQueueLane {
    /// Delivered only after the current step/tool chain completes without steering.
    #[default]
    FollowUp,
    /// Delivered at the next turn boundary immediately after the current tool batch settles.
    Steer,
}

/// Terminal reason reported in [`TurnOutcome`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TurnStopReason {
    /// Model completed normally with no pending tool calls or queued prompts.
    Completed,
    /// Prompt hit `TurnLimits::max_steps` while executing tools and completed its text-only wrap-up.
    MaxStepsReached,
    /// Run was cancelled via [`TurnControl::abort`].
    Aborted,
    /// Provider or stream ended with `StopReason::Error`.
    ProviderError,
    /// Response hit `StopReason::Length` after exhausting `max_output_limit_continuations`.
    OutputLimitExhausted,
}

/// Errors returned by [`TurnRunner::run_turn`].
#[derive(Debug, Error)]
pub enum TurnError {
    /// Invalid [`TurnConfig`] / [`TurnLimits`] configuration.
    #[error("invalid turn configuration: {reason}")]
    InvalidConfig {
        /// Validation failure detail.
        reason: String,
    },
    /// Durable `JSONL` storage failure.
    #[error("session JSONL error: {0}")]
    Jsonl(#[from] JsonlStoreError),
    /// Rebuildable `SQLite` index sync failure.
    #[error("session index error: {0}")]
    Index(#[from] IndexError),
    /// Another turn is already active on this [`TurnRunner`].
    #[error("a turn is already running on this session runner")]
    Busy,
    /// Underlying agent loop or model stream failure.
    #[error("turn loop failed: {reason}")]
    LoopFailed {
        /// Failure cause.
        reason: String,
    },
    /// Turn failed due to cancellation.
    #[error("turn execution aborted")]
    Aborted,
}

/// Initial prompt submitted to [`TurnRunner::run_turn`].
#[derive(Debug, Clone, PartialEq)]
pub struct TurnPrompt {
    /// Text body of the user turn.
    pub text: String,
    /// Optional attached images ordered after `text`.
    pub images: Vec<ImageContent>,
}

impl TurnPrompt {
    /// Builds a text-only [`TurnPrompt`] with no attached images.
    #[must_use]
    pub fn text(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            images: Vec::new(),
        }
    }
}

/// Mid-turn prompt queued through [`TurnControl`].
#[derive(Debug, Clone, PartialEq)]
pub struct QueuedPrompt {
    /// User prompt text.
    pub text: String,
    /// Optional image attachments.
    pub images: Vec<ImageContent>,
    /// Scheduling lane (`Steer` vs `FollowUp`).
    pub lane: PromptQueueLane,
}

/// Step, continuation, and tool-execution concurrency settings for a turn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TurnLimits {
    /// Maximum assistant steps per prompt before triggering text-only wrap-up (must be `>= 1`).
    pub max_steps: u32,
    /// Maximum automatic continuations permitted on `StopReason::Length`.
    pub max_output_limit_continuations: u32,
    /// Default concurrency mode for multi-tool batches (`Parallel` runs independent calls concurrently).
    pub tool_execution: ToolExecutionMode,
}

impl Default for TurnLimits {
    fn default() -> Self {
        Self {
            max_steps: DEFAULT_MAX_STEPS,
            max_output_limit_continuations: DEFAULT_MAX_OUTPUT_LIMIT_CONTINUATIONS,
            tool_execution: ToolExecutionMode::Parallel,
        }
    }
}

/// High-level events emitted by [`TurnRunner::run_turn`].
#[derive(Debug, Clone)]
pub enum TurnEvent {
    /// Turn execution started for `session_id`.
    TurnStarted {
        /// Active session identifier.
        session_id: String,
    },
    /// Initial or queued prompt admitted into the loop.
    PromptAdmitted {
        /// `None` for initial prompt; `Some(lane)` for queued prompts.
        lane: Option<PromptQueueLane>,
        /// Prompt text.
        text: String,
    },
    /// Low-level [`AgentEvent`] forwarded from `resec-agent`.
    Agent(Box<AgentEvent>),
    /// Maximum step budget reached; tools disabled before final text-only turn.
    MaxStepsWarningInjected {
        /// Total steps executed prior to wrap-up.
        step: u32,
        /// Configured per-prompt `max_steps` threshold.
        max_steps: u32,
    },
    /// One loop message was durably appended to `JSONL` storage.
    MessagePersisted {
        /// Newly assigned `JSONL` entry id.
        entry_id: String,
    },
    /// Turn finished executing.
    TurnCompleted {
        /// Final classification of how the turn ended.
        stop_reason: TurnStopReason,
        /// Total assistant steps executed (including max-steps wrap-up if run).
        steps_executed: u32,
        /// Ordered `JSONL` entry ids appended during this turn.
        appended_entry_ids: Vec<String>,
    },
}

/// Async sink receiving [`TurnEvent`] values in emission order.
pub type TurnEventSink =
    Arc<dyn Fn(TurnEvent) -> BoxFut<'static, anyhow::Result<()>> + Send + Sync>;

/// Per-turn model, tool, queue-mode, hook, and transport configuration.
#[derive(Clone)]
pub struct TurnConfig {
    /// Target model metadata forwarded to requests.
    pub model: Model,
    /// Assembled system prompt sent ahead of conversation messages.
    pub system_prompt: String,
    /// Tool definitions callable during this turn.
    pub tools: Vec<Arc<dyn AgentTool>>,
    /// Reasoning/thinking level requested from the provider.
    pub thinking_level: ThinkingLevel,
    /// Optional provider service tier preference.
    pub service_tier: Option<ServiceTier>,
    /// Optional sampling temperature override.
    pub temperature: Option<f64>,
    /// Optional output token limit override.
    pub max_tokens: Option<u64>,
    /// Optional static API key override.
    pub api_key: Option<String>,
    /// Step, continuation, and tool-batch concurrency limits.
    pub limits: TurnLimits,
    /// Drain discipline for `Steer` queue entries.
    pub steering_mode: QueueMode,
    /// Drain discipline for `FollowUp` queue entries.
    pub follow_up_mode: QueueMode,
    /// Optional pre-tool hook run after argument validation.
    pub before_tool_call: Option<BeforeToolCallFn>,
    /// Optional post-tool hook to amend or terminate tool batches.
    pub after_tool_call: Option<AfterToolCallFn>,
    /// Stream provider implementation (`None` causes loop error unless supplied).
    pub stream_fn: Option<StreamFn>,
    /// Optional event observer.
    pub event_sink: Option<TurnEventSink>,
}

/// Summary returned when [`TurnRunner::run_turn`] completes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TurnOutcome {
    /// How the turn terminated.
    pub stop_reason: TurnStopReason,
    /// Number of assistant steps executed during this run.
    pub steps_executed: u32,
    /// `true` when `max_steps` triggered a final tools-disabled summary turn.
    pub max_steps_finalized: bool,
    /// Count of steering prompts delivered during this run.
    pub steered_count: usize,
    /// Count of follow-up prompts delivered during this run.
    pub follow_up_count: usize,
    /// `JSONL` entry ids durably appended during this turn.
    pub appended_entry_ids: Vec<String>,
    /// Concatenated text of the last assistant response observed, if non-empty.
    pub last_assistant_text: Option<String>,
    /// Provider/assistant error detail when `stop_reason` is `ProviderError` or `Aborted`.
    pub error_message: Option<String>,
}

struct QueuedSteering {
    prompt: QueuedPrompt,
    item_id: Option<String>,
}

/// Shared handle used by callers, UIs, or tools to steer, enqueue follow-ups, or abort a live turn.
#[derive(Clone, Default)]
pub struct TurnControl {
    abort: AbortController,
    steering: Arc<StdMutex<VecDeque<QueuedSteering>>>,
    follow_up: Arc<StdMutex<VecDeque<QueuedPrompt>>>,
}

impl TurnControl {
    /// Creates an un-aborted [`TurnControl`] with empty queues.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends `prompt` to its designated queue lane (`Steer` or `FollowUp`).
    pub fn enqueue(&self, prompt: QueuedPrompt) {
        match prompt.lane {
            PromptQueueLane::Steer => self
                .steering
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push_back(QueuedSteering {
                    prompt,
                    item_id: None,
                }),
            PromptQueueLane::FollowUp => self
                .follow_up
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push_back(prompt),
        }
    }

    /// Enqueues a durable-inbox-backed steering prompt identified by `item_id`.
    pub(crate) fn enqueue_tagged_steer(&self, prompt: QueuedPrompt, item_id: String) {
        self.steering
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push_back(QueuedSteering {
                prompt,
                item_id: Some(item_id),
            });
    }

    /// Drains any unconsumed tagged steering entries in FIFO order while preserving
    /// untagged steering entries in original order.
    pub(crate) fn take_unconsumed_tagged_steers(&self) -> Vec<String> {
        let mut guard = self
            .steering
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut preserved = VecDeque::with_capacity(guard.len());
        let mut removed = Vec::new();
        for entry in guard.drain(..) {
            match entry.item_id {
                Some(item_id) => removed.push(item_id),
                None => preserved.push_back(entry),
            }
        }
        *guard = preserved;
        removed
    }

    /// Convenience helper to enqueue a text-only steering prompt.
    pub fn steer(&self, text: impl Into<String>) {
        self.enqueue(QueuedPrompt {
            text: text.into(),
            images: Vec::new(),
            lane: PromptQueueLane::Steer,
        });
    }

    /// Convenience helper to enqueue a text-only follow-up prompt.
    pub fn follow_up(&self, text: impl Into<String>) {
        self.enqueue(QueuedPrompt {
            text: text.into(),
            images: Vec::new(),
            lane: PromptQueueLane::FollowUp,
        });
    }

    /// Signals cancellation across the active stream, tool executions, and pending queues.
    pub fn abort(&self) {
        self.abort.abort();
    }

    /// Returns a clonable [`AbortSignal`] tied to this control handle.
    #[must_use]
    pub fn signal(&self) -> AbortSignal {
        self.abort.signal()
    }

    /// Returns `true` after [`TurnControl::abort`] has been called.
    #[must_use]
    pub fn is_aborted(&self) -> bool {
        self.abort.is_aborted()
    }

    /// Returns `(steering_len, follow_up_len)` currently awaiting delivery.
    #[must_use]
    pub fn pending_counts(&self) -> (usize, usize) {
        let steer = self
            .steering
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len();
        let follow = self
            .follow_up
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len();
        (steer, follow)
    }
}

#[derive(Default)]
struct TurnTracker {
    total_steps: u32,
    steps_in_prompt: u32,
    output_limit_continuations: u32,
    needs_max_steps_summary: bool,
    max_steps_finalized: bool,
    steered_count: usize,
    follow_up_count: usize,
    stop_reason_override: Option<TurnStopReason>,
    error_message: Option<String>,
    last_assistant_text: Option<String>,
    appended_entry_ids: Vec<String>,
}

struct RunningGuard(Arc<AtomicBool>);

impl Drop for RunningGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// Coordinates single-flight turn execution over an authoritative [`JsonlSession`].
#[derive(Clone)]
pub struct TurnRunner {
    session: Arc<Mutex<JsonlSession>>,
    running: Arc<AtomicBool>,
}

impl TurnRunner {
    /// Creates a new [`TurnRunner`] bound to `session`.
    #[must_use]
    pub fn new(session: Arc<Mutex<JsonlSession>>) -> Self {
        Self {
            session,
            running: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Returns the underlying shared [`JsonlSession`] handle.
    #[must_use]
    pub fn session(&self) -> &Arc<Mutex<JsonlSession>> {
        &self.session
    }

    /// Returns `true` while [`TurnRunner::run_turn`] holds active single-flight execution.
    #[must_use]
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    /// Executes one full turn cycle (stream -> tool execution -> durable `JSONL` append ->
    /// steering/follow-up/continuation -> optional `max_steps` wrap-up) and optionally syncs
    /// `SessionIndex`.
    ///
    /// # Errors
    ///
    /// Returns:
    /// - [`TurnError::InvalidConfig`] when `config.limits.max_steps == 0`
    /// - [`TurnError::Busy`] when another [`TurnRunner::run_turn`] is currently active
    /// - [`TurnError::LoopFailed`] when the stream function errors without cancellation or a
    ///   durable `JSONL` append fails
    /// - [`TurnError::Index`] when updating the supplied [`SessionIndex`] fails
    #[allow(clippy::too_many_lines)]
    pub async fn run_turn(
        &self,
        config: &TurnConfig,
        prompt: TurnPrompt,
        control: &TurnControl,
        index: Option<&mut SessionIndex>,
    ) -> Result<TurnOutcome, TurnError> {
        if config.limits.max_steps == 0 {
            return Err(TurnError::InvalidConfig {
                reason: "max_steps must be at least 1".to_string(),
            });
        }
        if self
            .running
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return Err(TurnError::Busy);
        }
        let _guard = RunningGuard(Arc::clone(&self.running));

        let signal = control.signal();
        let session_id = {
            let guard = self.session.lock().await;
            guard.header().id.clone()
        };

        emit_turn_event(
            config.event_sink.as_ref(),
            TurnEvent::TurnStarted {
                session_id: session_id.clone(),
            },
        )
        .await
        .map_err(|err| TurnError::LoopFailed {
            reason: format!("{err:#}"),
        })?;

        if signal.is_aborted() {
            let outcome = TurnOutcome {
                stop_reason: TurnStopReason::Aborted,
                steps_executed: 0,
                max_steps_finalized: false,
                steered_count: 0,
                follow_up_count: 0,
                appended_entry_ids: Vec::new(),
                last_assistant_text: None,
                error_message: None,
            };
            emit_turn_event(
                config.event_sink.as_ref(),
                TurnEvent::TurnCompleted {
                    stop_reason: outcome.stop_reason,
                    steps_executed: 0,
                    appended_entry_ids: Vec::new(),
                },
            )
            .await
            .map_err(|err| TurnError::LoopFailed {
                reason: format!("{err:#}"),
            })?;
            return Ok(outcome);
        }

        let context =
            build_agent_context(&self.session, &config.system_prompt, config.tools.clone()).await;

        emit_turn_event(
            config.event_sink.as_ref(),
            TurnEvent::PromptAdmitted {
                lane: None,
                text: prompt.text.clone(),
            },
        )
        .await
        .map_err(|err| TurnError::LoopFailed {
            reason: format!("{err:#}"),
        })?;

        let tracker = Arc::new(StdMutex::new(TurnTracker::default()));
        let emit = build_durable_event_sink(
            Arc::clone(&self.session),
            Arc::clone(&tracker),
            config.event_sink.clone(),
        );
        let loop_config = build_primary_loop_config(
            config,
            &session_id,
            control,
            &signal,
            &tracker,
            config.event_sink.clone(),
        );

        let initial_prompts = vec![user_prompt_message(&prompt.text, &prompt.images)];
        let loop_res = run_agent_loop(
            initial_prompts,
            context,
            &loop_config,
            emit,
            Some(&signal),
            config.stream_fn.as_ref(),
        )
        .await;

        if let Err(err) = loop_res {
            if !signal.is_aborted() {
                return Err(TurnError::LoopFailed {
                    reason: format!("{err:#}"),
                });
            }
            let mut state = tracker
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.stop_reason_override = Some(TurnStopReason::Aborted);
        }

        let run_wrap_up = {
            let state = tracker
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            state.needs_max_steps_summary
                && state.stop_reason_override.is_none()
                && !signal.is_aborted()
        };

        if run_wrap_up {
            let step = tracker
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .total_steps;
            emit_turn_event(
                config.event_sink.as_ref(),
                TurnEvent::MaxStepsWarningInjected {
                    step,
                    max_steps: config.limits.max_steps,
                },
            )
            .await
            .map_err(|err| TurnError::LoopFailed {
                reason: format!("{err:#}"),
            })?;

            let wrap_context =
                build_agent_context(&self.session, &config.system_prompt, Vec::new()).await;
            let wrap_emit = build_durable_event_sink(
                Arc::clone(&self.session),
                Arc::clone(&tracker),
                config.event_sink.clone(),
            );
            let wrap_config = build_max_steps_loop_config(config, &session_id);
            let wrap_res = run_agent_loop(
                vec![synthetic_prompt_message(MAX_STEPS_PROMPT)],
                wrap_context,
                &wrap_config,
                wrap_emit,
                Some(&signal),
                config.stream_fn.as_ref(),
            )
            .await;

            if let Err(err) = wrap_res {
                if !signal.is_aborted() {
                    return Err(TurnError::LoopFailed {
                        reason: format!("{err:#}"),
                    });
                }
                let mut state = tracker
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                state.stop_reason_override = Some(TurnStopReason::Aborted);
            } else if !signal.is_aborted() {
                let mut state = tracker
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if state.stop_reason_override.is_none() {
                    state.max_steps_finalized = true;
                    state.stop_reason_override = Some(TurnStopReason::MaxStepsReached);
                }
            }
        }

        if let Some(idx) = index {
            let backed_path = {
                let guard = self.session.lock().await;
                guard.path().map(std::path::Path::to_path_buf)
            };
            if let Some(path) = backed_path {
                idx.upsert_from_jsonl(&path)?;
            }
        }

        let outcome = {
            let state = tracker
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let stop_reason = if signal.is_aborted() {
                TurnStopReason::Aborted
            } else {
                state
                    .stop_reason_override
                    .unwrap_or(TurnStopReason::Completed)
            };
            TurnOutcome {
                stop_reason,
                steps_executed: state.total_steps,
                max_steps_finalized: state.max_steps_finalized,
                steered_count: state.steered_count,
                follow_up_count: state.follow_up_count,
                appended_entry_ids: state.appended_entry_ids.clone(),
                last_assistant_text: state.last_assistant_text.clone(),
                error_message: state.error_message.clone(),
            }
        };

        emit_turn_event(
            config.event_sink.as_ref(),
            TurnEvent::TurnCompleted {
                stop_reason: outcome.stop_reason,
                steps_executed: outcome.steps_executed,
                appended_entry_ids: outcome.appended_entry_ids.clone(),
            },
        )
        .await
        .map_err(|err| TurnError::LoopFailed {
            reason: format!("{err:#}"),
        })?;

        Ok(outcome)
    }
}

async fn build_agent_context(
    session: &Arc<Mutex<JsonlSession>>,
    system_prompt: &str,
    tools: Vec<Arc<dyn AgentTool>>,
) -> AgentContext {
    let guard = session.lock().await;
    let reconstructed = build_session_context(guard.entries(), guard.leaf_id());
    let messages = reconstructed
        .messages
        .iter()
        .filter_map(session_message_to_loop)
        .collect();
    AgentContext {
        system_prompt: system_prompt.to_string(),
        messages,
        tools,
    }
}

fn build_durable_event_sink(
    session: Arc<Mutex<JsonlSession>>,
    tracker: Arc<StdMutex<TurnTracker>>,
    external_sink: Option<TurnEventSink>,
) -> resec_agent::agent_loop::AgentEventSink {
    Arc::new(move |event: AgentEvent| {
        let session = Arc::clone(&session);
        let tracker = Arc::clone(&tracker);
        let external_sink = external_sink.clone();
        Box::pin(async move {
            emit_turn_event(
                external_sink.as_ref(),
                TurnEvent::Agent(Box::new(event.clone())),
            )
            .await?;

            match event {
                AgentEvent::MessageEnd { message } => {
                    if !is_synthetic_turn_prompt(&message) {
                        if let Some(session_message) = loop_message_to_session(&message) {
                            let entry_id = {
                                let mut guard = session.lock().await;
                                match session_message {
                                    SessionAgentMessage::Custom(custom) => guard
                                        .append_custom_message(CustomMessageEntry {
                                            custom_type: custom.custom_type,
                                            content: custom.content,
                                            details: custom.details,
                                            display: custom.display,
                                            rest: custom.rest,
                                        })?,
                                    other => guard.append_message(other)?,
                                }
                            };
                            {
                                let mut state = tracker
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                state.appended_entry_ids.push(entry_id.clone());
                                if let AgentMessage::Standard(Message::Assistant(assistant)) =
                                    &message
                                {
                                    if let Some(text) = assistant_text(assistant) {
                                        state.last_assistant_text = Some(text);
                                    }
                                }
                            }
                            emit_turn_event(
                                external_sink.as_ref(),
                                TurnEvent::MessagePersisted { entry_id },
                            )
                            .await?;
                        }
                    }
                }
                AgentEvent::TurnEnd {
                    message: AgentMessage::Standard(Message::Assistant(assistant)),
                    ..
                } => {
                    let mut state = tracker
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    state.total_steps = state.total_steps.saturating_add(1);
                    state.steps_in_prompt = state.steps_in_prompt.saturating_add(1);
                    match assistant.stop_reason {
                        StopReason::Error => {
                            state.stop_reason_override = Some(TurnStopReason::ProviderError);
                            state.error_message.clone_from(&assistant.error_message);
                        }
                        StopReason::Aborted => {
                            state.stop_reason_override = Some(TurnStopReason::Aborted);
                            state.error_message.clone_from(&assistant.error_message);
                        }
                        StopReason::Stop | StopReason::Length | StopReason::ToolUse => {}
                    }
                }
                _ => {}
            }
            Ok(())
        })
    })
}

fn build_primary_loop_config(
    config: &TurnConfig,
    session_id: &str,
    control: &TurnControl,
    signal: &AbortSignal,
    tracker: &Arc<StdMutex<TurnTracker>>,
    external_sink: Option<TurnEventSink>,
) -> AgentLoopConfig {
    let mut loop_config = base_loop_config(config, session_id);
    loop_config.tool_execution = config.limits.tool_execution;
    loop_config
        .before_tool_call
        .clone_from(&config.before_tool_call);
    loop_config
        .after_tool_call
        .clone_from(&config.after_tool_call);

    let max_steps = config.limits.max_steps;
    let max_continuations = config.limits.max_output_limit_continuations;

    let stop_tracker = Arc::clone(tracker);
    loop_config.should_stop_after_turn = Some(Arc::new(move |ctx| {
        let stop_tracker = Arc::clone(&stop_tracker);
        Box::pin(async move {
            let mut state = stop_tracker
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match ctx.message.stop_reason {
                StopReason::Aborted => {
                    state.stop_reason_override = Some(TurnStopReason::Aborted);
                    state.error_message.clone_from(&ctx.message.error_message);
                    return Ok(true);
                }
                StopReason::Error => {
                    state.stop_reason_override = Some(TurnStopReason::ProviderError);
                    state.error_message.clone_from(&ctx.message.error_message);
                    return Ok(true);
                }
                StopReason::Stop | StopReason::Length | StopReason::ToolUse => {}
            }
            if !ctx.tool_results.is_empty() && state.steps_in_prompt >= max_steps {
                state.needs_max_steps_summary = true;
                return Ok(true);
            }
            Ok(false)
        })
    }));

    let steer_queue = Arc::clone(&control.steering);
    let steer_mode = config.steering_mode;
    let steer_tracker = Arc::clone(tracker);
    let steer_sink = external_sink.clone();
    loop_config.get_steering_messages = Some(Arc::new(move || {
        let steer_queue = Arc::clone(&steer_queue);
        let steer_tracker = Arc::clone(&steer_tracker);
        let steer_sink = steer_sink.clone();
        Box::pin(async move {
            let drained = drain_queue_lane(&steer_queue, steer_mode);
            if drained.is_empty() {
                return Ok(Vec::new());
            }
            {
                let mut state = steer_tracker
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                state.steps_in_prompt = 0;
                state.steered_count += drained.len();
            }
            let mut messages = Vec::with_capacity(drained.len());
            for entry in drained {
                let item = entry.prompt;
                emit_turn_event(
                    steer_sink.as_ref(),
                    TurnEvent::PromptAdmitted {
                        lane: Some(PromptQueueLane::Steer),
                        text: item.text.clone(),
                    },
                )
                .await?;
                messages.push(user_prompt_message(&item.text, &item.images));
            }
            Ok(messages)
        })
    }));

    let follow_queue = Arc::clone(&control.follow_up);
    let follow_mode = config.follow_up_mode;
    let follow_tracker = Arc::clone(tracker);
    let follow_signal = signal.clone();
    let follow_sink = external_sink;
    loop_config.get_follow_up_messages = Some(Arc::new(move || {
        let follow_queue = Arc::clone(&follow_queue);
        let follow_tracker = Arc::clone(&follow_tracker);
        let follow_signal = follow_signal.clone();
        let follow_sink = follow_sink.clone();
        Box::pin(async move {
            let suppress = {
                let state = follow_tracker
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                state.needs_max_steps_summary || state.stop_reason_override.is_some()
            };
            if suppress || follow_signal.is_aborted() {
                return Ok(Vec::new());
            }
            let drained = drain_queue_lane(&follow_queue, follow_mode);
            if drained.is_empty() {
                return Ok(Vec::new());
            }
            {
                let mut state = follow_tracker
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                state.steps_in_prompt = 0;
                state.follow_up_count += drained.len();
            }
            let mut messages = Vec::with_capacity(drained.len());
            for item in drained {
                emit_turn_event(
                    follow_sink.as_ref(),
                    TurnEvent::PromptAdmitted {
                        lane: Some(PromptQueueLane::FollowUp),
                        text: item.text.clone(),
                    },
                )
                .await?;
                messages.push(user_prompt_message(&item.text, &item.images));
            }
            Ok(messages)
        })
    }));

    let cont_tracker = Arc::clone(tracker);
    loop_config.get_continuation_messages = Some(Arc::new(move |ctx, signal| {
        let cont_tracker = Arc::clone(&cont_tracker);
        Box::pin(async move {
            if signal.is_aborted() || ctx.message.stop_reason != StopReason::Length {
                return Ok(Vec::new());
            }
            let mut state = cont_tracker
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if state.needs_max_steps_summary || state.stop_reason_override.is_some() {
                return Ok(Vec::new());
            }
            if state.output_limit_continuations < max_continuations
                && state.steps_in_prompt < max_steps
            {
                state.output_limit_continuations += 1;
                return Ok(vec![synthetic_prompt_message(
                    CONTINUE_AFTER_OUTPUT_LIMIT_PROMPT,
                )]);
            }
            state.stop_reason_override = Some(TurnStopReason::OutputLimitExhausted);
            Ok(Vec::new())
        })
    }));

    loop_config
}

fn build_max_steps_loop_config(config: &TurnConfig, session_id: &str) -> AgentLoopConfig {
    let mut loop_config = base_loop_config(config, session_id);
    loop_config.tool_execution = ToolExecutionMode::Sequential;
    loop_config.before_tool_call = Some(Arc::new(|_ctx, _signal| {
        Box::pin(async {
            Ok(Some(BeforeToolCallResult {
                block: true,
                reason: Some("Tools are disabled after reaching maximum steps".to_string()),
            }))
        })
    }));
    loop_config.should_stop_after_turn = Some(Arc::new(|_ctx| Box::pin(async { Ok(true) })));
    loop_config
}

fn base_loop_config(config: &TurnConfig, session_id: &str) -> AgentLoopConfig {
    let mut loop_config = AgentLoopConfig::new(config.model.clone(), engine_convert_to_llm());
    loop_config.api_key.clone_from(&config.api_key);
    loop_config.temperature = config.temperature;
    loop_config.max_tokens = config.max_tokens;
    loop_config.reasoning = config.thinking_level;
    loop_config.session_id = Some(session_id.to_string());
    loop_config.service_tier = config.service_tier;
    loop_config
}

fn drain_queue_lane<T>(queue: &StdMutex<VecDeque<T>>, mode: QueueMode) -> Vec<T> {
    let mut guard = queue
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match mode {
        QueueMode::OneAtATime => guard.pop_front().into_iter().collect(),
        QueueMode::All => guard.drain(..).collect(),
    }
}

fn synthetic_prompt_message(text: &str) -> AgentMessage {
    AgentMessage::Custom(CustomAgentMessage {
        role: "custom".to_string(),
        payload: serde_json::json!({
            "customType": TURN_SYNTHETIC_PROMPT_CUSTOM_TYPE,
            "content": text,
            "display": false,
            "timestamp": now_millis(),
        }),
    })
}

fn is_synthetic_turn_prompt(message: &AgentMessage) -> bool {
    matches!(
        message,
        AgentMessage::Custom(custom)
            if custom
                .payload
                .get("customType")
                .and_then(serde_json::Value::as_str)
                == Some(TURN_SYNTHETIC_PROMPT_CUSTOM_TYPE)
    )
}

fn assistant_text(message: &resec_agent::types::AssistantMessage) -> Option<String> {
    let joined = message
        .content
        .iter()
        .filter_map(|block| match block {
            resec_agent::types::AssistantContent::Text(text) => Some(text.text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("");
    (!joined.is_empty()).then_some(joined)
}

async fn emit_turn_event(sink: Option<&TurnEventSink>, event: TurnEvent) -> anyhow::Result<()> {
    if let Some(handler) = sink {
        handler(event).await?;
    }
    Ok(())
}
