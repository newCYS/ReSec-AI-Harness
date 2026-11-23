//! Side questions: a side thread cloned from the main conversation that answers without
//! interrupting the main work. Each run clones the live main conversation into a fresh loop
//! (KV-cacheable prefix preserved); earlier side turns replay after the clone, tools are
//! blocked (`before_tool_call`), a turn cap is the backstop; results never enter history.

#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;

use resec_agent::abort::{race_with_abort, AbortSignal};
use resec_agent::agent::{Agent, AgentInitialState, AgentOptions};
use resec_agent::agent_loop::{BeforeToolCallFn, ShouldStopAfterTurnFn};
use resec_agent::types::{
    AssistantContent, AssistantMessage, Message, StopReason, TextContent, UserContent, UserMessage,
    UserPart,
};
use resec_store::jsonl::{JsonlSession, JsonlStoreError};

use crate::session::build_session_context;

use super::provider_retry::{
    is_agent_lifecycle_failure, is_faux_provider_queue_exhausted,
    is_permanent_provider_failure_kind, provider_retry_delay, provider_stream_failure_kind,
    provider_stream_failure_retry_after_ms, provider_stream_failure_status, ProviderRetryDelay,
    ProviderRetryPolicy, DEFAULT_PROVIDER_RETRY_POLICY,
};
use super::session_message_to_loop;

/// Sink receiving partial side-question answers while the run streams.
/// Returning `false` requests the run to abort.
pub type SideQuestionSink = Arc<dyn Fn(&str) -> bool + Send + Sync>;

const SIDE_QUESTION_INSTRUCTION: &str = "The user asked this via `/btw` — a temporary side thread cloned from the main conversation to answer a question without interrupting the main work. Tools (including `python_repl`) are deactivated in this side thread and return an error if called; answer using only the conversation context above. The user may send follow-up side questions. Nothing here is added to the main session, so don't start or plan main-session work from this thread.";

const SIDE_QUESTION_TOOL_BLOCKED: &str =
    "Tools are deactivated in this side thread. Answer from the conversation context.";

/// Backstop for a model that keeps calling deactivated tools instead of answering.
const SIDE_QUESTION_MAX_TURNS: u32 = 3;

/// Prompt sent to the side loop: the question wrapped in a side-question tag,
/// with the side-thread instruction prepended on the first turn.
#[must_use]
pub fn side_question_prompt(question: &str, is_first_turn: bool) -> String {
    let body = if is_first_turn {
        format!("{SIDE_QUESTION_INSTRUCTION}\n\n{question}")
    } else {
        question.to_string()
    };
    format!("<side_question>\n{body}\n</side_question>")
}

/// One completed side-question exchange, replayed into a follow-up run.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct SideQuestionTurn {
    pub question: String,
    pub answer: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SideQuestionStatus {
    Complete,
    Cancelled,
    Error,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SideQuestionResult {
    pub status: SideQuestionStatus,
    pub answer: String,
    pub error_message: Option<String>,
}

impl SideQuestionResult {
    fn cancelled(answer: String) -> Self {
        SideQuestionResult {
            status: SideQuestionStatus::Cancelled,
            answer,
            error_message: None,
        }
    }

    fn failed(answer: String, error_message: String) -> Self {
        SideQuestionResult {
            status: SideQuestionStatus::Error,
            answer,
            error_message: Some(error_message),
        }
    }
}

/// Text of an assistant message (text blocks joined).
fn assistant_text(message: &AssistantMessage) -> String {
    message
        .content
        .iter()
        .filter_map(|block| match block {
            AssistantContent::Text(text) => Some(text.text.clone()),
            _ => None,
        })
        .collect()
}

/// Run one side question against a clone of the parent conversation.
///
/// The side calls run on `stream_fn` (TS `unwrapSemanticEdgeStreamFn`: the
/// parent's pre-semantic fn, so a side call carries no request id and its
/// ledger stays untouched). The run streams partial answers to `sink`
/// (returning `false` aborts the run), honors `signal` for external
/// aborts, and retries provider failures per `retry_policy`. It never
/// mutates the parent agent or its history.
pub async fn run_side_question(
    parent: &Arc<Agent>,
    stream_fn: resec_agent::stream::StreamFn,
    question: &str,
    previous_turns: &[SideQuestionTurn],
    retry_policy: &ProviderRetryPolicy,
    signal: &AbortSignal,
    sink: &SideQuestionSink,
) -> SideQuestionResult {
    let parent_state = parent.state().await;
    if parent_state.model == resec_agent::types::Model::unknown() {
        return SideQuestionResult::failed(
            String::new(),
            "Select a model before asking a side question".to_string(),
        );
    }

    // Each turn re-clones the live main conversation, so follow-ups always see
    // the newest main-thread context; earlier side turns replay after it.
    let mut messages = parent_state.messages.clone();
    for (index, turn) in previous_turns.iter().enumerate() {
        messages.push(resec_agent::types::AgentMessage::Standard(Message::User(
            UserMessage {
                content: UserContent::Parts(vec![UserPart::Text(TextContent {
                    text: side_question_prompt(&turn.question, index == 0),
                    text_signature: None,
                })]),
                timestamp: resec_agent::now_ms(),
            },
        )));
        messages.push(resec_agent::types::AgentMessage::Standard(
            Message::Assistant(AssistantMessage {
                content: vec![AssistantContent::Text(TextContent {
                    text: turn.answer.clone(),
                    text_signature: None,
                })],
                api: parent_state.model.api.clone(),
                provider: parent_state.model.provider.clone(),
                model: parent_state.model.id.clone(),
                response_model: None,
                response_id: None,
                diagnostics: None,
                usage: resec_agent::types::Usage::zero(),
                stop_reason: StopReason::Stop,
                stop_reason_raw: None,
                error_message: None,
                timestamp: resec_agent::now_ms(),
            }),
        ));
    }
    // A turn-capped run can end on tool results, so its outcome lives in the
    // assistant turns it appended rather than in its last message.
    let cloned_message_count = messages.len();

    let turn_count = Arc::new(AtomicU32::new(0));
    let should_stop_after_turn: ShouldStopAfterTurnFn = {
        let turn_count = Arc::clone(&turn_count);
        Arc::new(move |context| {
            let turn_count = Arc::clone(&turn_count);
            Box::pin(async move {
                let count = turn_count.fetch_add(1, Ordering::SeqCst) + 1;
                let no_tool_call = !context
                    .message
                    .content
                    .iter()
                    .any(|block| matches!(block, AssistantContent::ToolCall(_)));
                Ok(count >= SIDE_QUESTION_MAX_TURNS || no_tool_call)
            })
        })
    };
    let before_tool_call: BeforeToolCallFn = Arc::new(|_context, _signal| {
        Box::pin(async move {
            Ok(Some(resec_agent::types::BeforeToolCallResult {
                block: true,
                reason: Some(SIDE_QUESTION_TOOL_BLOCKED.to_string()),
            }))
        })
    });
    let side_agent = Arc::new(Agent::new(AgentOptions {
        initial_state: AgentInitialState {
            system_prompt: Some(parent_state.system_prompt.clone()),
            model: Some(parent_state.model.clone()),
            thinking_level: Some(parent_state.thinking_level),
            tools: Some(parent_state.tools.clone()),
            messages: Some(messages),
        },
        convert_to_llm: Some(super::messages::engine_convert_to_llm()),
        stream_fn: Some(stream_fn),
        before_tool_call: Some(before_tool_call),
        should_stop_after_turn: Some(should_stop_after_turn),
        ..Default::default()
    }));

    // Streaming events carry one partial turn at a time, so they only fill in
    // text as it arrives; the answer of the whole run is derived at the end.
    let (update_tx, update_rx) = std::sync::mpsc::channel::<String>();
    let update_tx = Arc::new(update_tx);
    let subscription = side_agent
        .subscribe(move |event, _signal| {
            let update_tx = Arc::clone(&update_tx);
            Box::pin(async move {
                let message = match &event {
                    resec_agent::types::AgentEvent::MessageUpdate { message, .. } => {
                        Some(&**message)
                    }
                    resec_agent::types::AgentEvent::MessageEnd { message } => Some(message),
                    _ => None,
                };
                if let Some(resec_agent::types::AgentMessage::Standard(Message::Assistant(
                    assistant,
                ))) = message
                {
                    let text = assistant_text(assistant);
                    if !text.is_empty() {
                        let _ = update_tx.send(text);
                    }
                }
                Ok(())
            })
        })
        .await;

    let result = run_attempts(
        &side_agent,
        question,
        previous_turns,
        cloned_message_count,
        retry_policy,
        signal,
        sink,
        &update_rx,
    )
    .await;
    let () = subscription.unsubscribe().await;
    result
}

/// The retrying completion cycle: prompt (first attempt), then drop the failed
/// assistant turn and continue, with the shared provider retry policy (standalone side
/// runs bypass the session auto-retry loop, so retry here).
#[allow(clippy::too_many_arguments)]
async fn run_attempts(
    side_agent: &Arc<Agent>,
    question: &str,
    previous_turns: &[SideQuestionTurn],
    cloned_message_count: usize,
    retry_policy: &ProviderRetryPolicy,
    signal: &AbortSignal,
    sink: &SideQuestionSink,
    update_rx: &std::sync::mpsc::Receiver<String>,
) -> SideQuestionResult {
    let mut answer = String::new();
    if signal.is_aborted() {
        return SideQuestionResult::cancelled(answer);
    }
    let max_retries = if retry_policy.enabled {
        retry_policy.max_retries
    } else {
        0
    };
    let mut retries_performed = 0u32;
    let mut prompted = false;
    let final_message: anyhow::Result<Option<AssistantMessage>> = loop {
        let prompt = side_question_prompt(question, previous_turns.is_empty());
        let outcome = run_attempt(
            side_agent,
            prompt,
            prompted,
            cloned_message_count,
            signal,
            sink,
            update_rx,
            &mut answer,
        )
        .await;
        prompted = true;
        let message = match outcome {
            AttemptOutcome::Aborted => break Ok(None),
            AttemptOutcome::Finished(turn) => match *turn {
                None => {
                    let error = side_agent.state().await.error_message.unwrap_or_else(|| {
                        "Side question produced no assistant message".to_string()
                    });
                    break Err(anyhow::anyhow!(error));
                }
                Some(message) => message,
            },
        };
        if message.stop_reason != StopReason::Error {
            break Ok(Some(message));
        }
        if retries_performed >= max_retries
            || is_agent_lifecycle_failure(&message)
            || is_faux_provider_queue_exhausted(&message)
        {
            break Ok(Some(message));
        }
        let kind = provider_stream_failure_kind(&message);
        let status = provider_stream_failure_status(&message);
        if is_permanent_provider_failure_kind(kind.as_deref(), retries_performed, status) {
            break Ok(Some(message));
        }
        let delay = provider_retry_delay(
            retries_performed + 1,
            provider_stream_failure_retry_after_ms(&message),
            retry_policy,
        );
        let ProviderRetryDelay::Wait { delay_ms } = delay else {
            break Ok(Some(message));
        };
        // A cancel that raced the failure is an abort, not a provider failure.
        if race_with_abort(
            tokio::time::sleep(std::time::Duration::from_millis(delay_ms)),
            signal,
        )
        .await
        .is_err()
        {
            break Ok(None);
        }
        retries_performed += 1;
    };

    let message = match final_message {
        Ok(Some(message)) => message,
        Ok(None) => return SideQuestionResult::cancelled(answer),
        Err(error) => return SideQuestionResult::failed(answer, error.to_string()),
    };
    if message.stop_reason == StopReason::Error {
        let error = message
            .error_message
            .clone()
            .unwrap_or_else(|| "Side question produced no assistant message".to_string());
        return SideQuestionResult::failed(answer, error);
    }
    // A run that ends on a tool turn was answered in an earlier turn; a
    // textless final turn without tool calls is a genuinely empty answer.
    let final_answer = if message
        .content
        .iter()
        .any(|block| matches!(block, AssistantContent::ToolCall(_)))
    {
        assistant_turns_after(side_agent, cloned_message_count)
            .await
            .iter()
            .rev()
            .map(assistant_text)
            .find(|text| !text.is_empty())
            .unwrap_or_default()
    } else {
        assistant_text(&message)
    };
    SideQuestionResult {
        status: SideQuestionStatus::Complete,
        answer: final_answer,
        error_message: None,
    }
}

enum AttemptOutcome {
    Finished(Box<Option<AssistantMessage>>),
    Aborted,
}

/// One attempt: prompt (or recover by dropping the failed assistant turn and
/// continuing), stream partial answers into `sink` while the run settles,
/// and stop early on an external abort or a cancelled sink.
#[allow(clippy::too_many_arguments)]
async fn run_attempt(
    side_agent: &Arc<Agent>,
    prompt: String,
    prompted: bool,
    cloned_message_count: usize,
    signal: &AbortSignal,
    sink: &SideQuestionSink,
    update_rx: &std::sync::mpsc::Receiver<String>,
    answer: &mut String,
) -> AttemptOutcome {
    let attempt: tokio::task::JoinHandle<anyhow::Result<Option<AssistantMessage>>> = {
        let side_agent = Arc::clone(side_agent);
        tokio::spawn(async move {
            let admitted: anyhow::Result<()> = if prompted {
                // Session-loop recovery: drop the failed assistant turn and re-run.
                let state = side_agent.state().await;
                let mut messages = state.messages;
                messages.pop();
                side_agent.set_messages(messages).await;
                side_agent.continue_run().await
            } else {
                side_agent
                    .prompt(resec_agent::agent::AgentPromptInput::text(prompt))
                    .await
            };
            admitted?;
            side_agent.wait_for_idle().await;
            Ok(assistant_turns_after(&side_agent, cloned_message_count)
                .await
                .pop())
        })
    };
    let mut aborted = false;
    loop {
        while let Ok(text) = update_rx.try_recv() {
            if !text.is_empty() && text != *answer {
                answer.clone_from(&text);
                if !sink(answer) {
                    aborted = true;
                    side_agent.abort();
                }
            }
        }
        if signal.is_aborted() && !aborted {
            aborted = true;
            side_agent.abort();
        }
        if attempt.is_finished() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let result = attempt.await;
    if !aborted {
        while let Ok(text) = update_rx.try_recv() {
            if !text.is_empty() && text != *answer {
                answer.clone_from(&text);
                if !sink(answer) {
                    aborted = true;
                    break;
                }
            }
        }
    }
    if aborted {
        return AttemptOutcome::Aborted;
    }
    match result {
        Ok(Ok(message)) => AttemptOutcome::Finished(Box::new(message)),
        // The attempt task only errors when the prompt was rejected; the
        // outcome then lives in the agent's error state.
        Ok(Err(_)) | Err(_) => AttemptOutcome::Finished(Box::new(None)),
    }
}

/// The assistant messages the side run appended after the cloned prefix.
async fn assistant_turns_after(
    side_agent: &Arc<Agent>,
    cloned_message_count: usize,
) -> Vec<AssistantMessage> {
    let state = side_agent.state().await;
    state
        .messages
        .get(cloned_message_count..)
        .into_iter()
        .flatten()
        .filter_map(|message| match message {
            resec_agent::types::AgentMessage::Standard(Message::Assistant(assistant)) => {
                Some(assistant.clone())
            }
            _ => None,
        })
        .collect()
}

/// Parsed `/btw` (or `/side`) slash-command input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BtwCommand {
    /// Non-empty side question to answer without altering the main thread.
    Ask(String),
    /// `/btw` or `/side` invoked without question text.
    MissingQuestion,
}

/// Parses a `/btw <question>` or `/side <question>` command (case-insensitive prefix).
///
/// Returns `None` if `input` is not a `/btw` or `/side` invocation.
#[must_use]
pub fn parse_btw_command(input: &str) -> Option<BtwCommand> {
    let trimmed = input.trim();
    let rest = trimmed.strip_prefix('/')?;
    let split_at = rest.find(char::is_whitespace).unwrap_or(rest.len());
    let cmd = &rest[..split_at];
    if !cmd.eq_ignore_ascii_case("btw") && !cmd.eq_ignore_ascii_case("side") {
        return None;
    }
    let question = rest[split_at..].trim();
    if question.is_empty() {
        Some(BtwCommand::MissingQuestion)
    } else {
        Some(BtwCommand::Ask(question.to_string()))
    }
}

/// Request parameters for [`run_side_question_on_session`] and
/// [`SideQuestionThread::ask_on_session`].
#[derive(Clone)]
pub struct SideQuestionRequest {
    /// Question text wrapped in `<side_question>`.
    pub question: String,
    /// System prompt mirrored into the cloned side loop (keeps KV-cache prefix alignment).
    pub system_prompt: String,
    /// Model used to answer the side question (`Model::unknown()` triggers an error result).
    pub model: resec_agent::types::Model,
    /// Thinking level mirrored from the active session.
    pub thinking_level: resec_agent::types::ThinkingLevel,
    /// Tool definitions mirrored into the cloned loop for KV-cache prefix parity
    /// (execution stays blocked by `before_tool_call`).
    pub tools: Vec<Arc<dyn resec_agent::types::AgentTool>>,
    /// Retry policy applied to transient provider stream errors.
    pub retry_policy: ProviderRetryPolicy,
    /// Prior completed side-question turns replayed after the cloned session context.
    pub previous_turns: Vec<SideQuestionTurn>,
}

impl SideQuestionRequest {
    /// Constructs a side-question request with empty system prompt/tools and default retry policy.
    #[must_use]
    pub fn new(question: impl Into<String>, model: resec_agent::types::Model) -> Self {
        Self {
            question: question.into(),
            system_prompt: String::new(),
            model,
            thinking_level: resec_agent::types::ThinkingLevel::Off,
            tools: Vec::new(),
            retry_policy: DEFAULT_PROVIDER_RETRY_POLICY,
            previous_turns: Vec::new(),
        }
    }
}

/// Runs a side question against a read-only snapshot of `session`'s active branch.
///
/// Validates branch integrity, reconstructs post-compaction active context via
/// [`build_session_context`], and delegates to [`run_side_question`] on an ephemeral agent.
/// Never mutates `session`'s in-memory entries, `leaf_id`, or backing `JSONL` file.
///
/// # Errors
///
/// Returns [`JsonlStoreError`] if `session`'s active branch cannot be traversed.
pub async fn run_side_question_on_session(
    session: &JsonlSession,
    request: &SideQuestionRequest,
    stream_fn: resec_agent::stream::StreamFn,
    signal: &AbortSignal,
    sink: &SideQuestionSink,
) -> Result<SideQuestionResult, JsonlStoreError> {
    let _ = session.active_branch()?;
    let context = build_session_context(session.entries(), session.leaf_id());
    let messages: Vec<resec_agent::types::AgentMessage> = context
        .messages
        .iter()
        .filter_map(session_message_to_loop)
        .collect();
    let ephemeral_parent = Arc::new(Agent::new(AgentOptions {
        initial_state: AgentInitialState {
            system_prompt: (!request.system_prompt.is_empty())
                .then(|| request.system_prompt.clone()),
            model: Some(request.model.clone()),
            thinking_level: Some(request.thinking_level),
            tools: Some(request.tools.clone()),
            messages: Some(messages),
        },
        ..Default::default()
    }));
    Ok(run_side_question(
        &ephemeral_parent,
        stream_fn,
        &request.question,
        &request.previous_turns,
        &request.retry_policy,
        signal,
        sink,
    )
    .await)
}

/// Ephemeral multi-turn `/btw` conversation history kept outside durable session storage.
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct SideQuestionThread {
    turns: Vec<SideQuestionTurn>,
}

impl SideQuestionThread {
    /// Creates an empty [`SideQuestionThread`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns completed side-question turns recorded in this thread.
    #[must_use]
    pub fn turns(&self) -> &[SideQuestionTurn] {
        &self.turns
    }

    /// Returns `true` when no completed side turns have been recorded.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.turns.is_empty()
    }

    /// Clears all ephemeral side turns.
    pub fn clear(&mut self) {
        self.turns.clear();
    }

    /// Runs `question` on `parent`, replaying prior completed turns and recording the new
    /// turn only if the run finishes with [`SideQuestionStatus::Complete`].
    pub async fn ask_on_agent(
        &mut self,
        parent: &Arc<Agent>,
        stream_fn: resec_agent::stream::StreamFn,
        question: &str,
        retry_policy: &ProviderRetryPolicy,
        signal: &AbortSignal,
        sink: &SideQuestionSink,
    ) -> SideQuestionResult {
        let result = run_side_question(
            parent,
            stream_fn,
            question,
            &self.turns,
            retry_policy,
            signal,
            sink,
        )
        .await;
        if result.status == SideQuestionStatus::Complete {
            self.turns.push(SideQuestionTurn {
                question: question.to_string(),
                answer: result.answer.clone(),
            });
        }
        result
    }

    /// Runs `request` on `session` with `self.turns` as prior side context, recording the
    /// new turn only if the run finishes with [`SideQuestionStatus::Complete`].
    ///
    /// # Errors
    ///
    /// Returns [`JsonlStoreError`] if `session`'s active branch cannot be traversed.
    pub async fn ask_on_session(
        &mut self,
        session: &JsonlSession,
        request: &SideQuestionRequest,
        stream_fn: resec_agent::stream::StreamFn,
        signal: &AbortSignal,
        sink: &SideQuestionSink,
    ) -> Result<SideQuestionResult, JsonlStoreError> {
        let mut seeded = request.clone();
        seeded.previous_turns.clone_from(&self.turns);
        let result =
            run_side_question_on_session(session, &seeded, stream_fn, signal, sink).await?;
        if result.status == SideQuestionStatus::Complete {
            self.turns.push(SideQuestionTurn {
                question: request.question.clone(),
                answer: result.answer.clone(),
            });
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::super::provider_retry::UNBOUNDED_BACKOFF_MS;
    use super::*;
    use crate::session_engine::tool_bridge::bridge_tool;
    use crate::tools::tool_definition::{ToolDefinition, ToolExecutionResult};
    use resec_agent::abort::AbortController;
    use resec_agent::scripted::ScriptedProvider;
    use resec_agent::types::AgentTool;
    use std::sync::atomic::AtomicBool;

    fn test_model() -> resec_agent::types::Model {
        serde_json::from_value(serde_json::json!({
            "id": "m", "name": "m", "api": "openai-completions", "provider": "test",
            "baseUrl": "http://localhost", "reasoning": false, "input": ["text"],
            "cost": { "input": 0, "output": 0, "cacheRead": 0, "cacheWrite": 0 },
            "contextWindow": 1000, "maxTokens": 100
        }))
        .unwrap()
    }

    fn fast_retry_policy() -> ProviderRetryPolicy {
        ProviderRetryPolicy {
            enabled: true,
            max_retries: 3,
            base_delay_ms: 1,
            max_retry_delay_ms: 1000,
            max_delay_ms: UNBOUNDED_BACKOFF_MS,
        }
    }

    /// A parent agent with one completed main-thread exchange.
    fn parent_agent(provider: &Arc<ScriptedProvider>) -> Arc<Agent> {
        parent_agent_with_tools(provider, Vec::new())
    }

    fn parent_agent_with_tools(
        provider: &Arc<ScriptedProvider>,
        tools: Vec<Arc<dyn AgentTool>>,
    ) -> Arc<Agent> {
        Arc::new(Agent::new(AgentOptions {
            initial_state: AgentInitialState {
                system_prompt: Some("main system prompt".to_string()),
                model: Some(test_model()),
                thinking_level: None,
                tools: Some(tools),
                messages: Some(vec![
                    resec_agent::types::AgentMessage::user("main thread context"),
                    resec_agent::types::AgentMessage::Standard(Message::Assistant(
                        AssistantMessage {
                            content: vec![AssistantContent::Text(TextContent {
                                text: "main thread reply".to_string(),
                                text_signature: None,
                            })],
                            api: "openai-completions".to_string(),
                            provider: "test".to_string(),
                            model: "m".to_string(),
                            response_model: None,
                            response_id: None,
                            diagnostics: None,
                            usage: resec_agent::types::Usage::zero(),
                            stop_reason: StopReason::Stop,
                            stop_reason_raw: None,
                            error_message: None,
                            timestamp: 0,
                        },
                    )),
                ]),
            },
            stream_fn: Some(provider.stream_fn()),
            ..Default::default()
        }))
    }

    fn flag_tool(executed: Arc<AtomicBool>) -> ToolDefinition {
        ToolDefinition {
            name: "echo".to_string(),
            label: "Echo".to_string(),
            description: "Echoes its input".to_string(),
            prompt_snippet: String::new(),
            parameters: serde_json::json!({
                "type": "object",
                "properties": { "text": { "type": "string" } },
                "required": []
            }),
            execution_mode: None,
            prepare_arguments: None,
            execute: Arc::new(move |_id, _params, _signal, _on_update| {
                let executed = Arc::clone(&executed);
                Box::pin(async move {
                    executed.store(true, Ordering::SeqCst);
                    Ok(ToolExecutionResult::text("tool ran"))
                })
            }),
        }
    }

    async fn run(
        parent: &Arc<Agent>,
        question: &str,
        previous_turns: &[SideQuestionTurn],
        signal: &AbortSignal,
        sink: &SideQuestionSink,
    ) -> SideQuestionResult {
        let stream_fn = parent
            .stream_fn()
            .cloned()
            .expect("the parent agent has a stream fn");
        run_side_question(
            parent,
            stream_fn,
            question,
            previous_turns,
            &fast_retry_policy(),
            signal,
            sink,
        )
        .await
    }

    fn context_text(provider: &ScriptedProvider) -> String {
        serde_json::to_string(provider.calls().first().expect("one call")).unwrap()
    }

    #[tokio::test]
    async fn answers_from_the_cloned_conversation() {
        let provider = Arc::new(ScriptedProvider::new(test_model()));
        provider.push_text_turn("the side answer");
        let parent = parent_agent(&provider);
        let sink: SideQuestionSink = Arc::new(|_| true);
        let result = run(
            &parent,
            "what is the answer?",
            &[],
            &AbortSignal::never(),
            &sink,
        )
        .await;
        assert_eq!(result.status, SideQuestionStatus::Complete);
        assert_eq!(result.answer, "the side answer");
        assert_eq!(result.error_message, None);

        // The side loop saw the cloned main conversation plus the wrapped
        // question (instruction on the first turn).
        let context = context_text(&provider);
        assert!(context.contains("main thread context"));
        assert!(context.contains("main thread reply"));
        assert!(context.contains("<side_question>"));
        assert!(context.contains("deactivated in this side thread"));
        assert!(context.contains("what is the answer?"));

        // Side results never touch the parent history.
        assert_eq!(parent.state().await.messages.len(), 2);
    }

    #[tokio::test]
    async fn previous_turns_replay_after_the_clone() {
        let provider = Arc::new(ScriptedProvider::new(test_model()));
        provider.push_text_turn("follow-up answer");
        let parent = parent_agent(&provider);
        let previous = vec![SideQuestionTurn {
            question: "first question".to_string(),
            answer: "first answer".to_string(),
        }];
        let sink: SideQuestionSink = Arc::new(|_| true);
        let result = run(
            &parent,
            "follow-up question",
            &previous,
            &AbortSignal::never(),
            &sink,
        )
        .await;
        assert_eq!(result.status, SideQuestionStatus::Complete);
        assert_eq!(result.answer, "follow-up answer");

        // The replayed turn carries the instruction; the new question does not
        // (it is not the first turn anymore).
        let context = context_text(&provider);
        assert!(context.contains("first question"));
        assert!(context.contains("first answer"));
        assert!(context.contains("follow-up question"));
        assert_eq!(
            context.matches("deactivated in this side thread").count(),
            1
        );
    }

    #[tokio::test]
    async fn provider_failures_are_retried() {
        let provider = Arc::new(ScriptedProvider::new(test_model()));
        provider.push_stream_failure_turn("partial stream", "provider stream broke");
        provider.push_text_turn("recovered answer");
        let parent = parent_agent(&provider);
        let sink: SideQuestionSink = Arc::new(|_| true);
        let result = run(&parent, "retry me", &[], &AbortSignal::never(), &sink).await;
        assert_eq!(result.status, SideQuestionStatus::Complete);
        assert_eq!(result.answer, "recovered answer");
        assert_eq!(provider.calls().len(), 2);
    }

    #[tokio::test]
    async fn exhausted_retries_fail_the_run() {
        let provider = Arc::new(ScriptedProvider::new(test_model()));
        provider.push_stream_failure_turn("", "provider stream broke");
        provider.push_stream_failure_turn("", "provider stream broke again");
        let parent = parent_agent(&provider);
        let sink: SideQuestionSink = Arc::new(|_| true);
        let result = run(&parent, "fail me", &[], &AbortSignal::never(), &sink).await;
        // Two stream failures retry (transient); the third attempt exhausts
        // the scripted provider, which the loop records as an agent lifecycle
        // failure (never retried) and the run fails with.
        assert_eq!(result.status, SideQuestionStatus::Error);
        assert_eq!(provider.calls().len(), 3);
        assert!(result
            .error_message
            .as_deref()
            .is_some_and(|message| message.contains("ScriptedProvider exhausted")));
    }

    #[tokio::test]
    async fn abort_mid_run_cancels_with_partial_answer() {
        let provider = Arc::new(ScriptedProvider::new(test_model()));
        provider.push_stalled_turn("partial answer");
        let parent = parent_agent(&provider);
        let controller = AbortController::new();
        let aborter = {
            let controller = controller.clone();
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                controller.abort();
            })
        };
        let sink: SideQuestionSink = Arc::new(|_| true);
        let result = run(&parent, "long question", &[], &controller.signal(), &sink).await;
        aborter.await.unwrap();
        assert_eq!(result.status, SideQuestionStatus::Cancelled);
        assert_eq!(result.answer, "partial answer");
        assert_eq!(result.error_message, None);
    }

    #[tokio::test]
    async fn cancelled_sink_aborts_the_run() {
        let provider = Arc::new(ScriptedProvider::new(test_model()));
        provider.push_stalled_turn("streaming text");
        let parent = parent_agent(&provider);
        let controller = AbortController::new();
        let signal = controller.signal();
        // The first partial answer cancels the run.
        let sink: SideQuestionSink = Arc::new(str::is_empty);
        let result = run(&parent, "cancel me", &[], &signal, &sink).await;
        assert_eq!(result.status, SideQuestionStatus::Cancelled);
        assert_eq!(result.answer, "streaming text");
    }

    #[tokio::test]
    async fn tool_calls_are_blocked_and_turn_capped() {
        let provider = Arc::new(ScriptedProvider::new(test_model()));
        provider.push_tool_call_turn(None, vec![("call-1", "echo", serde_json::json!({}))]);
        provider.push_tool_call_turn(None, vec![("call-2", "echo", serde_json::json!({}))]);
        provider.push_tool_call_turn(None, vec![("call-3", "echo", serde_json::json!({}))]);
        let executed = Arc::new(AtomicBool::new(false));
        let tool = bridge_tool(flag_tool(Arc::clone(&executed)));
        let parent = parent_agent_with_tools(&provider, vec![tool]);
        let sink: SideQuestionSink = Arc::new(|_| true);
        let result = run(
            &parent,
            "keep calling tools",
            &[],
            &AbortSignal::never(),
            &sink,
        )
        .await;
        // The backstop stops the run at the turn cap; no tool ever executed.
        assert_eq!(provider.calls().len(), 3);
        assert!(!executed.load(Ordering::SeqCst));
        assert_eq!(result.status, SideQuestionStatus::Complete);
        assert_eq!(result.answer, "");
    }

    #[tokio::test]
    async fn missing_model_fails_the_run() {
        let provider = Arc::new(ScriptedProvider::new(test_model()));
        provider.push_text_turn("never reached");
        let parent = Arc::new(Agent::new(AgentOptions {
            initial_state: AgentInitialState {
                system_prompt: Some("prompt".to_string()),
                model: None,
                thinking_level: None,
                tools: None,
                messages: None,
            },
            stream_fn: Some(provider.stream_fn()),
            ..Default::default()
        }));
        let sink: SideQuestionSink = Arc::new(|_| true);
        let result = run(&parent, "question", &[], &AbortSignal::never(), &sink).await;
        assert_eq!(result.status, SideQuestionStatus::Error);
        assert_eq!(
            result.error_message.as_deref(),
            Some("Select a model before asking a side question")
        );
    }

    #[test]
    fn parses_btw_and_side_slash_commands_strictly() {
        assert_eq!(
            parse_btw_command("/btw what changed in main?"),
            Some(BtwCommand::Ask("what changed in main?".to_string()))
        );
        assert_eq!(
            parse_btw_command("  /BTW\n  why is X failing?  "),
            Some(BtwCommand::Ask("why is X failing?".to_string()))
        );
        assert_eq!(
            parse_btw_command("/side check status"),
            Some(BtwCommand::Ask("check status".to_string()))
        );
        assert_eq!(parse_btw_command("/btw"), Some(BtwCommand::MissingQuestion));
        assert_eq!(
            parse_btw_command("  /SIDE   "),
            Some(BtwCommand::MissingQuestion)
        );
        assert_eq!(parse_btw_command("/btwx foo"), None);
        assert_eq!(parse_btw_command("/sidebar"), None);
        assert_eq!(parse_btw_command("btw hello"), None);
        assert_eq!(parse_btw_command(""), None);
    }

    #[tokio::test]
    async fn runs_side_question_on_jsonl_session_without_mutating_file_or_leaf() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("side-sess.jsonl");
        let mut session = JsonlSession::create(
            &path,
            resec_store::jsonl::NewSessionParams {
                id: Some("side-sess".to_string()),
                cwd: dir.path().display().to_string(),
                timestamp: Some("2025-01-01T00:00:00.000Z".to_string()),
                parent_session: None,
                rlm_depth: None,
                git: None,
            },
            resec_store::jsonl::FsyncPolicy::Always,
        )
        .expect("create session");

        let user_entry = |text: &str, ts: u64| {
            resec_types::session::AgentMessage::User(resec_types::ai::UserMessage {
                content: resec_types::ai::UserContent::Text(text.to_string()),
                timestamp: ts,
                rest: resec_types::JsonMap::new(),
            })
        };
        let asst_entry = |text: &str, ts: u64| {
            resec_types::session::AgentMessage::Assistant(resec_types::ai::AssistantMessage {
                content: vec![resec_types::ai::AssistantContentBlock::Text(
                    resec_types::ai::TextContent {
                        text: text.to_string(),
                        text_signature: None,
                        rest: resec_types::JsonMap::new(),
                    },
                )],
                api: "openai-completions".to_string(),
                provider: "test".to_string(),
                model: "m".to_string(),
                response_model: None,
                response_id: None,
                diagnostics: None,
                usage: resec_types::ai::Usage::default(),
                stop_reason: resec_types::ai::StopReason::Stop,
                stop_reason_raw: None,
                error_message: None,
                timestamp: ts,
                rest: resec_types::JsonMap::new(),
            })
        };

        let _u1 = session
            .append_message(user_entry("pre-compaction secret fact", 1_000))
            .expect("u1");
        let _a1 = session
            .append_message(asst_entry("pre-compaction old reply", 2_000))
            .expect("a1");
        let u2 = session
            .append_message(user_entry("kept turn alpha", 3_000))
            .expect("u2");
        let _a2 = session
            .append_message(asst_entry("kept turn beta", 4_000))
            .expect("a2");
        session
            .append_compaction(resec_types::session::CompactionEntry {
                summary: "Compacted milestone summary ZZZ".to_string(),
                first_kept_entry_id: u2,
                tokens_before: 500,
                ..Default::default()
            })
            .expect("compact");
        session
            .append_message(user_entry("post-compaction latest user", 5_000))
            .expect("u3");

        let disk_before = std::fs::read(&path).expect("read initial jsonl");
        let len_before = session.entries().len();
        let leaf_before = session.leaf_id().map(str::to_string);

        let provider = Arc::new(ScriptedProvider::new(test_model()));
        provider.push_text_turn("side session answer");

        let mut req = SideQuestionRequest::new("what was compacted?", test_model());
        req.system_prompt = "Session System Prompt".to_string();

        let deltas = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let deltas_ref = Arc::clone(&deltas);
        let sink: SideQuestionSink = Arc::new(move |chunk| {
            deltas_ref.lock().unwrap().push(chunk.to_string());
            true
        });

        let result = run_side_question_on_session(
            &session,
            &req,
            provider.stream_fn(),
            &AbortSignal::never(),
            &sink,
        )
        .await
        .expect("session side question succeeds");

        assert_eq!(result.status, SideQuestionStatus::Complete);
        assert_eq!(result.answer, "side session answer");
        assert!(
            !deltas.lock().unwrap().is_empty(),
            "sink should observe streamed answer chunks"
        );

        let ctx = context_text(&provider);
        assert!(ctx.contains("Compacted milestone summary ZZZ"));
        assert!(ctx.contains("kept turn alpha"));
        assert!(ctx.contains("post-compaction latest user"));
        assert!(ctx.contains("what was compacted?"));
        assert!(
            !ctx.contains("pre-compaction secret fact"),
            "compacted-out pre-boundary messages stay out of active context"
        );

        assert_eq!(std::fs::read(&path).expect("read after"), disk_before);
        assert_eq!(session.entries().len(), len_before);
        assert_eq!(session.leaf_id().map(str::to_string), leaf_before);
    }

    #[tokio::test]
    async fn side_question_thread_replays_completed_turns_and_ignores_failed_or_cancelled_turns() {
        let provider = Arc::new(ScriptedProvider::new(test_model()));
        provider.push_text_turn("answer one");
        provider.push_stream_failure_turn("", "boom");
        provider.push_text_turn("answer two");

        let parent = parent_agent(&provider);
        let mut thread = SideQuestionThread::new();
        assert!(thread.is_empty());

        let sink: SideQuestionSink = Arc::new(|_| true);
        let r1 = thread
            .ask_on_agent(
                &parent,
                provider.stream_fn(),
                "first side q",
                &fast_retry_policy(),
                &AbortSignal::never(),
                &sink,
            )
            .await;
        assert_eq!(r1.status, SideQuestionStatus::Complete);
        assert_eq!(thread.turns().len(), 1);

        // Cancelled turn must not enter thread history.
        let aborted = AbortController::new();
        aborted.abort();
        let r_cancel = thread
            .ask_on_agent(
                &parent,
                provider.stream_fn(),
                "cancelled q",
                &fast_retry_policy(),
                &aborted.signal(),
                &sink,
            )
            .await;
        assert_eq!(r_cancel.status, SideQuestionStatus::Cancelled);
        assert_eq!(thread.turns().len(), 1);

        // Errored turn (missing model) must not enter thread history.
        let no_model_parent = Arc::new(Agent::new(AgentOptions::default()));
        let r_err = thread
            .ask_on_agent(
                &no_model_parent,
                provider.stream_fn(),
                "failed q",
                &fast_retry_policy(),
                &AbortSignal::never(),
                &sink,
            )
            .await;
        assert_eq!(r_err.status, SideQuestionStatus::Error);
        assert_eq!(thread.turns().len(), 1);

        // Second completed turn replays only turn 1, not cancelled/failed questions.
        let r2 = thread
            .ask_on_agent(
                &parent,
                provider.stream_fn(),
                "second side q",
                &fast_retry_policy(),
                &AbortSignal::never(),
                &sink,
            )
            .await;
        assert_eq!(r2.status, SideQuestionStatus::Complete);
        assert_eq!(r2.answer, "answer two");
        assert_eq!(thread.turns().len(), 2);

        let second_call = serde_json::to_string(&provider.calls()[1]).unwrap();
        assert!(second_call.contains("first side q"));
        assert!(second_call.contains("answer one"));
        assert!(second_call.contains("second side q"));
        assert!(!second_call.contains("cancelled q"));
        assert!(!second_call.contains("failed q"));

        thread.clear();
        assert!(thread.is_empty());
    }

    #[tokio::test]
    async fn side_question_runs_concurrently_while_parent_agent_is_busy_without_altering_main_thread(
    ) {
        let main_provider = Arc::new(ScriptedProvider::new(test_model()));
        main_provider.push_stalled_turn("main work in progress");

        let side_provider = Arc::new(ScriptedProvider::new(test_model()));
        side_provider.push_text_turn("concurrent btw answer");

        let parent = parent_agent(&main_provider);
        let initial_parent_len = parent.state().await.messages.len();

        let main_agent = Arc::clone(&parent);
        let main_handle = tokio::spawn(async move {
            let _ = main_agent
                .prompt(resec_agent::agent::AgentPromptInput::text(
                    "long running task",
                ))
                .await;
            main_agent.wait_for_idle().await;
        });

        // Wait briefly until parent enters its active streaming turn.
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while main_provider.calls().is_empty() {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("parent turn started");
        assert!(parent.state().await.is_streaming);

        // Ask side question concurrently using parent's cloned snapshot and separate stream fn.
        let sink: SideQuestionSink = Arc::new(|_| true);
        let side_result = run_side_question(
            &parent,
            side_provider.stream_fn(),
            "status right now?",
            &[],
            &fast_retry_policy(),
            &AbortSignal::never(),
            &sink,
        )
        .await;
        assert_eq!(side_result.status, SideQuestionStatus::Complete);
        assert_eq!(side_result.answer, "concurrent btw answer");
        assert!(
            parent.state().await.is_streaming,
            "parent turn remains active until it finishes or aborts"
        );

        parent.abort();
        main_handle.await.expect("main handle settled");

        let serialized_parent = serde_json::to_string(&parent.state().await.messages).unwrap();
        assert!(parent.state().await.messages.len() >= initial_parent_len);
        assert!(!serialized_parent.contains("<side_question>"));
        assert!(!serialized_parent.contains("concurrent btw answer"));
    }

    #[tokio::test]
    async fn side_question_on_session_blocks_tools_and_keeps_system_prompt_prefix() {
        let session = JsonlSession::in_memory(resec_store::jsonl::NewSessionParams {
            id: Some("tool-block".to_string()),
            cwd: ".".to_string(),
            timestamp: Some("2025-01-01T00:00:00.000Z".to_string()),
            parent_session: None,
            rlm_depth: None,
            git: None,
        })
        .expect("in memory session");

        let provider = Arc::new(ScriptedProvider::new(test_model()));
        provider.push_tool_call_turn(None, vec![("call-x", "echo", serde_json::json!({}))]);
        provider.push_text_turn("answered cleanly without tool");

        let executed = Arc::new(AtomicBool::new(false));
        let tool = bridge_tool(flag_tool(Arc::clone(&executed)));

        let mut req = SideQuestionRequest::new("use echo?", test_model());
        req.system_prompt = "KV_CACHE_PREFIX_SYSTEM_PROMPT".to_string();
        req.tools = vec![tool];

        let mut thread = SideQuestionThread::new();
        let sink: SideQuestionSink = Arc::new(|_| true);
        let res = thread
            .ask_on_session(
                &session,
                &req,
                provider.stream_fn(),
                &AbortSignal::never(),
                &sink,
            )
            .await
            .expect("session side question completes");

        assert_eq!(res.status, SideQuestionStatus::Complete);
        assert_eq!(res.answer, "answered cleanly without tool");
        assert!(!executed.load(Ordering::SeqCst));
        assert_eq!(thread.turns().len(), 1);
        let ctx = context_text(&provider);
        assert!(ctx.contains("KV_CACHE_PREFIX_SYSTEM_PROMPT"));
    }

    #[tokio::test]
    async fn side_question_on_session_handles_missing_model_without_mutating_session() {
        let mut session = JsonlSession::in_memory(resec_store::jsonl::NewSessionParams {
            id: Some("missing-model".to_string()),
            cwd: ".".to_string(),
            timestamp: Some("2025-01-01T00:00:00.000Z".to_string()),
            parent_session: None,
            rlm_depth: None,
            git: None,
        })
        .expect("in memory session");
        session
            .append_message(resec_types::session::AgentMessage::User(
                resec_types::ai::UserMessage {
                    content: resec_types::ai::UserContent::Text("hello".to_string()),
                    timestamp: 1_000,
                    rest: resec_types::JsonMap::new(),
                },
            ))
            .expect("append user");

        let provider = Arc::new(ScriptedProvider::new(test_model()));
        let req = SideQuestionRequest::new("hello?", resec_agent::types::Model::unknown());
        let sink: SideQuestionSink = Arc::new(|_| true);
        let res = run_side_question_on_session(
            &session,
            &req,
            provider.stream_fn(),
            &AbortSignal::never(),
            &sink,
        )
        .await
        .expect("returns SideQuestionResult cleanly");

        assert_eq!(res.status, SideQuestionStatus::Error);
        assert_eq!(
            res.error_message.as_deref(),
            Some("Select a model before asking a side question")
        );
        assert_eq!(session.entries().len(), 1);
    }
}
