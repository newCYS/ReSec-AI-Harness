//! Scripted provider harness and assertions for ReSec AI.
// Testkit scripted provider harness, MIT OR Apache-2.0.

use std::sync::Arc;

pub use resec_agent::scripted::{
    stream_failure_steps, text_turn_steps, tool_call_turn_steps, ScriptStep, ScriptedProvider,
    ScriptedTurn,
};
use resec_agent::stream::AssistantMessageEvent;
use resec_agent::types::{
    AssistantContent, AssistantMessage, Message, Model, StopReason, TextContent, ThinkingContent,
    ToolCall, Usage,
};

/// Fluent builder for constructing [`ScriptedTurn`] event sequences.
pub struct ScriptedTurnBuilder {
    model: Model,
    steps: Vec<ScriptStep>,
    partial: AssistantMessage,
    content_index: usize,
}

impl ScriptedTurnBuilder {
    /// Create a new turn builder for the given model.
    #[must_use]
    pub fn new(model: Model) -> Self {
        let partial = AssistantMessage {
            content: Vec::new(),
            api: model.api.clone(),
            provider: model.provider.clone(),
            model: model.id.clone(),
            response_model: None,
            response_id: None,
            diagnostics: None,
            usage: Usage::zero(),
            stop_reason: StopReason::Stop,
            stop_reason_raw: None,
            error_message: None,
            timestamp: resec_agent::now_ms(),
        };
        let steps = vec![ScriptStep::Event(Box::new(AssistantMessageEvent::Start {
            partial: partial.clone(),
        }))];
        Self {
            model,
            steps,
            partial,
            content_index: 0,
        }
    }

    /// Access the model descriptor used by this turn builder.
    #[must_use]
    pub fn model(&self) -> &Model {
        &self.model
    }

    /// Add a sleep step (delay in milliseconds) in the stream.
    #[must_use]
    pub fn sleep_ms(mut self, ms: u64) -> Self {
        self.steps.push(ScriptStep::SleepMs(ms));
        self
    }

    /// Add a thinking block with streaming deltas.
    #[must_use]
    pub fn thinking(mut self, thinking_text: &str) -> Self {
        let idx = self.content_index;
        self.content_index += 1;

        let mut current_thinking = String::new();
        self.partial
            .content
            .push(AssistantContent::Thinking(ThinkingContent {
                thinking: current_thinking.clone(),
                thinking_signature: None,
                redacted: None,
            }));

        self.steps.push(ScriptStep::Event(Box::new(
            AssistantMessageEvent::ThinkingStart {
                content_index: idx,
                partial: self.partial.clone(),
            },
        )));

        for chunk in thinking_text.as_bytes().chunks(16) {
            let delta = String::from_utf8_lossy(chunk).to_string();
            current_thinking.push_str(&delta);
            if let Some(AssistantContent::Thinking(t)) = self.partial.content.get_mut(idx) {
                t.thinking.clone_from(&current_thinking);
            }
            self.steps.push(ScriptStep::Event(Box::new(
                AssistantMessageEvent::ThinkingDelta {
                    content_index: idx,
                    delta,
                    partial: self.partial.clone(),
                },
            )));
        }

        self.steps.push(ScriptStep::Event(Box::new(
            AssistantMessageEvent::ThinkingEnd {
                content_index: idx,
                partial: self.partial.clone(),
            },
        )));

        self
    }

    /// Add a text response block with streaming deltas.
    #[must_use]
    pub fn text(mut self, text: &str) -> Self {
        let idx = self.content_index;
        self.content_index += 1;

        let mut current_text = String::new();
        self.partial
            .content
            .push(AssistantContent::Text(TextContent {
                text: current_text.clone(),
                text_signature: None,
            }));

        self.steps.push(ScriptStep::Event(Box::new(
            AssistantMessageEvent::TextStart {
                content_index: idx,
                partial: self.partial.clone(),
            },
        )));

        for chunk in text.as_bytes().chunks(16) {
            let delta = String::from_utf8_lossy(chunk).to_string();
            current_text.push_str(&delta);
            if let Some(AssistantContent::Text(t)) = self.partial.content.get_mut(idx) {
                t.text.clone_from(&current_text);
            }
            self.steps.push(ScriptStep::Event(Box::new(
                AssistantMessageEvent::TextDelta {
                    content_index: idx,
                    delta,
                    partial: self.partial.clone(),
                },
            )));
        }

        self.steps.push(ScriptStep::Event(Box::new(
            AssistantMessageEvent::TextEnd {
                content_index: idx,
                content: current_text,
                partial: self.partial.clone(),
            },
        )));

        self
    }

    /// Add a tool call block to the response.
    #[must_use]
    pub fn tool_call(mut self, id: &str, name: &str, arguments: serde_json::Value) -> Self {
        let idx = self.content_index;
        self.content_index += 1;

        let tool_call = ToolCall {
            id: id.to_string(),
            name: name.to_string(),
            arguments,
            thought_signature: None,
        };

        self.steps.push(ScriptStep::Event(Box::new(
            AssistantMessageEvent::ToolCallStart {
                content_index: idx,
                partial: self.partial.clone(),
            },
        )));

        let arg_str =
            serde_json::to_string(&tool_call.arguments).unwrap_or_else(|_| "{}".to_string());
        self.steps.push(ScriptStep::Event(Box::new(
            AssistantMessageEvent::ToolCallDelta {
                content_index: idx,
                delta: arg_str,
                partial: self.partial.clone(),
            },
        )));

        self.partial
            .content
            .push(AssistantContent::ToolCall(tool_call.clone()));

        self.steps.push(ScriptStep::Event(Box::new(
            AssistantMessageEvent::ToolCallEnd {
                content_index: idx,
                tool_call,
                partial: self.partial.clone(),
            },
        )));

        self
    }

    /// Finalize with a standard stop completion.
    #[must_use]
    pub fn finish_stop(mut self) -> ScriptedTurn {
        self.partial.stop_reason = StopReason::Stop;
        self.steps
            .push(ScriptStep::Event(Box::new(AssistantMessageEvent::Done {
                reason: StopReason::Stop,
                message: self.partial,
            })));
        ScriptedTurn::Events(self.steps)
    }

    /// Finalize with a tool use completion.
    #[must_use]
    pub fn finish_tool_use(mut self) -> ScriptedTurn {
        self.partial.stop_reason = StopReason::ToolUse;
        self.steps
            .push(ScriptStep::Event(Box::new(AssistantMessageEvent::Done {
                reason: StopReason::ToolUse,
                message: self.partial,
            })));
        ScriptedTurn::Events(self.steps)
    }

    /// Finalize with a mid-stream failure event.
    #[must_use]
    pub fn finish_error(mut self, error_msg: &str) -> ScriptedTurn {
        self.partial.stop_reason = StopReason::Error;
        self.partial.error_message = Some(error_msg.to_string());
        self.steps
            .push(ScriptStep::Event(Box::new(AssistantMessageEvent::Error {
                reason: StopReason::Error,
                error: self.partial,
            })));
        ScriptedTurn::Events(self.steps)
    }
}

/// Helper extension trait for inspecting and controlling [`ScriptedProvider`].
pub trait ScriptedProviderExt {
    /// Queue a thinking + text response turn.
    fn push_thinking_turn(&self, model: &Model, thinking: &str, text: &str);

    /// Assert that the provider has received exactly `expected` number of calls.
    fn assert_call_count(&self, expected: usize);

    /// Extract the text of the last user message passed to the provider across any call.
    fn last_user_message_text(&self) -> Option<String>;

    /// Assert that the last user message contains the given substring.
    fn assert_last_user_contains(&self, substring: &str);
}

impl ScriptedProviderExt for ScriptedProvider {
    fn push_thinking_turn(&self, model: &Model, thinking: &str, text: &str) {
        let turn = ScriptedTurnBuilder::new(model.clone())
            .thinking(thinking)
            .text(text)
            .finish_stop();
        self.push_turn(turn);
    }

    fn assert_call_count(&self, expected: usize) {
        let count = self.calls().len();
        assert_eq!(
            count, expected,
            "expected {expected} LLM call(s), but received {count}"
        );
    }

    fn last_user_message_text(&self) -> Option<String> {
        let calls = self.calls();
        let last_call = calls.last()?;
        for msg in last_call.messages.iter().rev() {
            if let Message::User(user_msg) = msg {
                match &user_msg.content {
                    resec_agent::types::UserContent::Text(text) => return Some(text.clone()),
                    resec_agent::types::UserContent::Parts(parts) => {
                        let texts: Vec<_> = parts
                            .iter()
                            .filter_map(|part| match part {
                                resec_agent::types::UserPart::Text(t) => Some(t.text.clone()),
                                resec_agent::types::UserPart::Image(_) => None,
                            })
                            .collect();
                        return Some(texts.join(" "));
                    }
                }
            }
        }
        None
    }

    fn assert_last_user_contains(&self, substring: &str) {
        let text = self
            .last_user_message_text()
            .unwrap_or_else(|| panic!("expected a user message in calls, but none was found"));
        assert!(
            text.contains(substring),
            "expected last user message to contain {substring:?}, but got: {text:?}"
        );
    }
}

/// Create an `Arc<ScriptedProvider>` for convenience in test harnesses.
#[must_use]
pub fn create_test_scripted_provider(model: Model) -> Arc<ScriptedProvider> {
    Arc::new(ScriptedProvider::new(model))
}
