//! Faux provider harness and scripted responses for ReSec AI.
// Testkit faux harness, MIT OR Apache-2.0.

use std::path::Path;

use resec_types::ai::{AssistantMessage, ModelCost, ModelInput};
use serde_json::Value;

pub use resec_ai::faux::script::{
    parse_faux_script, register_faux_provider_from_script, FauxScript,
};
pub use resec_ai::faux::{
    faux_assistant_message, faux_assistant_text_message, faux_image, faux_text, faux_thinking,
    faux_tool_call, register_faux_provider, FauxAssistantMessageOptions, FauxModelDefinition,
    FauxProviderRegistration, FauxResponseStep, RegisterFauxProviderOptions,
};

/// Builder for constructing [`FauxModelDefinition`].
#[derive(Debug, Clone, Default)]
pub struct FauxModelBuilder {
    id: String,
    name: Option<String>,
    reasoning: Option<bool>,
    input: Option<Vec<ModelInput>>,
    cost: Option<ModelCost>,
    context_window: Option<u64>,
    max_tokens: Option<u64>,
}

impl FauxModelBuilder {
    /// Create a new model definition builder with the specified ID.
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            name: None,
            reasoning: None,
            input: Some(vec![ModelInput::Text, ModelInput::Image]),
            cost: None,
            context_window: Some(128_000),
            max_tokens: Some(16_384),
        }
    }

    /// Set human-readable display name.
    #[must_use]
    pub fn name(mut self, name: impl Into<String>) -> Self {
        self.name = Some(name.into());
        self
    }

    /// Set whether model supports reasoning / thinking.
    #[must_use]
    pub fn reasoning(mut self, reasoning: bool) -> Self {
        self.reasoning = Some(reasoning);
        self
    }

    /// Set supported input modalities.
    #[must_use]
    pub fn input(mut self, input: Vec<ModelInput>) -> Self {
        self.input = Some(input);
        self
    }

    /// Set model cost rates.
    #[must_use]
    pub fn cost(mut self, cost: ModelCost) -> Self {
        self.cost = Some(cost);
        self
    }

    /// Set context window token limit.
    #[must_use]
    pub fn context_window(mut self, context_window: u64) -> Self {
        self.context_window = Some(context_window);
        self
    }

    /// Set maximum output tokens limit.
    #[must_use]
    pub fn max_tokens(mut self, max_tokens: u64) -> Self {
        self.max_tokens = Some(max_tokens);
        self
    }

    /// Build the [`FauxModelDefinition`].
    #[must_use]
    pub fn build(self) -> FauxModelDefinition {
        FauxModelDefinition {
            id: self.id,
            name: self.name,
            reasoning: self.reasoning,
            input: self.input,
            cost: self.cost,
            context_window: self.context_window,
            max_tokens: self.max_tokens,
        }
    }
}

/// Fluent queue builder for creating a sequence of [`FauxResponseStep`].
#[derive(Default)]
pub struct FauxQueueBuilder {
    steps: Vec<FauxResponseStep>,
}

impl FauxQueueBuilder {
    /// Create a new empty response queue builder.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Append a plain assistant text response.
    #[must_use]
    pub fn text(mut self, text: &str) -> Self {
        self.steps
            .push(FauxResponseStep::Message(faux_assistant_text_message(
                text,
                FauxAssistantMessageOptions::default(),
            )));
        self
    }

    /// Append an assistant response containing both thinking and final text.
    #[must_use]
    pub fn thinking_and_text(mut self, thinking: &str, text: &str) -> Self {
        let content = vec![faux_thinking(thinking), faux_text(text)];
        self.steps
            .push(FauxResponseStep::Message(faux_assistant_message(
                content,
                FauxAssistantMessageOptions::default(),
            )));
        self
    }

    /// Append an assistant response that executes a tool call.
    #[must_use]
    pub fn tool_call(mut self, name: &str, arguments: &Value) -> Self {
        let content = vec![faux_tool_call(name, arguments, None)];
        self.steps
            .push(FauxResponseStep::Message(faux_assistant_message(
                content,
                FauxAssistantMessageOptions::default(),
            )));
        self
    }

    /// Append an assistant response that executes a tool call with an explicit tool call ID.
    #[must_use]
    pub fn tool_call_with_id(mut self, id: &str, name: &str, arguments: &Value) -> Self {
        let content = vec![faux_tool_call(name, arguments, Some(id))];
        self.steps
            .push(FauxResponseStep::Message(faux_assistant_message(
                content,
                FauxAssistantMessageOptions::default(),
            )));
        self
    }

    /// Append an arbitrary assistant message.
    #[must_use]
    pub fn message(mut self, message: AssistantMessage) -> Self {
        self.steps.push(FauxResponseStep::Message(message));
        self
    }

    /// Build the response steps vector.
    #[must_use]
    pub fn build(self) -> Vec<FauxResponseStep> {
        self.steps
    }
}

/// Per-child queue structure for subagent lanes, guaranteeing sibling isolation.
#[derive(Clone)]
pub struct FauxChildQueue {
    pub child_id: String,
    pub steps: Vec<FauxResponseStep>,
    pub repeat_last: bool,
}

impl std::fmt::Debug for FauxChildQueue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FauxChildQueue")
            .field("child_id", &self.child_id)
            .field("steps_count", &self.steps.len())
            .field("repeat_last", &self.repeat_last)
            .finish()
    }
}

impl FauxChildQueue {
    /// Create a new child queue with a designated child ID.
    #[must_use]
    pub fn new(
        child_id: impl Into<String>,
        steps: Vec<FauxResponseStep>,
        repeat_last: bool,
    ) -> Self {
        Self {
            child_id: child_id.into(),
            steps,
            repeat_last,
        }
    }
}

/// Load and parse a faux script from a JSON string.
///
/// # Errors
///
/// Returns an error if the JSON is malformed or does not adhere to the faux script schema.
pub fn load_faux_script_from_str(s: &str) -> Result<FauxScript, String> {
    let value: Value =
        serde_json::from_str(s).map_err(|e| format!("invalid JSON in script: {e}"))?;
    parse_faux_script(&value)
}

/// Load and parse a faux script from a file on disk.
///
/// # Errors
///
/// Returns an error if the file cannot be read or if parsing fails.
pub fn load_faux_script_from_file(path: impl AsRef<Path>) -> Result<FauxScript, String> {
    let path = path.as_ref();
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read script file {}: {e}", path.display()))?;
    load_faux_script_from_str(&text)
}
