//! Model, message, and conversation fixture builders for testing.

use resec_ai::types::zero_model_cost;
use resec_types::ai::{
    AssistantContentBlock, AssistantMessage, Message, Model, ModelInput, StopReason, TextContent,
    ThinkingContent, ToolCall, ToolResultMessage, Usage, UserContent, UserContentBlock,
    UserMessage,
};
use serde_json::{Map, Value};

/// Build a mock [`Model`] for the given provider and model ID.
#[must_use]
pub fn mock_model(provider: &str, id: &str) -> Model {
    let api = match provider {
        "google" => "google-generative-ai",
        "anthropic" => "anthropic-messages",
        "vertex" => "google-vertex",
        _ => "openai-completions",
    };
    Model {
        id: id.to_string(),
        name: format!("{provider}/{id}"),
        api: api.to_string(),
        provider: provider.to_string(),
        base_url: "http://localhost:0".to_string(),
        reasoning: false,
        thinking_level_map: None,
        input: vec![ModelInput::Text, ModelInput::Image],
        cost: zero_model_cost(),
        context_window: 128_000,
        max_tokens: 16_384,
        max_tokens_explicit: false,
        featured: None,
        headers: None,
        compat: None,
    }
}

/// Build a mock Gemini model.
#[must_use]
pub fn mock_gemini(id: &str) -> Model {
    mock_model("google", id)
}

/// Build a mock Anthropic model.
#[must_use]
pub fn mock_anthropic(id: &str) -> Model {
    mock_model("anthropic", id)
}

/// Build a mock `OpenAI` model.
#[must_use]
pub fn mock_openai(id: &str) -> Model {
    mock_model("openai", id)
}

/// Build a mock reasoning-capable model.
#[must_use]
pub fn mock_reasoning_model(provider: &str, id: &str) -> Model {
    let mut model = mock_model(provider, id);
    model.reasoning = true;
    model
}

/// Build a mock [`resec_agent::types::Model`] for the agent loop.
#[must_use]
pub fn mock_agent_model(provider: &str, id: &str) -> resec_agent::types::Model {
    resec_agent::types::Model {
        id: id.to_string(),
        name: format!("{provider}/{id}"),
        api: match provider {
            "google" => "google-generative-ai".to_string(),
            "anthropic" => "anthropic-messages".to_string(),
            _ => "openai-completions".to_string(),
        },
        provider: provider.to_string(),
        base_url: "http://localhost:0".to_string(),
        reasoning: false,
        cost: resec_agent::types::UsageCost::default(),
        context_window: 128_000,
        max_tokens: 16_384,
        max_tokens_explicit: false,
    }
}

/// Build a mock user [`Message`] from plain text.
#[must_use]
pub fn mock_user_message(text: &str) -> Message {
    Message::User(UserMessage {
        content: UserContent::Text(text.to_string()),
        timestamp: 0,
        rest: Map::default(),
    })
}

/// Build a mock assistant [`Message`] from plain text.
#[must_use]
pub fn mock_assistant_message(text: &str) -> Message {
    Message::Assistant(AssistantMessage {
        content: vec![AssistantContentBlock::Text(TextContent {
            text: text.to_string(),
            text_signature: None,
            rest: Map::default(),
        })],
        api: "faux".to_string(),
        provider: "faux".to_string(),
        model: "faux-1".to_string(),
        response_model: None,
        response_id: None,
        diagnostics: None,
        usage: Usage::default(),
        stop_reason: StopReason::Stop,
        stop_reason_raw: None,
        error_message: None,
        timestamp: 0,
        rest: Map::default(),
    })
}

/// Build a mock assistant [`Message`] with thinking and final text.
#[must_use]
pub fn mock_thinking_message(thinking: &str, text: &str) -> Message {
    Message::Assistant(AssistantMessage {
        content: vec![
            AssistantContentBlock::Thinking(ThinkingContent {
                thinking: thinking.to_string(),
                thinking_signature: None,
                redacted: None,
                rest: Map::default(),
            }),
            AssistantContentBlock::Text(TextContent {
                text: text.to_string(),
                text_signature: None,
                rest: Map::default(),
            }),
        ],
        api: "faux".to_string(),
        provider: "faux".to_string(),
        model: "faux-1".to_string(),
        response_model: None,
        response_id: None,
        diagnostics: None,
        usage: Usage::default(),
        stop_reason: StopReason::Stop,
        stop_reason_raw: None,
        error_message: None,
        timestamp: 0,
        rest: Map::default(),
    })
}

/// Build a mock assistant [`Message`] requesting a tool call.
#[must_use]
pub fn mock_tool_call_message(id: &str, name: &str, arguments: &Value) -> Message {
    Message::Assistant(AssistantMessage {
        content: vec![AssistantContentBlock::ToolCall(ToolCall {
            id: id.to_string(),
            name: name.to_string(),
            arguments: arguments.as_object().cloned().unwrap_or_default(),
            thought_signature: None,
            rest: Map::default(),
        })],
        api: "faux".to_string(),
        provider: "faux".to_string(),
        model: "faux-1".to_string(),
        response_model: None,
        response_id: None,
        diagnostics: None,
        usage: Usage::default(),
        stop_reason: StopReason::ToolUse,
        stop_reason_raw: None,
        error_message: None,
        timestamp: 0,
        rest: Map::default(),
    })
}

/// Build a mock tool result [`Message`].
#[must_use]
pub fn mock_tool_result_message(
    tool_call_id: &str,
    tool_name: &str,
    text_result: &str,
    is_error: bool,
) -> Message {
    Message::ToolResult(ToolResultMessage {
        tool_call_id: tool_call_id.to_string(),
        tool_name: tool_name.to_string(),
        content: vec![UserContentBlock::Text(TextContent {
            text: text_result.to_string(),
            text_signature: None,
            rest: Map::default(),
        })],
        details: None,
        is_error,
        timestamp: 0,
        rest: Map::default(),
    })
}
