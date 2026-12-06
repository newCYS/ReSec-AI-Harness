//! Shared Google stream-chunk processing: the single Rust implementation of the chunk handler the
//! TS duplicates across `google.ts` and `google-vertex.ts` — text/thinking part transitions with
//! thought-signature retention, function-call tool calls, finish-reason mapping, and usage
//! accounting.

use serde_json::{Map, Value};

use crate::event_stream::{AssistantMessageEvent, AssistantMessageEventWriter};
use crate::models::calculate_cost;
use crate::providers::google_shared::{
    is_thinking_part, map_google_stop_reason, retain_thought_signature,
};
use crate::types::{
    AssistantContent, AssistantMessage, Model, StopReason, TextContent, ThinkingContent, ToolCall,
    Usage, UsageCost,
};

/// Streaming state shared by the Gemini and Vertex providers.
pub struct GoogleStreamState {
    /// Currently open block kind ("text" or "thinking").
    current_kind: Option<&'static str>,
    tool_call_counter: u64,
}

impl GoogleStreamState {
    pub fn new() -> Self {
        Self {
            current_kind: None,
            tool_call_counter: 0,
        }
    }

    fn close_current_block(
        &mut self,
        output: &AssistantMessage,
        writer: &AssistantMessageEventWriter,
    ) {
        let Some(kind) = self.current_kind.take() else {
            return;
        };
        let Some(index) = output.content.len().checked_sub(1) else {
            return;
        };
        match kind {
            "text" => writer.push(AssistantMessageEvent::TextEnd {
                content_index: index as u64,
                content: match &output.content[index] {
                    AssistantContent::Text(text) => text.text.clone(),
                    _ => String::new(),
                },
                partial: output.clone(),
            }),
            _ => writer.push(AssistantMessageEvent::ThinkingEnd {
                content_index: index as u64,
                content: match &output.content[index] {
                    AssistantContent::Thinking(thinking) => thinking.thinking.clone(),
                    _ => String::new(),
                },
                partial: output.clone(),
            }),
        }
    }

    /// Process one streamed `GenerateContentResponse` chunk.
    // Long by design: mirrors the provider's stream shape.
    #[allow(clippy::too_many_lines)]
    pub fn handle_chunk(
        &mut self,
        chunk: &Value,
        model: &Model,
        output: &mut AssistantMessage,
        writer: &AssistantMessageEventWriter,
    ) -> Result<(), String> {
        use AssistantMessageEvent;
        if output.response_id.is_none() {
            if let Some(id) = chunk.get("responseId").and_then(|value| value.as_str()) {
                output.response_id = Some(id.to_string());
            }
        }
        let candidate = chunk
            .get("candidates")
            .and_then(|value| value.as_array())
            .and_then(|candidates| candidates.first())
            .cloned();

        if let Some(candidate) = &candidate {
            if let Some(parts) = candidate
                .get("content")
                .and_then(|content| content.get("parts"))
                .and_then(|value| value.as_array())
            {
                for part in parts {
                    if let Some(text) = part.get("text").and_then(|value| value.as_str()) {
                        let is_thinking = is_thinking_part(part);
                        let matches_kind = match &self.current_kind {
                            Some(kind) => {
                                (is_thinking && *kind == "thinking")
                                    || (!is_thinking && *kind == "text")
                            }
                            None => false,
                        };
                        if !matches_kind {
                            self.close_current_block(output, writer);
                            if is_thinking {
                                output
                                    .content
                                    .push(AssistantContent::Thinking(ThinkingContent {
                                        thinking: String::new(),
                                        thinking_signature: None,
                                        redacted: None,
                                        rest: Map::default(),
                                    }));
                                self.current_kind = Some("thinking");
                                writer.push(AssistantMessageEvent::ThinkingStart {
                                    content_index: (output.content.len() - 1) as u64,
                                    partial: output.clone(),
                                });
                            } else {
                                output.content.push(AssistantContent::Text(TextContent {
                                    text: String::new(),
                                    text_signature: None,
                                    rest: Map::default(),
                                }));
                                self.current_kind = Some("text");
                                writer.push(AssistantMessageEvent::TextStart {
                                    content_index: (output.content.len() - 1) as u64,
                                    partial: output.clone(),
                                });
                            }
                        }
                        let index = output.content.len() - 1;
                        let signature = part
                            .get("thoughtSignature")
                            .and_then(|value| value.as_str());
                        if is_thinking {
                            if let Some(AssistantContent::Thinking(thinking)) =
                                output.content.get_mut(index)
                            {
                                thinking.thinking.push_str(text);
                                thinking.thinking_signature = retain_thought_signature(
                                    thinking.thinking_signature.as_deref(),
                                    signature,
                                );
                            }
                            writer.push(AssistantMessageEvent::ThinkingDelta {
                                content_index: index as u64,
                                delta: text.to_string(),
                                partial: output.clone(),
                            });
                        } else {
                            if let Some(AssistantContent::Text(text_block)) =
                                output.content.get_mut(index)
                            {
                                text_block.text.push_str(text);
                                text_block.text_signature = retain_thought_signature(
                                    text_block.text_signature.as_deref(),
                                    signature,
                                );
                            }
                            writer.push(AssistantMessageEvent::TextDelta {
                                content_index: index as u64,
                                delta: text.to_string(),
                                partial: output.clone(),
                            });
                        }
                    }

                    if part.get("functionCall").is_some() {
                        self.close_current_block(output, writer);
                        let function_call =
                            part.get("functionCall").cloned().unwrap_or(Value::Null);
                        let provided_id = function_call.get("id").and_then(|value| value.as_str());
                        let needs_new_id = match provided_id {
                            None => true,
                            Some(id) => output.content.iter().any(|block| {
                                matches!(block, AssistantContent::ToolCall(tool_call) if tool_call.id == id)
                            }),
                        };
                        let tool_call_id = if needs_new_id {
                            self.tool_call_counter += 1;
                            format!(
                                "{}_{}_{}",
                                function_call
                                    .get("name")
                                    .and_then(|value| value.as_str())
                                    .unwrap_or_default(),
                                crate::utils_inner::diagnostics::now_ms(),
                                self.tool_call_counter
                            )
                        } else {
                            provided_id.unwrap_or_default().to_string()
                        };

                        let tool_call = ToolCall {
                            id: tool_call_id,
                            name: function_call
                                .get("name")
                                .and_then(|value| value.as_str())
                                .unwrap_or_default()
                                .to_string(),
                            arguments: function_call
                                .get("args")
                                .and_then(|value| value.as_object())
                                .cloned()
                                .unwrap_or_default(),
                            thought_signature: part
                                .get("thoughtSignature")
                                .and_then(|value| value.as_str())
                                .map(std::string::ToString::to_string),
                            rest: Map::default(),
                        };

                        let arguments_json = Value::Object(tool_call.arguments.clone()).to_string();
                        output
                            .content
                            .push(AssistantContent::ToolCall(tool_call.clone()));
                        let index = (output.content.len() - 1) as u64;
                        writer.push(AssistantMessageEvent::ToolcallStart {
                            content_index: index,
                            partial: output.clone(),
                        });
                        writer.push(AssistantMessageEvent::ToolcallDelta {
                            content_index: index,
                            delta: arguments_json,
                            partial: output.clone(),
                        });
                        writer.push(AssistantMessageEvent::ToolcallEnd {
                            content_index: index,
                            tool_call,
                            partial: output.clone(),
                        });
                    }
                }
            }

            if let Some(finish_reason) = candidate
                .get("finishReason")
                .and_then(|value| value.as_str())
            {
                output.stop_reason = map_google_stop_reason(finish_reason)?;
                let has_tool_call = output
                    .content
                    .iter()
                    .any(|block| matches!(block, AssistantContent::ToolCall(_)));
                if has_tool_call {
                    output.stop_reason = StopReason::ToolUse;
                }
                if output.stop_reason == StopReason::Error {
                    output.stop_reason_raw = Some(finish_reason.to_string());
                }
            }
        }

        if let Some(usage_metadata) = chunk.get("usageMetadata") {
            let get = |field: &str| {
                usage_metadata
                    .get(field)
                    .and_then(serde_json::Value::as_u64)
                    .unwrap_or(0)
            };
            let prompt_tokens = get("promptTokenCount");
            let cached_tokens = get("cachedContentTokenCount");
            output.usage = Usage {
                input: prompt_tokens.saturating_sub(cached_tokens),
                output: get("candidatesTokenCount") + get("thoughtsTokenCount"),
                cache_read: cached_tokens,
                cache_write: 0,
                total_tokens: get("totalTokenCount"),
                cost: UsageCost::default(),
            };
            calculate_cost(model, &mut output.usage, None);
        }

        Ok(())
    }

    /// Close any remaining open block at end of stream.
    pub fn finish(&mut self, output: &AssistantMessage, writer: &AssistantMessageEventWriter) {
        self.close_current_block(output, writer);
    }
}

impl Default for GoogleStreamState {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event_stream::{create_assistant_message_event_stream, AssistantMessageEvent};
    use crate::providers::google_shared::{
        convert_messages, convert_tools, get_google_thinking_budget, map_google_stop_reason,
        map_tool_choice, GoogleBudgetThinkingLevel, GoogleThinkingLevel, API_GOOGLE_GENERATIVE_AI,
    };
    use crate::types::{
        AssistantContent, AssistantMessage, Context, ImageContent, JsNumber, Message, Model,
        ModelCost, ModelInput, StopReason, TextContent, ThinkingContent, Tool, ToolCall,
        ToolResultMessage, Usage, UserMessage, UserMessageContent, UserOrToolContent,
    };
    use crate::utils_inner::sse::SseDecoder;
    use serde_json::json;

    fn dummy_gemini_model(id: &str) -> Model {
        Model {
            id: id.to_string(),
            name: "Gemini Test Model".to_string(),
            provider: "google".to_string(),
            api: API_GOOGLE_GENERATIVE_AI.to_string(),
            base_url: String::new(),
            reasoning: true,
            thinking_level_map: None,
            input: vec![ModelInput::Text, ModelInput::Image],
            cost: ModelCost {
                input: JsNumber(0.0),
                output: JsNumber(0.0),
                cache_read: JsNumber(0.0),
                cache_write: JsNumber(0.0),
            },
            context_window: 1_000_000,
            max_tokens: 8192,
            max_tokens_explicit: false,
            featured: None,
            headers: None,
            compat: None,
        }
    }

    fn empty_assistant_message(model: &Model) -> AssistantMessage {
        AssistantMessage {
            content: Vec::new(),
            api: model.api.clone(),
            provider: model.provider.clone(),
            model: model.id.clone(),
            response_model: None,
            response_id: None,
            diagnostics: None,
            usage: Usage::default(),
            stop_reason: StopReason::Stop,
            stop_reason_raw: None,
            error_message: None,
            timestamp: 1_700_000_000,
            rest: serde_json::Map::default(),
        }
    }

    #[tokio::test]
    async fn test_gemini_text_stream_sse_decoding() {
        let sse_data = "data: {\"responseId\":\"resp-123\",\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"Hello\"}]}}]}\n\ndata: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\" world!\"}]},\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":10,\"candidatesTokenCount\":5,\"totalTokenCount\":15}}\n\n";

        let model = dummy_gemini_model("gemini-2.5-flash");
        let mut message = empty_assistant_message(&model);
        let (writer, mut reader) = create_assistant_message_event_stream();

        let mut state = GoogleStreamState::new();
        let mut decoder = SseDecoder::new();

        let events = decoder.push_text(sse_data);
        for event in events {
            if let Ok(chunk) = serde_json::from_str::<serde_json::Value>(&event.data) {
                state
                    .handle_chunk(&chunk, &model, &mut message, &writer)
                    .expect("handle chunk");
            }
        }
        state.finish(&message, &writer);
        writer.end(None);

        assert_eq!(message.response_id.as_deref(), Some("resp-123"));
        assert_eq!(message.stop_reason, StopReason::Stop);
        assert_eq!(message.usage.input, 10);
        assert_eq!(message.usage.output, 5);
        assert_eq!(message.usage.total_tokens, 15);

        assert_eq!(message.content.len(), 1);
        match &message.content[0] {
            AssistantContent::Text(text) => assert_eq!(text.text, "Hello world!"),
            other => panic!("expected text content, got {other:?}"),
        }

        let mut text_deltas = Vec::new();
        while let Some(event) = reader.next_event().await {
            if let AssistantMessageEvent::TextDelta { delta, .. } = event {
                text_deltas.push(delta);
            }
        }
        assert_eq!(text_deltas, vec!["Hello", " world!"]);
    }

    #[test]
    fn test_gemini_thinking_stream_and_signature_capture() {
        let sse_data = "data: {\"candidates\":[{\"content\":{\"parts\":[{\"thought\":true,\"text\":\"Let me think...\",\"thoughtSignature\":\"c2lnbmF0dXJlMQ==\"}]}}]}\n\ndata: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"Here is the answer.\"}]},\"finishReason\":\"STOP\"}]}\n\n";

        let model = dummy_gemini_model("gemini-2.5-pro");
        let mut message = empty_assistant_message(&model);
        let (writer, _reader) = create_assistant_message_event_stream();

        let mut state = GoogleStreamState::new();
        let mut decoder = SseDecoder::new();

        let events = decoder.push_text(sse_data);
        for event in events {
            if let Ok(chunk) = serde_json::from_str::<serde_json::Value>(&event.data) {
                state
                    .handle_chunk(&chunk, &model, &mut message, &writer)
                    .expect("handle chunk");
            }
        }
        state.finish(&message, &writer);

        assert_eq!(message.content.len(), 2);
        match &message.content[0] {
            AssistantContent::Thinking(thinking) => {
                assert_eq!(thinking.thinking, "Let me think...");
                assert_eq!(
                    thinking.thinking_signature.as_deref(),
                    Some("c2lnbmF0dXJlMQ==")
                );
            }
            other => panic!("expected thinking block, got {other:?}"),
        }
        match &message.content[1] {
            AssistantContent::Text(text) => {
                assert_eq!(text.text, "Here is the answer.");
            }
            other => panic!("expected text block, got {other:?}"),
        }
    }

    #[test]
    fn test_gemini_parallel_function_calls() {
        let sse_data = "data: {\"candidates\":[{\"content\":{\"parts\":[{\"functionCall\":{\"name\":\"read_file\",\"args\":{\"path\":\"src/main.rs\"}}},{\"functionCall\":{\"name\":\"list_dir\",\"args\":{\"path\":\"src\"}}}]},\"finishReason\":\"STOP\"}]}\n\n";

        let model = dummy_gemini_model("gemini-2.5-flash");
        let mut message = empty_assistant_message(&model);
        let (writer, _reader) = create_assistant_message_event_stream();

        let mut state = GoogleStreamState::new();
        let mut decoder = SseDecoder::new();

        let events = decoder.push_text(sse_data);
        for event in events {
            if let Ok(chunk) = serde_json::from_str::<serde_json::Value>(&event.data) {
                state
                    .handle_chunk(&chunk, &model, &mut message, &writer)
                    .expect("handle chunk");
            }
        }
        state.finish(&message, &writer);

        assert_eq!(message.stop_reason, StopReason::ToolUse);
        assert_eq!(message.content.len(), 2);

        match (&message.content[0], &message.content[1]) {
            (AssistantContent::ToolCall(tc1), AssistantContent::ToolCall(tc2)) => {
                assert_eq!(tc1.name, "read_file");
                assert_eq!(
                    tc1.arguments.get("path").and_then(|v| v.as_str()),
                    Some("src/main.rs")
                );
                assert_eq!(tc2.name, "list_dir");
                assert_eq!(
                    tc2.arguments.get("path").and_then(|v| v.as_str()),
                    Some("src")
                );
                assert_ne!(tc1.id, tc2.id);
                assert!(tc1.id.starts_with("read_file_"));
                assert!(tc2.id.starts_with("list_dir_"));
            }
            other => panic!("expected two ToolCall blocks, got {other:?}"),
        }
    }

    #[test]
    fn test_gemini_thought_signature_multi_turn_replay() {
        let model = dummy_gemini_model("gemini-2.5-pro");

        let user_msg = Message::User(UserMessage {
            content: UserMessageContent::Text("Calculate 42 * 2".to_string()),
            timestamp: 1_700_000_000,
            rest: serde_json::Map::default(),
        });

        let mut tool_args = serde_json::Map::new();
        tool_args.insert("expression".to_string(), json!("42 * 2"));

        let assistant_msg = Message::Assistant(AssistantMessage {
            content: vec![
                AssistantContent::Thinking(ThinkingContent {
                    thinking: "I need to calculate this.".to_string(),
                    thinking_signature: Some("dGhpbmtzaWcx".to_string()),
                    redacted: None,
                    rest: serde_json::Map::default(),
                }),
                AssistantContent::ToolCall(ToolCall {
                    id: "calc_123".to_string(),
                    name: "calculator".to_string(),
                    arguments: tool_args,
                    thought_signature: Some("dG9vbHNpZzE=".to_string()),
                    rest: serde_json::Map::default(),
                }),
            ],
            api: model.api.clone(),
            provider: model.provider.clone(),
            model: model.id.clone(),
            response_model: None,
            response_id: Some("resp-turn1".to_string()),
            diagnostics: None,
            usage: Usage::default(),
            stop_reason: StopReason::ToolUse,
            stop_reason_raw: None,
            error_message: None,
            timestamp: 1_700_000_001,
            rest: serde_json::Map::default(),
        });

        let tool_res = Message::ToolResult(ToolResultMessage {
            tool_call_id: "calc_123".to_string(),
            tool_name: "calculator".to_string(),
            content: vec![UserOrToolContent::Text(TextContent {
                text: "84".to_string(),
                text_signature: None,
                rest: serde_json::Map::default(),
            })],
            details: None,
            is_error: false,
            timestamp: 1_700_000_002,
            rest: serde_json::Map::default(),
        });

        let context = Context {
            system_prompt: Some("You are a helpful calculator.".to_string()),
            messages: vec![user_msg, assistant_msg, tool_res],
            tools: None,
        };

        // 1. Same model replay: signatures preserved
        let converted = convert_messages(&model, &context);
        assert_eq!(converted.len(), 3);

        let model_turn = &converted[1];
        assert_eq!(model_turn["role"], "model");
        let parts = model_turn["parts"].as_array().expect("parts array");
        assert_eq!(parts.len(), 2);

        assert_eq!(parts[0]["thought"], true);
        assert_eq!(parts[0]["text"], "I need to calculate this.");
        assert_eq!(parts[0]["thoughtSignature"], "dGhpbmtzaWcx");

        assert_eq!(parts[1]["functionCall"]["name"], "calculator");
        assert_eq!(parts[1]["thoughtSignature"], "dG9vbHNpZzE=");

        // 2. Different model replay: signatures dropped and thinking converted to plain text
        let other_model = dummy_gemini_model("gemini-1.5-flash");
        let converted_other = convert_messages(&other_model, &context);
        let other_parts = converted_other[1]["parts"].as_array().expect("parts array");

        assert!(other_parts[0].get("thought").is_none());
        assert!(other_parts[0].get("thoughtSignature").is_none());
        assert_eq!(other_parts[0]["text"], "I need to calculate this.");

        assert!(other_parts[1].get("thoughtSignature").is_none());
        assert_eq!(other_parts[1]["functionCall"]["name"], "calculator");
    }

    #[test]
    fn test_gemini_inline_image_conversion() {
        let model = dummy_gemini_model("gemini-2.5-flash");

        let user_msg = Message::User(UserMessage {
            content: UserMessageContent::Blocks(vec![
                UserOrToolContent::Text(TextContent {
                    text: "Look at this diagram:".to_string(),
                    text_signature: None,
                    rest: serde_json::Map::default(),
                }),
                UserOrToolContent::Image(ImageContent {
                    data: "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==".to_string(),
                    mime_type: "image/png".to_string(),
                    rest: serde_json::Map::default(),
                }),
            ]),
            timestamp: 1_700_000_000,
            rest: serde_json::Map::default(),
        });

        let context = Context {
            system_prompt: None,
            messages: vec![user_msg],
            tools: None,
        };

        let converted = convert_messages(&model, &context);
        assert_eq!(converted.len(), 1);
        let parts = converted[0]["parts"].as_array().expect("parts array");
        assert_eq!(parts.len(), 2);

        assert_eq!(parts[0]["text"], "Look at this diagram:");
        assert_eq!(parts[1]["inlineData"]["mimeType"], "image/png");
        assert!(parts[1]["inlineData"]["data"]
            .as_str()
            .is_some_and(|d| d.starts_with("iVBORw0KGgo")));
    }

    #[test]
    fn test_gemini_2_tool_result_images_preserved_in_followup_user_turn() {
        let model = dummy_gemini_model("gemini-2.5-flash");
        let assistant_msg = Message::Assistant(AssistantMessage {
            content: vec![
                AssistantContent::ToolCall(ToolCall {
                    id: "shot_1".to_string(),
                    name: "screenshot".to_string(),
                    arguments: serde_json::Map::default(),
                    thought_signature: None,
                    rest: serde_json::Map::default(),
                }),
                AssistantContent::ToolCall(ToolCall {
                    id: "shot_2".to_string(),
                    name: "screenshot".to_string(),
                    arguments: serde_json::Map::default(),
                    thought_signature: None,
                    rest: serde_json::Map::default(),
                }),
            ],
            api: model.api.clone(),
            provider: model.provider.clone(),
            model: model.id.clone(),
            response_model: None,
            response_id: None,
            diagnostics: None,
            usage: Usage::default(),
            stop_reason: StopReason::ToolUse,
            stop_reason_raw: None,
            error_message: None,
            timestamp: 1_700_000_000,
            rest: serde_json::Map::default(),
        });
        let img = |b64: &str| {
            UserOrToolContent::Image(ImageContent {
                data: b64.to_string(),
                mime_type: "image/png".to_string(),
                rest: serde_json::Map::default(),
            })
        };
        let tool_1 = Message::ToolResult(ToolResultMessage {
            tool_call_id: "shot_1".to_string(),
            tool_name: "screenshot".to_string(),
            content: vec![img("AAAA")],
            details: None,
            is_error: false,
            timestamp: 1_700_000_001,
            rest: serde_json::Map::default(),
        });
        let tool_2 = Message::ToolResult(ToolResultMessage {
            tool_call_id: "shot_2".to_string(),
            tool_name: "screenshot".to_string(),
            content: vec![img("BBBB")],
            details: None,
            is_error: false,
            timestamp: 1_700_000_002,
            rest: serde_json::Map::default(),
        });
        let context = Context {
            system_prompt: None,
            messages: vec![assistant_msg, tool_1, tool_2],
            tools: None,
        };

        let converted = convert_messages(&model, &context);
        let inline_datas: Vec<&str> = converted
            .iter()
            .flat_map(|turn| turn["parts"].as_array().into_iter().flatten())
            .filter_map(|part| part.pointer("/inlineData/data").and_then(Value::as_str))
            .collect();
        assert_eq!(inline_datas, vec!["AAAA", "BBBB"]);
    }

    #[test]
    fn test_gemini_tool_declarations_and_config() {
        let tools = vec![Tool {
            name: "get_weather".to_string(),
            description: "Get weather for a given location".to_string(),
            parameters: json!({
                "type": "object",
                "properties": {
                    "location": { "type": "string" }
                },
                "required": ["location"]
            }),
        }];

        let converted_schema = convert_tools(&tools, false).expect("converted tools");
        assert_eq!(converted_schema.len(), 1);
        let fn_decl = &converted_schema[0]["functionDeclarations"][0];
        assert_eq!(fn_decl["name"], "get_weather");
        assert_eq!(fn_decl["description"], "Get weather for a given location");
        assert!(fn_decl.get("parametersJsonSchema").is_some());
        assert!(fn_decl.get("parameters").is_none());

        let converted_openapi = convert_tools(&tools, true).expect("converted tools");
        let fn_decl_oa = &converted_openapi[0]["functionDeclarations"][0];
        assert!(fn_decl_oa.get("parameters").is_some());
        assert!(fn_decl_oa.get("parametersJsonSchema").is_none());

        assert_eq!(map_tool_choice("auto"), "AUTO");
        assert_eq!(map_tool_choice("none"), "NONE");
        assert_eq!(map_tool_choice("any"), "ANY");
    }

    #[test]
    fn test_gemini_thinking_budgets_and_levels() {
        assert_eq!(
            get_google_thinking_budget("gemini-2.5-pro", GoogleBudgetThinkingLevel::Minimal, None),
            128
        );
        assert_eq!(
            get_google_thinking_budget("gemini-2.5-pro", GoogleBudgetThinkingLevel::Low, None),
            2048
        );
        assert_eq!(
            get_google_thinking_budget("gemini-2.5-pro", GoogleBudgetThinkingLevel::Medium, None),
            8192
        );
        assert_eq!(
            get_google_thinking_budget("gemini-2.5-pro", GoogleBudgetThinkingLevel::High, None),
            32768
        );

        assert_eq!(
            get_google_thinking_budget(
                "gemini-2.5-flash",
                GoogleBudgetThinkingLevel::Minimal,
                None
            ),
            128
        );
        assert_eq!(
            get_google_thinking_budget(
                "gemini-2.5-flash-lite",
                GoogleBudgetThinkingLevel::Minimal,
                None
            ),
            512
        );

        let custom = crate::types::ThinkingBudgets {
            minimal: Some(256),
            low: Some(1024),
            medium: Some(4096),
            high: Some(16384),
        };
        assert_eq!(
            get_google_thinking_budget(
                "gemini-2.5-pro",
                GoogleBudgetThinkingLevel::Minimal,
                Some(&custom)
            ),
            256
        );
        assert_eq!(
            get_google_thinking_budget(
                "gemini-2.5-pro",
                GoogleBudgetThinkingLevel::High,
                Some(&custom)
            ),
            16384
        );

        assert_eq!(GoogleThinkingLevel::Minimal.as_str(), "MINIMAL");
        assert_eq!(GoogleThinkingLevel::Low.as_str(), "LOW");
        assert_eq!(GoogleThinkingLevel::Medium.as_str(), "MEDIUM");
        assert_eq!(GoogleThinkingLevel::High.as_str(), "HIGH");
        assert_eq!(
            GoogleThinkingLevel::ThinkingLevelUnspecified.as_str(),
            "THINKING_LEVEL_UNSPECIFIED"
        );
    }

    #[test]
    fn test_gemini_stop_reason_mapping() {
        assert_eq!(map_google_stop_reason("STOP").unwrap(), StopReason::Stop);
        assert_eq!(
            map_google_stop_reason("MAX_TOKENS").unwrap(),
            StopReason::Length
        );
        assert_eq!(map_google_stop_reason("SAFETY").unwrap(), StopReason::Error);
        assert_eq!(
            map_google_stop_reason("RECITATION").unwrap(),
            StopReason::Error
        );
        assert_eq!(
            map_google_stop_reason("BLOCKLIST").unwrap(),
            StopReason::Error
        );
    }
}
