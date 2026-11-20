use resec_agent::stream::{LlmContext, StreamRequestOptions};
use resec_agent::types::{Message, StopReason, UserContent, UserMessage};
use resec_testkit::{
    create_test_scripted_provider, load_faux_script_from_str, mock_agent_model, mock_anthropic,
    mock_gemini, mock_openai, mock_reasoning_model, mock_tool_call_message, mock_user_message,
    register_faux_provider, register_faux_provider_from_script, FauxModelBuilder, FauxQueueBuilder,
    PacingChunker, RegisterFauxProviderOptions, ScriptedProviderExt, ScriptedTurnBuilder,
    StreamCollector,
};
use serde_json::json;

#[tokio::test]
async fn test_faux_model_builder_and_queue() {
    let model_def = FauxModelBuilder::new("test-model")
        .name("Test Model")
        .reasoning(true)
        .context_window(64_000)
        .max_tokens(8_192)
        .build();

    assert_eq!(model_def.id, "test-model");
    assert_eq!(model_def.name.as_deref(), Some("Test Model"));
    assert_eq!(model_def.reasoning, Some(true));
    assert_eq!(model_def.context_window, Some(64_000));
    assert_eq!(model_def.max_tokens, Some(8_192));

    let queue = FauxQueueBuilder::new()
        .text("hello world")
        .thinking_and_text("thinking hard", "answer")
        .tool_call("bash", &json!({"command": "ls"}))
        .tool_call_with_id("call-42", "read_file", &json!({"path": "Cargo.toml"}))
        .build();

    assert_eq!(queue.len(), 4);

    let reg = register_faux_provider(RegisterFauxProviderOptions {
        api: Some("faux-smoke".to_string()),
        provider: Some("faux-smoke-provider".to_string()),
        models: Some(vec![model_def]),
        ..Default::default()
    });

    reg.set_responses(queue);
    assert_eq!(reg.get_model().id, "test-model");
}

#[test]
fn test_parse_and_register_script() {
    let script_json = r#"{
        "modelId": "custom-faux-model",
        "modelName": "Custom Faux Model",
        "reasoning": true,
        "tokensPerSecond": 100.0,
        "repeatLastResponse": true,
        "responses": [
            "first plain response",
            {
                "content": [
                    { "type": "thinking", "thinking": "evaluating query" },
                    { "type": "text", "text": "result after thought" }
                ],
                "stopReason": "stop"
            },
            {
                "content": [
                    { "type": "toolCall", "name": "fetch", "arguments": { "url": "https://example.com" } }
                ],
                "stopReason": "toolUse"
            }
        ]
    }"#;

    let parsed = load_faux_script_from_str(script_json).expect("valid script");
    assert_eq!(parsed.model.id, "custom-faux-model");
    assert_eq!(parsed.tokens_per_second, Some(100.0));
    assert!(parsed.repeat_last_response);
    assert_eq!(parsed.responses.len(), 3);

    let reg = register_faux_provider_from_script(&parsed);
    assert_eq!(reg.get_model().id, "custom-faux-model");
}

#[tokio::test]
async fn test_scripted_provider_turn_builder_and_collector() {
    let model = mock_agent_model("google", "gemini-2.5-pro");
    let provider = create_test_scripted_provider(model.clone());

    // 1. Thinking + text turn
    let turn1 = ScriptedTurnBuilder::new(model.clone())
        .thinking("step 1: analyze requirement")
        .sleep_ms(1)
        .text("step 2: here is the implementation")
        .finish_stop();
    provider.push_turn(turn1);

    // 2. Tool call turn
    let turn2 = ScriptedTurnBuilder::new(model.clone())
        .tool_call(
            "call-1",
            "write_file",
            json!({"path": "foo.rs", "content": "fn main() {}"}),
        )
        .finish_tool_use();
    provider.push_turn(turn2);

    let stream_fn = provider.stream_fn();

    // Invoke turn 1
    let context1 = LlmContext {
        messages: vec![Message::User(UserMessage {
            content: UserContent::Text("run step 1".to_string()),
            timestamp: 0,
        })],
        tools: vec![],
        system_prompt: None,
    };

    let stream1 = stream_fn(model.clone(), context1, StreamRequestOptions::default())
        .await
        .expect("stream 1 start");
    let collector1 = StreamCollector::from_model_stream(stream1)
        .await
        .expect("stream 1 collect");

    assert_eq!(collector1.thinking(), "step 1: analyze requirement");
    assert_eq!(collector1.text(), "step 2: here is the implementation");
    assert_eq!(collector1.stop_reason(), Some(StopReason::Stop));

    // Invoke turn 2
    let context2 = LlmContext {
        messages: vec![Message::User(UserMessage {
            content: UserContent::Text("run step 2 with tool".to_string()),
            timestamp: 0,
        })],
        tools: vec![],
        system_prompt: None,
    };

    let stream2 = stream_fn(model, context2, StreamRequestOptions::default())
        .await
        .expect("stream 2 start");
    let collector2 = StreamCollector::from_model_stream(stream2)
        .await
        .expect("stream 2 collect");

    assert_eq!(collector2.tool_calls().len(), 1);
    assert_eq!(collector2.tool_calls()[0].name, "write_file");
    assert_eq!(
        collector2.stop_reason(),
        Some(resec_agent::types::StopReason::ToolUse)
    );

    // Verify extensions and assertions
    provider.assert_call_count(2);
    provider.assert_last_user_contains("step 2 with tool");
}

#[test]
fn test_pacing_chunker() {
    let text = "Hello brave new world";
    let char_chunks = PacingChunker::chunk_by_chars(text, 5);
    assert_eq!(char_chunks.concat(), text);
    assert!(char_chunks.len() >= 4);

    let word_chunks = PacingChunker::chunk_by_words(text);
    assert_eq!(word_chunks.concat(), text);
    assert_eq!(word_chunks.len(), 4);
}

#[test]
fn test_mock_fixtures() {
    let gemini = mock_gemini("gemini-2.5-flash");
    assert_eq!(gemini.provider, "google");
    assert_eq!(gemini.id, "gemini-2.5-flash");

    let anthropic = mock_anthropic("claude-sonnet-4");
    assert_eq!(anthropic.provider, "anthropic");

    let openai = mock_openai("gpt-4.5");
    assert_eq!(openai.provider, "openai");

    let reasoning = mock_reasoning_model("deepseek", "deepseek-r1");
    assert!(reasoning.reasoning);

    let user_msg = mock_user_message("test user prompt");
    let tool_msg = mock_tool_call_message("call-1", "echo", &json!({"msg": "hi"}));

    // Check round-trip serialization
    let user_json = serde_json::to_string(&user_msg).expect("serialize user");
    assert!(user_json.contains("test user prompt"));

    let tool_json = serde_json::to_string(&tool_msg).expect("serialize tool");
    assert!(tool_json.contains("call-1"));
    assert!(tool_json.contains("echo"));
}

#[test]
fn test_load_faux_script_from_file_round_trip() {
    let tmp = tempfile::NamedTempFile::new().expect("temp file");
    let script_content = r#"{
        "modelId": "file-model",
        "responses": [
            "response 1",
            "response 2"
        ]
    }"#;
    std::fs::write(tmp.path(), script_content).expect("write temp script");

    let loaded = resec_testkit::load_faux_script_from_file(tmp.path()).expect("load script");
    assert_eq!(loaded.model.id, "file-model");
    assert_eq!(loaded.responses.len(), 2);
}

#[tokio::test]
async fn test_scripted_error_turn() {
    let model = mock_agent_model("openai", "gpt-4o");
    let provider = create_test_scripted_provider(model.clone());

    let turn = ScriptedTurnBuilder::new(model.clone())
        .text("starting work...")
        .finish_error("upstream rate limit exhausted");
    provider.push_turn(turn);

    let stream_fn = provider.stream_fn();
    let context = LlmContext {
        messages: vec![Message::User(UserMessage {
            content: UserContent::Text("trigger error".to_string()),
            timestamp: 0,
        })],
        tools: vec![],
        system_prompt: None,
    };

    let stream = stream_fn(model, context, StreamRequestOptions::default())
        .await
        .expect("start stream");
    let collector = StreamCollector::from_model_stream(stream)
        .await
        .expect("collect stream");

    assert_eq!(collector.stop_reason(), Some(StopReason::Error));
    assert!(collector.text().contains("starting work..."));
}

#[test]
fn test_child_queue_debug() {
    let queue = FauxQueueBuilder::new().text("child reply").build();
    let child = resec_testkit::FauxChildQueue::new("subagent-alpha", queue, false);
    let debug_str = format!("{child:?}");
    assert!(debug_str.contains("subagent-alpha"));
    assert!(debug_str.contains("steps_count: 1"));
}
