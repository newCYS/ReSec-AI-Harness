//! Per-provider scripted wire tests for Phase P01 Unit U06:
//! - `OpenAI` Completions (`OpenAI`, `OpenRouter` preset, Ollama preset, LM Studio preset, `vLLM` preset, Generic `OpenAI`)
//! - `OpenAI` Responses
//! - Anthropic Messages
//! - Mistral Conversations
//!
//! Each test spins up a mock TCP listener on `127.0.0.1:0`, captures the HTTP request head/body,
//! sends scripted SSE responses, and verifies the end-to-end streaming event decoding.

use std::net::SocketAddr;

use resec_ai::presets::find_preset;
use resec_ai::stream;
use resec_ai::types::{
    zero_model_cost, AssistantMessageEvent, Context, Message, Model, ModelInput, StopReason,
    StreamOptions, UserMessage, UserMessageContent,
};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Server harness capturing the raw HTTP request and streaming back scripted SSE chunks.
async fn serve_scripted_sse(
    sse_body: String,
) -> (SocketAddr, tokio::sync::oneshot::Receiver<(String, String)>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel::<(String, String)>();

    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buffer = [0u8; 8192];
        let mut raw_request = Vec::new();

        loop {
            let n = socket.read(&mut buffer).await.unwrap();
            if n == 0 {
                break;
            }
            raw_request.extend_from_slice(&buffer[..n]);
            let text = String::from_utf8_lossy(&raw_request);
            if text.contains("\r\n\r\n") {
                // If there is Content-Length, ensure full body is read
                if let Some(cl_line) = text
                    .lines()
                    .find(|l| l.to_ascii_lowercase().starts_with("content-length:"))
                {
                    let parts: Vec<&str> = cl_line.split(':').collect();
                    if let Some(cl_str) = parts.get(1) {
                        if let Ok(cl) = cl_str.trim().parse::<usize>() {
                            let head_len = text.find("\r\n\r\n").unwrap() + 4;
                            if raw_request.len() >= head_len + cl {
                                break;
                            }
                            continue;
                        }
                    }
                }
                break;
            }
        }

        let full_text = String::from_utf8_lossy(&raw_request).to_string();
        let (head, body) = match full_text.split_once("\r\n\r\n") {
            Some((h, b)) => (h.to_string(), b.to_string()),
            None => (full_text.clone(), String::new()),
        };

        let _ = tx.send((head, body));

        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{sse_body}",
            sse_body.len()
        );
        let _ = socket.write_all(response.as_bytes()).await;
        let _ = socket.flush().await;
    });

    (addr, rx)
}

fn make_user_context(prompt: &str) -> Context {
    Context {
        system_prompt: Some("You are a helpful test assistant.".to_string()),
        messages: vec![Message::User(UserMessage {
            content: UserMessageContent::Text(prompt.to_string()),
            timestamp: 0,
            rest: serde_json::Map::new(),
        })],
        tools: None,
    }
}

// ---------------------------------------------------------------------------
// 1. OpenAI Completions & Presets Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_openai_completions_scripted_wire() {
    let sse_chunks = [
        "data: {\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"gpt-4o\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"Hello\"},\"finish_reason\":null}]}\n\n",
        "data: {\"id\":\"chatcmpl-1\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"gpt-4o\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\" world!\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":5,\"total_tokens\":15}}\n\n",
        "data: [DONE]\n\n",
    ].concat();

    let (addr, request_rx) = serve_scripted_sse(sse_chunks).await;

    let model = Model {
        id: "gpt-4o".into(),
        name: "GPT-4o".into(),
        api: "openai-completions".into(),
        provider: "openai".into(),
        base_url: format!("http://{addr}/v1"),
        reasoning: false,
        thinking_level_map: None,
        input: vec![ModelInput::Text],
        cost: zero_model_cost(),
        context_window: 128_000,
        max_tokens: 4096,
        max_tokens_explicit: false,
        featured: None,
        headers: None,
        compat: None,
    };

    let context = make_user_context("Hi");
    let options = StreamOptions {
        api_key: Some("sk-test-key-openai".into()),
        ..Default::default()
    };

    let mut stream_reader = stream(&model, &context, Some(options)).unwrap();
    let mut text_acc = String::new();

    while let Some(event) = stream_reader.next_event().await {
        match event {
            AssistantMessageEvent::TextDelta { delta, .. } => text_acc.push_str(&delta),
            AssistantMessageEvent::Done { message, .. } => {
                assert_eq!(message.stop_reason, StopReason::Stop);
                assert_eq!(message.usage.input, 10);
                assert_eq!(message.usage.output, 5);
                assert_eq!(message.usage.total_tokens, 15);
                break;
            }
            AssistantMessageEvent::Error { error, .. } => {
                panic!("Unexpected error event: {:?}", error.error_message);
            }
            _ => {}
        }
    }

    assert_eq!(text_acc, "Hello world!");

    let (head, body) = request_rx.await.unwrap();
    assert!(head.contains("POST /v1/chat/completions HTTP/1.1"));
    assert!(head.contains("authorization: Bearer sk-test-key-openai"));

    let body_json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(body_json["model"], "gpt-4o");
    assert_eq!(body_json["stream"], true);
}

#[tokio::test]
async fn test_preset_openrouter_scripted_wire() {
    let preset = find_preset("openrouter").expect("openrouter preset must exist");
    assert_eq!(preset.id, "openrouter");
    assert_eq!(preset.default_base_url, "https://openrouter.ai/api/v1");
    assert_eq!(preset.env_var.as_deref(), Some("OPENROUTER_API_KEY"));

    let sse_chunks = [
        "data: {\"id\":\"gen-1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Routing through OpenRouter\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":12,\"completion_tokens\":4,\"total_tokens\":16}}\n\n",
        "data: [DONE]\n\n",
    ].concat();

    let (addr, request_rx) = serve_scripted_sse(sse_chunks).await;

    let mut model = Model {
        id: "anthropic/claude-3.5-sonnet".into(),
        name: "Claude 3.5 Sonnet (OpenRouter)".into(),
        api: String::new(),
        provider: "openrouter".into(),
        base_url: format!("http://{addr}/api/v1"),
        reasoning: false,
        thinking_level_map: None,
        input: vec![ModelInput::Text],
        cost: zero_model_cost(),
        context_window: 200_000,
        max_tokens: 8192,
        max_tokens_explicit: false,
        featured: None,
        headers: None,
        compat: None,
    };

    preset.apply_to_model(&mut model);
    assert_eq!(model.api, "openai-completions");

    let mut options = StreamOptions {
        api_key: Some("sk-or-test-key".into()),
        ..Default::default()
    };
    preset.apply_to_options(&mut options);

    let context = make_user_context("Test OpenRouter");
    let mut stream_reader = stream(&model, &context, Some(options)).unwrap();
    let mut text_acc = String::new();

    while let Some(event) = stream_reader.next_event().await {
        match event {
            AssistantMessageEvent::TextDelta { delta, .. } => text_acc.push_str(&delta),
            AssistantMessageEvent::Done { message, .. } => {
                assert_eq!(message.stop_reason, StopReason::Stop);
                assert_eq!(message.usage.total_tokens, 16);
                break;
            }
            AssistantMessageEvent::Error { error, .. } => {
                panic!("Unexpected error: {:?}", error.error_message);
            }
            _ => {}
        }
    }

    assert_eq!(text_acc, "Routing through OpenRouter");

    let (head, body) = request_rx.await.unwrap();
    assert!(head.contains("POST /api/v1/chat/completions HTTP/1.1"));
    assert!(head.contains("authorization: Bearer sk-or-test-key"));
    // OpenRouter default headers:
    assert!(head
        .to_ascii_lowercase()
        .contains("http-referer: https://resec.ai"));
    assert!(head.to_ascii_lowercase().contains("x-title: resec ai"));

    let body_json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(body_json["model"], "anthropic/claude-3.5-sonnet");
}

#[tokio::test]
async fn test_preset_ollama_scripted_wire() {
    let preset = find_preset("ollama").expect("ollama preset must exist");
    assert_eq!(preset.id, "ollama");
    assert!(!preset.requires_api_key);

    let sse_chunks = [
        "data: {\"id\":\"ollama-1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Llama says hi\"},\"finish_reason\":\"stop\"}]}\n\n",
        "data: [DONE]\n\n",
    ].concat();

    let (addr, request_rx) = serve_scripted_sse(sse_chunks).await;

    // Simulate user specifying Ollama host without /v1
    let mut model = Model {
        id: "llama3:latest".into(),
        name: "Llama 3".into(),
        api: String::new(),
        provider: "ollama".into(),
        base_url: format!("http://{addr}"),
        reasoning: false,
        thinking_level_map: None,
        input: vec![ModelInput::Text],
        cost: zero_model_cost(),
        context_window: 128_000,
        max_tokens: 4096,
        max_tokens_explicit: false,
        featured: None,
        headers: None,
        compat: None,
    };

    preset.apply_to_model(&mut model);
    assert_eq!(model.api, "openai-completions");
    assert_eq!(model.base_url, format!("http://{addr}/v1"));

    // Ollama requires no API key
    let options = StreamOptions::default();
    let context = make_user_context("Hello Ollama");

    let mut stream_reader = stream(&model, &context, Some(options)).unwrap();
    let mut text_acc = String::new();

    while let Some(event) = stream_reader.next_event().await {
        match event {
            AssistantMessageEvent::TextDelta { delta, .. } => text_acc.push_str(&delta),
            AssistantMessageEvent::Done { message, .. } => {
                assert_eq!(message.stop_reason, StopReason::Stop);
                break;
            }
            AssistantMessageEvent::Error { error, .. } => {
                panic!("Unexpected error: {:?}", error.error_message);
            }
            _ => {}
        }
    }

    assert_eq!(text_acc, "Llama says hi");

    let (head, _) = request_rx.await.unwrap();
    assert!(head.contains("POST /v1/chat/completions HTTP/1.1"));
}

#[tokio::test]
async fn test_preset_lmstudio_and_vllm_scripted_wire() {
    let preset_lmstudio = find_preset("lmstudio").expect("lmstudio preset");
    let preset_vllm = find_preset("vllm").expect("vllm preset");

    assert_eq!(preset_lmstudio.default_base_url, "http://127.0.0.1:1234/v1");
    assert_eq!(preset_vllm.default_base_url, "http://127.0.0.1:8000/v1");

    // Test LM Studio streaming
    let sse_chunks = [
        "data: {\"id\":\"lms-1\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Local model running\"},\"finish_reason\":\"stop\"}]}\n\n",
        "data: [DONE]\n\n",
    ].concat();

    let (addr, request_rx) = serve_scripted_sse(sse_chunks).await;

    let mut model = Model {
        id: "qwen2.5-coder".into(),
        name: "Qwen 2.5 Coder".into(),
        api: String::new(),
        provider: "lmstudio".into(),
        base_url: format!("http://{addr}"),
        reasoning: false,
        thinking_level_map: None,
        input: vec![ModelInput::Text],
        cost: zero_model_cost(),
        context_window: 32_000,
        max_tokens: 4096,
        max_tokens_explicit: false,
        featured: None,
        headers: None,
        compat: None,
    };

    preset_lmstudio.apply_to_model(&mut model);
    let mut stream_reader = stream(&model, &make_user_context("Code"), None).unwrap();
    let mut text_acc = String::new();

    while let Some(event) = stream_reader.next_event().await {
        if let AssistantMessageEvent::TextDelta { delta, .. } = event {
            text_acc.push_str(&delta);
        } else if let AssistantMessageEvent::Done { .. } = event {
            break;
        }
    }

    assert_eq!(text_acc, "Local model running");
    let (head, _) = request_rx.await.unwrap();
    assert!(head.contains("POST /v1/chat/completions HTTP/1.1"));
}

// ---------------------------------------------------------------------------
// 2. OpenAI Responses API Scripted Wire Test
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_openai_responses_scripted_wire() {
    let sse_chunks = [
        "event: response.created\ndata: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_123\",\"status\":\"in_progress\",\"output\":[]}}\n\n",
        "event: response.output_item.added\ndata: {\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":{\"id\":\"item_1\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[]}}\n\n",
        "event: response.content_part.added\ndata: {\"type\":\"response.content_part.added\",\"output_index\":0,\"content_index\":0,\"part\":{\"type\":\"output_text\",\"text\":\"\"}}\n\n",
        "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"output_index\":0,\"content_index\":0,\"delta\":\"Responses API stream working!\"}\n\n",
        "event: response.output_text.done\ndata: {\"type\":\"response.output_text.done\",\"output_index\":0,\"content_index\":0,\"text\":\"Responses API stream working!\"}\n\n",
        "event: response.output_item.done\ndata: {\"type\":\"response.output_item.done\",\"output_index\":0,\"item\":{\"id\":\"item_1\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[{\"type\":\"output_text\",\"text\":\"Responses API stream working!\"}]}}\n\n",
        "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_123\",\"status\":\"completed\",\"usage\":{\"input_tokens\":14,\"output_tokens\":6,\"total_tokens\":20}}}\n\n",
    ].concat();

    let (addr, request_rx) = serve_scripted_sse(sse_chunks).await;

    let model = Model {
        id: "gpt-4.5-preview".into(),
        name: "GPT-4.5 Preview".into(),
        api: "openai-responses".into(),
        provider: "openai".into(),
        base_url: format!("http://{addr}/v1"),
        reasoning: false,
        thinking_level_map: None,
        input: vec![ModelInput::Text],
        cost: zero_model_cost(),
        context_window: 128_000,
        max_tokens: 4096,
        max_tokens_explicit: false,
        featured: None,
        headers: None,
        compat: None,
    };

    let options = StreamOptions {
        api_key: Some("sk-test-responses-key".into()),
        ..Default::default()
    };
    let context = make_user_context("Test responses");

    let mut stream_reader = stream(&model, &context, Some(options)).unwrap();
    let mut text_acc = String::new();

    while let Some(event) = stream_reader.next_event().await {
        match event {
            AssistantMessageEvent::TextDelta { delta, .. } => text_acc.push_str(&delta),
            AssistantMessageEvent::Done { message, .. } => {
                assert_eq!(message.stop_reason, StopReason::Stop);
                assert_eq!(message.usage.input, 14);
                assert_eq!(message.usage.output, 6);
                assert_eq!(message.usage.total_tokens, 20);
                break;
            }
            AssistantMessageEvent::Error { error, .. } => {
                panic!("Unexpected error event: {:?}", error.error_message);
            }
            _ => {}
        }
    }

    assert_eq!(text_acc, "Responses API stream working!");

    let (head, body) = request_rx.await.unwrap();
    assert!(head.contains("POST /v1/responses HTTP/1.1"));
    assert!(head.contains("authorization: Bearer sk-test-responses-key"));

    let body_json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(body_json["model"], "gpt-4.5-preview");
    assert_eq!(body_json["stream"], true);
}

// ---------------------------------------------------------------------------
// 3. Anthropic Messages Scripted Wire Test
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_anthropic_scripted_wire() {
    let sse_chunks = [
        "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_claude\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[],\"model\":\"claude-3-7-sonnet\",\"usage\":{\"input_tokens\":25,\"output_tokens\":1}}}\n\n",
        "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
        "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Anthropic Claude streaming active.\"}}\n\n",
        "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
        "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":8}}\n\n",
        "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
    ].concat();

    let (addr, request_rx) = serve_scripted_sse(sse_chunks).await;

    let model = Model {
        id: "claude-3-7-sonnet".into(),
        name: "Claude 3.7 Sonnet".into(),
        api: "anthropic-messages".into(),
        provider: "anthropic".into(),
        base_url: format!("http://{addr}"),
        reasoning: false,
        thinking_level_map: None,
        input: vec![ModelInput::Text],
        cost: zero_model_cost(),
        context_window: 200_000,
        max_tokens: 8192,
        max_tokens_explicit: false,
        featured: None,
        headers: None,
        compat: None,
    };

    let options = StreamOptions {
        api_key: Some("sk-ant-test-anthropic-key".into()),
        ..Default::default()
    };
    let context = make_user_context("Test Claude");

    let mut stream_reader = stream(&model, &context, Some(options)).unwrap();
    let mut text_acc = String::new();

    while let Some(event) = stream_reader.next_event().await {
        match event {
            AssistantMessageEvent::TextDelta { delta, .. } => text_acc.push_str(&delta),
            AssistantMessageEvent::Done { message, .. } => {
                assert_eq!(message.stop_reason, StopReason::Stop);
                assert_eq!(message.usage.input, 25);
                assert_eq!(message.usage.output, 8);
                break;
            }
            AssistantMessageEvent::Error { error, .. } => {
                panic!("Unexpected error event: {:?}", error.error_message);
            }
            _ => {}
        }
    }

    assert_eq!(text_acc, "Anthropic Claude streaming active.");

    let (head, body) = request_rx.await.unwrap();
    assert!(head.contains("POST /v1/messages HTTP/1.1"));
    assert!(head.contains("x-api-key: sk-ant-test-anthropic-key"));
    assert!(head.contains("anthropic-version: 2023-06-01"));

    let body_json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(body_json["model"], "claude-3-7-sonnet");
    assert_eq!(body_json["stream"], true);
}

// ---------------------------------------------------------------------------
// 4. Mistral Conversations Scripted Wire Test
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_mistral_scripted_wire() {
    let sse_chunks = [
        "data: {\"id\":\"mistral-1\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"mistral-large-latest\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"Mistral Le Chat\"},\"finish_reason\":null}]}\n\n",
        "data: {\"id\":\"mistral-1\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"mistral-large-latest\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\" running!\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":15,\"completion_tokens\":5,\"total_tokens\":20}}\n\n",
        "data: [DONE]\n\n",
    ].concat();

    let (addr, request_rx) = serve_scripted_sse(sse_chunks).await;

    let model = Model {
        id: "mistral-large-latest".into(),
        name: "Mistral Large".into(),
        api: "mistral-conversations".into(),
        provider: "mistral".into(),
        base_url: format!("http://{addr}"),
        reasoning: false,
        thinking_level_map: None,
        input: vec![ModelInput::Text],
        cost: zero_model_cost(),
        context_window: 128_000,
        max_tokens: 8192,
        max_tokens_explicit: false,
        featured: None,
        headers: None,
        compat: None,
    };

    let options = StreamOptions {
        api_key: Some("test-mistral-api-key".into()),
        ..Default::default()
    };
    let context = make_user_context("Test Mistral");

    let mut stream_reader = stream(&model, &context, Some(options)).unwrap();
    let mut text_acc = String::new();

    while let Some(event) = stream_reader.next_event().await {
        match event {
            AssistantMessageEvent::TextDelta { delta, .. } => text_acc.push_str(&delta),
            AssistantMessageEvent::Done { message, .. } => {
                assert_eq!(message.stop_reason, StopReason::Stop);
                assert_eq!(message.usage.input, 15);
                assert_eq!(message.usage.output, 5);
                assert_eq!(message.usage.total_tokens, 20);
                break;
            }
            AssistantMessageEvent::Error { error, .. } => {
                panic!("Unexpected error event: {:?}", error.error_message);
            }
            _ => {}
        }
    }

    assert_eq!(text_acc, "Mistral Le Chat running!");

    let (head, body) = request_rx.await.unwrap();
    assert!(head.contains("POST /v1/chat/completions HTTP/1.1"));
    assert!(head.contains("authorization: Bearer test-mistral-api-key"));

    let body_json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(body_json["model"], "mistral-large-latest");
    assert_eq!(body_json["stream"], true);
}

// ---------------------------------------------------------------------------
// 5. Google Generative AI (Gemini REST API) Scripted Wire Test
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_google_gemini_scripted_wire() {
    let sse_chunks = [
        "data: {\"responseId\":\"gem-1\",\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"Gemini \"},{\"text\":\"ready.\"}]},\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"promptTokenCount\":9,\"candidatesTokenCount\":4,\"totalTokenCount\":13}}\n\n",
    ]
    .concat();

    let (addr, request_rx) = serve_scripted_sse(sse_chunks).await;

    let model = Model {
        id: "gemini-2.5-flash".into(),
        name: "Gemini 2.5 Flash".into(),
        api: "google-generative-ai".into(),
        provider: "google".into(),
        base_url: format!("http://{addr}/v1beta"),
        reasoning: true,
        thinking_level_map: None,
        input: vec![ModelInput::Text],
        cost: zero_model_cost(),
        context_window: 1_048_576,
        max_tokens: 65_536,
        max_tokens_explicit: false,
        featured: None,
        headers: None,
        compat: None,
    };

    let options = StreamOptions {
        api_key: Some("test-gemini-api-key".into()),
        ..Default::default()
    };
    let context = make_user_context("Hi");

    let mut stream_reader = stream(&model, &context, Some(options)).unwrap();
    let mut text_acc = String::new();

    while let Some(event) = stream_reader.next_event().await {
        match event {
            AssistantMessageEvent::TextDelta { delta, .. } => text_acc.push_str(&delta),
            AssistantMessageEvent::Done { message, .. } => {
                assert_eq!(message.stop_reason, StopReason::Stop);
                assert_eq!(message.usage.input, 9);
                assert_eq!(message.usage.output, 4);
                break;
            }
            AssistantMessageEvent::Error { error, .. } => {
                panic!("Unexpected error event: {:?}", error.error_message);
            }
            _ => {}
        }
    }

    assert_eq!(text_acc, "Gemini ready.");

    let (head, body) = request_rx.await.unwrap();
    assert!(
        head.contains(
            "POST /v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse HTTP/1.1"
        ),
        "unexpected request head: {head}"
    );
    assert!(
        head.to_ascii_lowercase()
            .contains("x-goog-api-key: test-gemini-api-key"),
        "missing x-goog-api-key: {head}"
    );

    let body_json: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        body_json["systemInstruction"],
        serde_json::json!({ "parts": [{ "text": "You are a helpful test assistant." }] })
    );
}
