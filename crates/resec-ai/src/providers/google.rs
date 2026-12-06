//! Google Generative AI (Gemini API) streaming provider (the `@google/genai` SDK): REST
//! `streamGenerateContent` SSE streaming, thinking config (levels for Gemini 3, budgets for Gemini
//! 2.5), tool config, and usage accounting.

use serde_json::{json, Map, Value};

use crate::env_api_keys::get_env_api_key;
use crate::event_stream::{
    create_assistant_message_event_stream, AssistantMessageEvent, AssistantMessageEventStream,
    AssistantMessageEventWriter,
};
use crate::models::clamp_thinking_level;
use crate::providers::google_shared::{
    budget_effort, convert_messages, convert_tools, get_disabled_thinking_config,
    get_google_thinking_budget, get_thinking_level, API_GOOGLE_GENERATIVE_AI,
};
use crate::providers::google_stream::GoogleStreamState;
use crate::providers::simple_options::build_base_options;
use crate::registry::Provider;
use crate::types::{
    done_reason, error_reason, AssistantMessage, Context, Model, ModelThinkingLevel,
    SimpleStreamOptions, StopReason, StreamOptions, Usage,
};
use crate::utils_inner::diagnostics::now_ms;
use crate::utils_inner::http::{send, HttpResponse, RequestOptions};
use crate::utils_inner::json_parse::parse_json_with_repair;
use crate::utils_inner::sanitize_unicode::sanitize_surrogates;
use crate::utils_inner::sse::SseDecoder;
use crate::utils_inner::stream_failure::{
    format_stream_failure_message, record_stream_failure, stream_failure_from_stop_reason,
    ProviderError,
};

/// Thinking configuration for the provider options.
#[derive(Clone, Debug, PartialEq)]
pub struct GoogleThinking {
    pub enabled: bool,
    /// -1 for dynamic, 0 to disable.
    pub budget_tokens: Option<i64>,
    pub level: Option<crate::providers::google_shared::GoogleThinkingLevel>,
}

/// Tool selection passed to the API.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(dead_code)] // full TS option surface; variants set by callers
pub enum GoogleToolChoice {
    Auto,
    None,
    Any,
}

impl GoogleToolChoice {
    pub fn as_str(self) -> &'static str {
        match self {
            GoogleToolChoice::Auto => "auto",
            GoogleToolChoice::None => "none",
            GoogleToolChoice::Any => "any",
        }
    }
}

/// Provider-native options.
#[derive(Clone, Default)]
pub struct GoogleOptions {
    pub base: StreamOptions,
    pub tool_choice: Option<GoogleToolChoice>,
    pub thinking: Option<GoogleThinking>,
}

impl GoogleOptions {
    pub fn from_base(base: StreamOptions) -> Self {
        Self {
            base,
            tool_choice: None,
            thinking: None,
        }
    }
}

pub fn stream_google(
    model: &Model,
    context: &Context,
    options: Option<&GoogleOptions>,
) -> AssistantMessageEventStream {
    let options = options.cloned();
    let model = model.clone();
    let context = context.clone();
    let (writer, reader) = create_assistant_message_event_stream();

    tokio::spawn(async move {
        let mut output = AssistantMessage {
            content: Vec::new(),
            api: API_GOOGLE_GENERATIVE_AI.to_string(),
            provider: model.provider.clone(),
            model: model.id.clone(),
            response_model: None,
            response_id: None,
            diagnostics: None,
            usage: Usage::default(),
            stop_reason: StopReason::Stop,
            stop_reason_raw: None,
            error_message: None,
            timestamp: now_ms(),
            rest: Map::default(),
        };

        let result = run_stream(&model, &context, options.as_ref(), &mut output, &writer).await;
        match result {
            Ok(()) => {
                writer.push(AssistantMessageEvent::Done {
                    reason: done_reason(output.stop_reason),
                    message: output,
                });
                writer.end(None);
            }
            Err(error) => {
                output.stop_reason = if error == ProviderError::Aborted {
                    StopReason::Aborted
                } else {
                    StopReason::Error
                };
                output.error_message = Some(format_stream_failure_message(&error));
                record_stream_failure(
                    (&model.provider, &model.id, &model.api),
                    &mut output,
                    &error,
                );
                writer.push(AssistantMessageEvent::Error {
                    reason: error_reason(output.stop_reason),
                    error: output.clone(),
                });
                writer.end(Some(output));
            }
        }
    });

    reader
}

fn build_params(model: &Model, context: &Context, options: &GoogleOptions) -> Value {
    let contents = convert_messages(model, context);

    let mut generation_config = Map::new();
    if let Some(temperature) = options.base.temperature {
        generation_config.insert("temperature".into(), json!(temperature));
    }
    if let Some(max_tokens) = options.base.max_tokens {
        generation_config.insert("maxOutputTokens".into(), json!(max_tokens));
    }

    if let Some(thinking) = &options.thinking {
        if thinking.enabled && model.reasoning {
            let mut thinking_config = Map::new();
            thinking_config.insert("includeThoughts".into(), json!(true));
            if let Some(level) = thinking.level {
                thinking_config.insert("thinkingLevel".into(), json!(level.as_str()));
            } else if let Some(budget) = thinking.budget_tokens {
                thinking_config.insert("thinkingBudget".into(), json!(budget));
            }
            generation_config.insert("thinkingConfig".into(), Value::Object(thinking_config));
        } else if model.reasoning && !thinking.enabled {
            generation_config.insert(
                "thinkingConfig".into(),
                get_disabled_thinking_config(&model.id),
            );
        }
    }

    let mut body = Map::new();
    body.insert("contents".into(), json!(contents));
    if !generation_config.is_empty() {
        body.insert("generationConfig".into(), Value::Object(generation_config));
    }
    if let Some(system_prompt) = &context.system_prompt {
        body.insert(
            "systemInstruction".into(),
            json!({ "parts": [{ "text": sanitize_surrogates(system_prompt) }] }),
        );
    }
    if let Some(tools) = &context.tools {
        if !tools.is_empty() {
            if let Some(converted) = convert_tools(tools, false) {
                body.insert("tools".into(), json!(converted));
            }
        }
    }
    if context
        .tools
        .as_ref()
        .is_some_and(|tools| !tools.is_empty())
    {
        if let Some(tool_choice) = options.tool_choice {
            body.insert(
                "toolConfig".into(),
                json!({
                    "functionCallingConfig": {
                        "mode": crate::providers::google_shared::map_tool_choice(tool_choice.as_str()),
                    },
                }),
            );
        }
    }

    Value::Object(body)
}

/// Check if a base URL already includes a Google Gemini API version segment (`v1`, `v1beta`,
/// `v1alpha`, etc.).
fn base_url_has_api_version(base_url: &str) -> bool {
    let path = url::Url::parse(base_url)
        .map_or_else(|_| base_url.to_string(), |url| url.path().to_string());
    path.split('/').any(|part| {
        let Some(rest) = part.strip_prefix('v') else {
            return false;
        };
        rest.starts_with(|c: char| c.is_ascii_digit())
            && rest.chars().all(|c| c.is_ascii_alphanumeric())
    })
}

/// Build the Gemini `streamGenerateContent` SSE URL for `model`.
pub(crate) fn build_google_url(model: &Model) -> String {
    let trimmed = model.base_url.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return format!(
            "https://generativelanguage.googleapis.com/v1beta/models/{}:streamGenerateContent?alt=sse",
            model.id
        );
    }
    if base_url_has_api_version(trimmed) {
        format!(
            "{}/models/{}:streamGenerateContent?alt=sse",
            trimmed, model.id
        )
    } else {
        format!(
            "{}/v1beta/models/{}:streamGenerateContent?alt=sse",
            trimmed, model.id
        )
    }
}

// Long by design: mirrors the provider's stream shape.
#[allow(clippy::too_many_lines)]
async fn run_stream(
    model: &Model,
    context: &Context,
    options: Option<&GoogleOptions>,
    output: &mut AssistantMessage,
    writer: &AssistantMessageEventWriter,
) -> Result<(), ProviderError> {
    let options = options.cloned().unwrap_or_default();
    let api_key = options
        .base
        .api_key
        .clone()
        .or_else(|| get_env_api_key(&model.provider))
        .unwrap_or_default();

    if options
        .base
        .signal
        .as_ref()
        .is_some_and(tokio_util::sync::CancellationToken::is_cancelled)
    {
        return Err(ProviderError::Aborted);
    }

    let mut params = build_params(model, context, &options);
    if let Some(on_payload) = &options.base.on_payload {
        if let Some(next) = on_payload(params.clone(), model) {
            params = next;
        }
    }

    let url = build_google_url(model);

    let mut headers: Vec<(String, String)> = Vec::new();
    for (name, value) in model.headers.iter().flatten() {
        headers.push((name.clone(), value.clone()));
    }
    if let Some(options_headers) = &options.base.headers {
        for (name, value) in options_headers {
            headers.retain(|(existing, _)| !existing.eq_ignore_ascii_case(name));
            headers.push((name.clone(), value.clone()));
        }
    }
    if model.provider == "opencode" || model.provider == "opencode-go" {
        if let Some(session_id) = &options.base.session_id {
            headers.push(("session_id".into(), session_id.clone()));
        }
    }
    crate::providers::opencode_headers::apply_opencode_headers(
        model,
        options.base.session_id.as_deref(),
        &mut headers,
    );
    if !api_key.is_empty()
        && !headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("x-goog-api-key"))
    {
        headers.push(("x-goog-api-key".into(), api_key));
    }

    let mut response: HttpResponse = send(RequestOptions {
        method: reqwest::Method::POST,
        url,
        headers,
        body: Some(params.to_string()),
        signal: options.base.signal.clone(),
        timeout_ms: options.base.timeout_ms,
        connection: crate::utils_inner::stream_failure::ConnectionErrorProfile::RawFetch,
        transport: crate::utils_inner::http::Transport::Http1,
    })
    .await?;

    if let Some(on_response) = &options.base.on_response {
        on_response(
            crate::types::ProviderResponse {
                status: response.status,
                headers: response.headers.clone().into_iter().collect(),
            },
            model,
        );
    }

    if response.status >= 400 {
        let body = response.read_all_text().await.unwrap_or_default();
        // Keep `http.body` so `format_stream_failure_message` surfaces Google's JSON `error.message`
        // while preserving `ApiError` as the `sdk_name` qualifier.
        let mut error =
            ProviderError::from_http_status_body(response.status, &body, response.headers.clone());
        if let ProviderError::Http(http) = &mut error {
            http.sdk_name = Some("ApiError".to_string());
            http.request_id = None;
        }
        return Err(error);
    }

    writer.push(AssistantMessageEvent::Start {
        partial: output.clone(),
    });

    let mut state = GoogleStreamState::new();
    let mut decoder = SseDecoder::new();
    loop {
        let Some(chunk) = response.next_text().await? else {
            break;
        };
        for sse in decoder.push_text(&chunk) {
            if sse.data.trim().is_empty() {
                continue;
            }
            let parsed = parse_json_with_repair(&sse.data).map_err(|error| {
                ProviderError::Message(format!("Could not parse Gemini SSE chunk: {error}"))
            })?;
            state
                .handle_chunk(&parsed, model, output, writer)
                .map_err(ProviderError::Message)?;
        }
    }
    for sse in decoder.finish() {
        if sse.data.trim().is_empty() {
            continue;
        }
        let parsed = parse_json_with_repair(&sse.data).map_err(|error| {
            ProviderError::Message(format!("Could not parse Gemini SSE chunk: {error}"))
        })?;
        state
            .handle_chunk(&parsed, model, output, writer)
            .map_err(ProviderError::Message)?;
    }
    state.finish(output, writer);

    if options
        .base
        .signal
        .as_ref()
        .is_some_and(tokio_util::sync::CancellationToken::is_cancelled)
    {
        return Err(ProviderError::Aborted);
    }
    if matches!(output.stop_reason, StopReason::Aborted | StopReason::Error) {
        return Err(ProviderError::StreamFailure(
            stream_failure_from_stop_reason(output.stop_reason_raw.as_deref(), None),
        ));
    }

    Ok(())
}

pub fn stream_simple_google(
    model: &Model,
    context: &Context,
    options: Option<&SimpleStreamOptions>,
) -> AssistantMessageEventStream {
    let api_key = options
        .and_then(|options| options.base.api_key.clone())
        .or_else(|| get_env_api_key(&model.provider));
    let base = match api_key {
        Some(api_key) => build_base_options(model, options, Some(&api_key)),
        None => build_base_options(model, options, None),
    };
    let reasoning = options.and_then(|options| options.reasoning);
    if reasoning.is_none() || reasoning == Some(ModelThinkingLevel::Off) {
        let stream_options = GoogleOptions {
            base,
            tool_choice: None,
            thinking: Some(GoogleThinking {
                enabled: false,
                budget_tokens: None,
                level: None,
            }),
        };
        return stream_google(model, context, Some(&stream_options));
    }

    let clamped = reasoning.map(|reasoning| clamp_thinking_level(model, reasoning));
    let effort = clamped.unwrap_or(ModelThinkingLevel::High);

    if crate::providers::google_shared::is_gemini3_pro_model(&model.id)
        || crate::providers::google_shared::is_gemini3_flash_model(&model.id)
        || crate::providers::google_shared::is_gemma4_model(&model.id)
    {
        let stream_options = GoogleOptions {
            base,
            tool_choice: None,
            thinking: Some(GoogleThinking {
                enabled: true,
                budget_tokens: None,
                level: Some(get_thinking_level(effort, &model.id)),
            }),
        };
        return stream_google(model, context, Some(&stream_options));
    }

    let budgets = options.and_then(|options| options.thinking_budgets.as_ref());
    let budget = get_google_thinking_budget(&model.id, budget_effort(effort), budgets);
    let stream_options = GoogleOptions {
        base,
        tool_choice: None,
        thinking: Some(GoogleThinking {
            enabled: true,
            budget_tokens: Some(budget),
            level: None,
        }),
    };
    stream_google(model, context, Some(&stream_options))
}

/// Registry provider for the `google-generative-ai` API.
pub struct GoogleGenerativeAiProvider;

impl Provider for GoogleGenerativeAiProvider {
    fn api(&self) -> &str {
        API_GOOGLE_GENERATIVE_AI
    }

    fn stream(
        &self,
        model: &Model,
        context: &Context,
        options: Option<&StreamOptions>,
    ) -> AssistantMessageEventStream {
        let options = options.map(|base| GoogleOptions::from_base(base.clone()));
        stream_google(model, context, options.as_ref())
    }

    fn stream_simple(
        &self,
        model: &Model,
        context: &Context,
        options: Option<&SimpleStreamOptions>,
    ) -> AssistantMessageEventStream {
        stream_simple_google(model, context, options)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{ModelCost, ModelInput};
    use resec_types::JsNumber;

    fn gemini_test_model(provider: &str, id: &str, base_url: &str) -> Model {
        Model {
            id: id.to_string(),
            name: id.to_string(),
            api: API_GOOGLE_GENERATIVE_AI.to_string(),
            provider: provider.to_string(),
            base_url: base_url.to_string(),
            reasoning: true,
            thinking_level_map: None,
            input: vec![ModelInput::Text, ModelInput::Image],
            cost: ModelCost {
                input: JsNumber::from(0.0),
                output: JsNumber::from(0.0),
                cache_read: JsNumber::from(0.0),
                cache_write: JsNumber::from(0.0),
            },
            context_window: 1_048_576,
            max_tokens: 65_536,
            max_tokens_explicit: false,
            featured: None,
            headers: None,
            compat: None,
        }
    }

    #[test]
    fn system_instruction_uses_gemini_content_object_shape() {
        let model = gemini_test_model(
            "google",
            "gemini-2.5-flash",
            "https://generativelanguage.googleapis.com/v1beta",
        );
        let context = Context {
            system_prompt: Some("You are concise.".to_string()),
            ..Context::default()
        };
        let params = build_params(&model, &context, &GoogleOptions::default());
        assert_eq!(
            params["systemInstruction"],
            json!({ "parts": [{ "text": "You are concise." }] })
        );
    }

    #[test]
    fn builds_google_url_without_duplicating_version_segments() {
        assert_eq!(
            build_google_url(&gemini_test_model("google", "gemini-2.5-flash", "")),
            "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse"
        );
        assert_eq!(
            build_google_url(&gemini_test_model(
                "google",
                "gemini-2.5-flash",
                "https://generativelanguage.googleapis.com"
            )),
            "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse"
        );
        assert_eq!(
            build_google_url(&gemini_test_model(
                "google",
                "gemini-2.5-flash",
                "https://generativelanguage.googleapis.com/v1beta"
            )),
            "https://generativelanguage.googleapis.com/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse"
        );
        assert_eq!(
            build_google_url(&gemini_test_model(
                "opencode",
                "gemini-3-flash",
                "https://opencode.ai/zen/v1"
            )),
            "https://opencode.ai/zen/v1/models/gemini-3-flash:streamGenerateContent?alt=sse"
        );
        assert_eq!(
            build_google_url(&gemini_test_model(
                "google",
                "gemini-2.5-flash",
                "https://proxy.example.com/vertex"
            )),
            "https://proxy.example.com/vertex/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse"
        );
        assert_eq!(
            build_google_url(&gemini_test_model(
                "google",
                "gemini-2.5-flash",
                "https://proxy.example.com/vllm"
            )),
            "https://proxy.example.com/vllm/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse"
        );
    }

    #[tokio::test]
    async fn surfaces_google_400_json_error_detail() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let err_body = r#"{"error":{"code":400,"message":"Invalid value at 'system_instruction' (type.googleapis.com/google.ai.generativelanguage.v1beta.Content)","status":"INVALID_ARGUMENT"}}"#;
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = socket.read(&mut buf).await.unwrap();
            let resp = format!(
                "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{err_body}",
                err_body.len()
            );
            socket.write_all(resp.as_bytes()).await.unwrap();
        });

        let model = gemini_test_model(
            "google",
            "gemini-2.5-flash",
            &format!("http://{addr}/v1beta"),
        );
        let opts = GoogleOptions::from_base(StreamOptions {
            api_key: Some("test-key".into()),
            ..Default::default()
        });
        let mut reader = stream_google(&model, &Context::default(), Some(&opts));
        let mut err_msg = None;
        while let Some(ev) = reader.next_event().await {
            if let AssistantMessageEvent::Error { error, .. } = ev {
                err_msg = error.error_message;
                break;
            }
        }
        let msg = err_msg.expect("error message expected");
        assert!(msg.contains("ApiError, 400"), "got: {msg}");
        assert!(
            msg.contains("Invalid value at 'system_instruction'"),
            "got: {msg}"
        );
    }
}
