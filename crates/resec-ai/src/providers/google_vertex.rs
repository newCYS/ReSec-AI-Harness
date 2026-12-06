//! Google Vertex AI streaming provider: project/location resolution, API-key or OAuth (ADC)
//! authentication, the Vertex `streamGenerateContent` endpoint, and the shared Google stream
//! processor.
//!
//! Features:
//! - Regional and global Vertex endpoint routing (`{location}-aiplatform.googleapis.com` vs `aiplatform.googleapis.com`).
//! - Automatic project and location discovery from options, environment variables, or ADC credential files.
//! - Application Default Credentials (ADC) resolution: static OAuth token, Service Account JSON key
//!   (with RSA-SHA256 JWT assertion exchange), Authorized User refresh-token exchange, or `gcloud` CLI.
//! - Tool schema sanitization via [`crate::providers::google_schema::sanitize_tool_schema_for_gemini`].
//! - Thinking configuration: budget-based for Gemini 2.5, level-based for Gemini 3 and Gemma 4.

use std::path::PathBuf;

use serde_json::{json, Map, Value};

use crate::event_stream::{
    create_assistant_message_event_stream, AssistantMessageEvent, AssistantMessageEventStream,
    AssistantMessageEventWriter,
};
use crate::models::clamp_thinking_level;
use crate::providers::google::GoogleOptions;
use crate::providers::google_shared::{
    budget_effort, convert_messages, convert_tools, get_disabled_thinking_config,
    get_google_thinking_budget, get_thinking_level, API_GOOGLE_VERTEX,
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

pub const VERTEX_API_VERSION: &str = "v1";
const GCP_VERTEX_CREDENTIALS_MARKER: &str = "gcp-vertex-credentials";

/// Provider-native options for Google Vertex AI.
#[derive(Clone, Default)]
pub struct GoogleVertexOptions {
    pub base: StreamOptions,
    pub tool_choice: Option<crate::providers::google::GoogleToolChoice>,
    pub thinking: Option<crate::providers::google::GoogleThinking>,
    pub project: Option<String>,
    pub location: Option<String>,
    pub labels: Option<Map<String, Value>>,
}

impl GoogleVertexOptions {
    #[must_use]
    pub fn from_base(base: StreamOptions) -> Self {
        Self {
            base,
            tool_choice: None,
            thinking: None,
            project: None,
            location: None,
            labels: None,
        }
    }
}

/// Parsed Google Application Default Credentials JSON structure.
#[derive(Debug, Clone, serde::Deserialize)]
pub struct AdcCredentials {
    #[serde(rename = "type")]
    pub cred_type: Option<String>,
    pub project_id: Option<String>,
    pub quota_project_id: Option<String>,
    pub client_email: Option<String>,
    pub private_key: Option<String>,
    pub client_id: Option<String>,
    pub client_secret: Option<String>,
    pub refresh_token: Option<String>,
    pub token_uri: Option<String>,
    pub access_token: Option<String>,
}

/// List candidate paths for Application Default Credentials files.
fn candidate_adc_paths() -> Vec<PathBuf> {
    let mut paths = Vec::new();

    // 1. Explicit env var
    if let Ok(gac) = std::env::var("GOOGLE_APPLICATION_CREDENTIALS") {
        let trimmed = gac.trim();
        if !trimmed.is_empty() {
            paths.push(PathBuf::from(trimmed));
        }
    }

    // 2. Cloud SDK config dir override
    if let Ok(config_dir) = std::env::var("CLOUDSDK_CONFIG") {
        let trimmed = config_dir.trim();
        if !trimmed.is_empty() {
            paths.push(PathBuf::from(trimmed).join("application_default_credentials.json"));
        }
    }

    // 3. Platform default paths
    if cfg!(windows) {
        if let Ok(appdata) = std::env::var("APPDATA") {
            let trimmed = appdata.trim();
            if !trimmed.is_empty() {
                paths.push(
                    PathBuf::from(trimmed)
                        .join("gcloud")
                        .join("application_default_credentials.json"),
                );
            }
        }
    }

    if let Some(home) = resec_types::platform::home_dir() {
        paths.push(
            home.join(".config")
                .join("gcloud")
                .join("application_default_credentials.json"),
        );
    }

    paths
}

/// Attempt to read and parse an ADC credentials file from standard locations.
fn load_adc_credentials() -> Option<AdcCredentials> {
    for path in candidate_adc_paths() {
        if path.is_file() {
            if let Ok(content) = std::fs::read_to_string(&path) {
                if let Ok(creds) = serde_json::from_str::<AdcCredentials>(&content) {
                    return Some(creds);
                }
            }
        }
    }
    None
}

/// Resolve an API key from options or environment variables.
fn resolve_api_key(options: &GoogleVertexOptions) -> Option<String> {
    let api_key = options
        .base
        .api_key
        .clone()
        .or_else(|| std::env::var("GOOGLE_CLOUD_API_KEY").ok())
        .or_else(|| std::env::var("GOOGLE_VERTEX_API_KEY").ok())
        .map(|key| key.trim().to_string())
        .filter(|key| !key.is_empty());
    api_key.filter(|key| {
        key != GCP_VERTEX_CREDENTIALS_MARKER && !(key.starts_with('<') && key.ends_with('>'))
    })
}

/// Resolve Google Cloud Project ID from options, env vars, or ADC file.
fn resolve_project(options: &GoogleVertexOptions) -> Result<String, String> {
    if let Some(project) = &options.project {
        let trimmed = project.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }

    for env_var in &[
        "GOOGLE_CLOUD_PROJECT",
        "GCLOUD_PROJECT",
        "GOOGLE_VERTEX_PROJECT",
    ] {
        if let Ok(val) = std::env::var(env_var) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Ok(trimmed.to_string());
            }
        }
    }

    if let Some(creds) = load_adc_credentials() {
        if let Some(project) = creds.project_id.filter(|p| !p.trim().is_empty()) {
            return Ok(project.trim().to_string());
        }
        if let Some(quota_project) = creds.quota_project_id.filter(|p| !p.trim().is_empty()) {
            return Ok(quota_project.trim().to_string());
        }
    }

    Err(
        "Vertex AI requires a project ID. Set GOOGLE_CLOUD_PROJECT/GCLOUD_PROJECT/GOOGLE_VERTEX_PROJECT, configure ADC, or pass project in options."
            .to_string(),
    )
}

/// Resolve Google Cloud Location from options, env vars, or default.
fn resolve_location(options: &GoogleVertexOptions) -> String {
    if let Some(location) = &options.location {
        let trimmed = location.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }

    for env_var in &["GOOGLE_CLOUD_LOCATION", "GOOGLE_VERTEX_LOCATION"] {
        if let Ok(val) = std::env::var(env_var) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }

    // Standard default location for Vertex AI
    "us-central1".to_string()
}

/// Resolve custom base URL, handling location placeholder substitution.
fn resolve_custom_base_url(base_url: &str, options: &GoogleVertexOptions) -> Option<String> {
    let trimmed = base_url.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.contains("{location}") {
        let location = resolve_location(options);
        let replaced = trimmed.replace("{location}", &location);
        return Some(replaced);
    }
    Some(trimmed.to_string())
}

/// Check if base URL already contains an API version segment.
fn base_url_includes_api_version(base_url: &str) -> bool {
    let path = url::Url::parse(base_url)
        .map_or_else(|_| base_url.to_string(), |url| url.path().to_string());
    path.split('/').any(|part| {
        let stripped = part.strip_prefix('v').unwrap_or("");
        !stripped.is_empty()
            && stripped
                .chars()
                .all(|c| c.is_ascii_digit() || c == 'b' || c == 'e')
    })
}

/// Whether a base URL is a default Vertex AI Google API host template or bare host (with empty
/// path) rather than a custom proxy URL.
fn is_default_vertex_base_url(raw: &str) -> bool {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return true;
    }
    let normalized = trimmed.replace("{location}", "us-central1");
    url::Url::parse(&normalized).is_ok_and(|url| {
        let host = url.host_str().unwrap_or_default().to_ascii_lowercase();
        let empty_path = url.path().is_empty() || url.path() == "/";
        empty_path
            && (host == "aiplatform.googleapis.com" || host.ends_with("-aiplatform.googleapis.com"))
    })
}

/// Build the full Vertex AI `streamGenerateContent` endpoint URL.
pub fn build_vertex_url(model: &Model, options: &GoogleVertexOptions) -> Result<String, String> {
    if !is_default_vertex_base_url(&model.base_url) {
        if let Some(base) = resolve_custom_base_url(&model.base_url, options) {
            if base_url_includes_api_version(&base) {
                return Ok(format!(
                    "{}/models/{}:streamGenerateContent?alt=sse",
                    base.trim_end_matches('/'),
                    model.id
                ));
            }
            return Ok(format!(
                "{}/{VERTEX_API_VERSION}/models/{}:streamGenerateContent?alt=sse",
                base.trim_end_matches('/'),
                model.id
            ));
        }
    }

    // Vertex AI Express Mode: API key without a GCP project uses the global Express endpoint.
    if resolve_api_key(options).is_some() && resolve_project(options).is_err() {
        return Ok(format!(
            "https://aiplatform.googleapis.com/{VERTEX_API_VERSION}/publishers/google/models/{}:streamGenerateContent?alt=sse",
            model.id
        ));
    }

    let project = resolve_project(options)?;
    let location = resolve_location(options);
    if location.eq_ignore_ascii_case("global") {
        Ok(format!(
            "https://aiplatform.googleapis.com/{VERTEX_API_VERSION}/projects/{project}/locations/global/publishers/google/models/{}:streamGenerateContent?alt=sse",
            model.id
        ))
    } else {
        Ok(format!(
            "https://{location}-aiplatform.googleapis.com/{VERTEX_API_VERSION}/projects/{project}/locations/{location}/publishers/google/models/{}:streamGenerateContent?alt=sse",
            model.id
        ))
    }
}

/// Create a signed RSA-SHA256 JWT assertion for a Google Service Account.
fn create_service_account_jwt(
    client_email: &str,
    private_key_pem: &str,
    token_uri: &str,
) -> Result<String, String> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use rsa::pkcs8::DecodePrivateKey;
    use rsa::{Pkcs1v15Sign, RsaPrivateKey};
    use sha2::{Digest, Sha256};

    let key = RsaPrivateKey::from_pkcs8_pem(private_key_pem)
        .map_err(|e| format!("Invalid service account private key (PKCS#8 PEM expected): {e}"))?;

    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| format!("System time error: {e}"))?
        .as_secs();

    let header = json!({
        "alg": "RS256",
        "typ": "JWT"
    });
    let claims = json!({
        "iss": client_email,
        "scope": "https://www.googleapis.com/auth/cloud-platform",
        "aud": token_uri,
        "exp": now_secs + 3600,
        "iat": now_secs
    });

    let header_b64 = URL_SAFE_NO_PAD.encode(header.to_string().as_bytes());
    let claims_b64 = URL_SAFE_NO_PAD.encode(claims.to_string().as_bytes());
    let signing_input = format!("{header_b64}.{claims_b64}");

    let mut hasher = Sha256::new();
    hasher.update(signing_input.as_bytes());
    let digest_bytes = hasher.finalize();

    let signature = key
        .sign(Pkcs1v15Sign::new::<Sha256>(), &digest_bytes)
        .map_err(|e| format!("RSA signing failed: {e}"))?;

    let sig_b64 = URL_SAFE_NO_PAD.encode(&signature);
    Ok(format!("{signing_input}.{sig_b64}"))
}

/// Exchange a Service Account signed JWT assertion for an OAuth access token.
async fn exchange_service_account_token(
    client_email: &str,
    private_key_pem: &str,
    token_uri: &str,
) -> Result<String, String> {
    let assertion = create_service_account_jwt(client_email, private_key_pem, token_uri)?;
    let client = reqwest::Client::new();
    let params = [
        ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
        ("assertion", &assertion),
    ];
    let res = client
        .post(token_uri)
        .form(&params)
        .send()
        .await
        .map_err(|e| format!("Token request to {token_uri} failed: {e}"))?;

    if !res.status().is_success() {
        let err_body = res.text().await.unwrap_or_default();
        return Err(format!("Service account token exchange failed: {err_body}"));
    }

    let body: Value = res
        .json()
        .await
        .map_err(|e| format!("Invalid JSON response from token endpoint: {e}"))?;

    body.get("access_token")
        .and_then(Value::as_str)
        .map(String::from)
        .ok_or_else(|| "Token response missing 'access_token' field".to_string())
}

/// Exchange an Authorized User refresh token for an OAuth access token.
async fn exchange_refresh_token(
    client_id: &str,
    client_secret: &str,
    refresh_token: &str,
) -> Result<String, String> {
    let client = reqwest::Client::new();
    let params = [
        ("client_id", client_id),
        ("client_secret", client_secret),
        ("refresh_token", refresh_token),
        ("grant_type", "refresh_token"),
    ];
    let res = client
        .post("https://oauth2.googleapis.com/token")
        .form(&params)
        .send()
        .await
        .map_err(|e| format!("Refresh token request failed: {e}"))?;

    if !res.status().is_success() {
        let err_body = res.text().await.unwrap_or_default();
        return Err(format!("Refresh token exchange failed: {err_body}"));
    }

    let body: Value = res
        .json()
        .await
        .map_err(|e| format!("Invalid JSON response from refresh token endpoint: {e}"))?;

    body.get("access_token")
        .and_then(Value::as_str)
        .map(String::from)
        .ok_or_else(|| "Refresh token response missing 'access_token' field".to_string())
}

/// Run `gcloud auth print-access-token` fallback.
fn run_gcloud_print_access_token() -> Result<String, String> {
    let commands = if cfg!(windows) {
        vec!["gcloud.cmd", "gcloud"]
    } else {
        vec!["gcloud"]
    };

    let mut last_error = None;
    for cmd in commands {
        match std::process::Command::new(cmd)
            .args(["auth", "print-access-token"])
            .output()
        {
            Ok(output) => {
                if output.status.success() {
                    let token = String::from_utf8_lossy(&output.stdout).trim().to_string();
                    if !token.is_empty() {
                        return Ok(token);
                    }
                    return Err("gcloud returned an empty access token".to_string());
                }
                last_error = Some(format!(
                    "{cmd} auth print-access-token failed: {}",
                    String::from_utf8_lossy(&output.stderr).trim()
                ));
            }
            Err(err) => {
                last_error = Some(format!("Failed to execute {cmd}: {err}"));
            }
        }
    }

    Err(last_error.unwrap_or_else(|| {
        "Vertex AI requires authentication. Set GOOGLE_CLOUD_API_KEY, GOOGLE_OAUTH_ACCESS_TOKEN, GOOGLE_APPLICATION_CREDENTIALS, or run 'gcloud auth application-default login'.".to_string()
    }))
}

/// Resolve an OAuth access token for Application Default Credentials.
async fn resolve_adc_access_token() -> Result<String, String> {
    // 1. Explicit env var
    if let Ok(token) = std::env::var("GOOGLE_OAUTH_ACCESS_TOKEN") {
        let trimmed = token.trim();
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }

    // 2. File credentials (service account or authorized user)
    if let Some(creds) = load_adc_credentials() {
        if let Some(token) = creds.access_token {
            if !token.trim().is_empty() {
                return Ok(token.trim().to_string());
            }
        }
        if creds.cred_type.as_deref() == Some("service_account") {
            if let (Some(email), Some(key)) = (&creds.client_email, &creds.private_key) {
                let token_uri = creds
                    .token_uri
                    .as_deref()
                    .unwrap_or("https://oauth2.googleapis.com/token");
                return exchange_service_account_token(email, key, token_uri).await;
            }
        } else if creds.cred_type.as_deref() == Some("authorized_user") {
            if let (Some(id), Some(secret), Some(refresh)) =
                (&creds.client_id, &creds.client_secret, &creds.refresh_token)
            {
                return exchange_refresh_token(id, secret, refresh).await;
            }
        }
    }

    // 3. gcloud CLI fallback
    run_gcloud_print_access_token()
}

pub fn stream_google_vertex(
    model: &Model,
    context: &Context,
    options: Option<&GoogleVertexOptions>,
) -> AssistantMessageEventStream {
    let options = options.cloned();
    let model = model.clone();
    let context = context.clone();
    let (writer, reader) = create_assistant_message_event_stream();

    tokio::spawn(async move {
        let mut output = AssistantMessage {
            content: Vec::new(),
            api: API_GOOGLE_VERTEX.to_string(),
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

fn build_params(model: &Model, context: &Context, options: &GoogleVertexOptions) -> Value {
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
    if let Some(labels) = &options.labels {
        body.insert("labels".into(), Value::Object(labels.clone()));
    }

    Value::Object(body)
}

// Long by design: mirrors the provider's stream shape.
#[allow(clippy::too_many_lines)]
async fn run_stream(
    model: &Model,
    context: &Context,
    options: Option<&GoogleVertexOptions>,
    output: &mut AssistantMessage,
    writer: &AssistantMessageEventWriter,
) -> Result<(), ProviderError> {
    let options = options.cloned().unwrap_or_default();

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

    let url = build_vertex_url(model, &options).map_err(ProviderError::Message)?;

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
    let api_key = resolve_api_key(&options);
    if let Some(api_key) = api_key {
        headers.push(("x-goog-api-key".into(), api_key));
    } else {
        let token = resolve_adc_access_token()
            .await
            .map_err(ProviderError::Message)?;
        headers.push(("Authorization".into(), format!("Bearer {token}")));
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
                ProviderError::Message(format!("Could not parse Vertex SSE chunk: {error}"))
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
            ProviderError::Message(format!("Could not parse Vertex SSE chunk: {error}"))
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

pub fn stream_simple_google_vertex(
    model: &Model,
    context: &Context,
    options: Option<&SimpleStreamOptions>,
) -> AssistantMessageEventStream {
    let base = build_base_options(model, options, None);
    let stream_options = GoogleVertexOptions {
        base,
        thinking: Some(resolve_simple_thinking(model, options)),
        tool_choice: None,
        project: None,
        location: None,
        labels: None,
    };
    stream_google_vertex(model, context, Some(&stream_options))
}

/// The thinking arm `stream_simple_google_vertex` picks for a model + reasoning level: disabled,
/// level-based, or budget-based. Level-based covers Gemini 3 Pro/Flash and Gemma 4 (the Gemini API
/// rejects `thinkingBudget` with a 400 for Gemma 4, so it must ride `thinkingLevel`).
fn resolve_simple_thinking(
    model: &Model,
    options: Option<&SimpleStreamOptions>,
) -> crate::providers::google::GoogleThinking {
    let reasoning = options.and_then(|options| options.reasoning);
    if reasoning.is_none() || reasoning == Some(ModelThinkingLevel::Off) {
        return crate::providers::google::GoogleThinking {
            enabled: false,
            budget_tokens: None,
            level: None,
        };
    }

    let clamped = reasoning.map(|reasoning| clamp_thinking_level(model, reasoning));
    let effort = clamped.unwrap_or(ModelThinkingLevel::High);

    if crate::providers::google_shared::is_gemini3_pro_model(&model.id)
        || crate::providers::google_shared::is_gemini3_flash_model(&model.id)
        || crate::providers::google_shared::is_gemma4_model(&model.id)
    {
        return crate::providers::google::GoogleThinking {
            enabled: true,
            budget_tokens: None,
            level: Some(get_thinking_level(effort, &model.id)),
        };
    }

    let budgets = options.and_then(|options| options.thinking_budgets.as_ref());
    let budget = get_google_thinking_budget(&model.id, budget_effort(effort), budgets);
    crate::providers::google::GoogleThinking {
        enabled: true,
        budget_tokens: Some(budget),
        level: None,
    }
}

/// Registry provider for the `google-vertex` API.
pub struct GoogleVertexProvider;

impl Provider for GoogleVertexProvider {
    fn api(&self) -> &str {
        API_GOOGLE_VERTEX
    }

    fn stream(
        &self,
        model: &Model,
        context: &Context,
        options: Option<&StreamOptions>,
    ) -> AssistantMessageEventStream {
        let options = options.map(|base| GoogleVertexOptions::from_base(base.clone()));
        stream_google_vertex(model, context, options.as_ref())
    }

    fn stream_simple(
        &self,
        model: &Model,
        context: &Context,
        options: Option<&SimpleStreamOptions>,
    ) -> AssistantMessageEventStream {
        stream_simple_google_vertex(model, context, options)
    }
}

// The GoogleOptions type import is kept for callers composing native options.
#[allow(dead_code)]
fn _options_marker() -> Option<GoogleOptions> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use futures::StreamExt;
    use rsa::pkcs8::EncodePrivateKey;
    use rsa::{Pkcs1v15Sign, RsaPrivateKey, RsaPublicKey};
    use sha2::{Digest, Sha256};

    fn gemma4_model() -> Model {
        serde_json::from_value::<Model>(json!({
            "id": "gemma-4-26b-a4b-it", "name": "Gemma 4 26B (Vertex)",
            "api": "google-vertex", "provider": "google-vertex",
            "baseUrl": "https://{location}-aiplatform.googleapis.com",
            "reasoning": true, "input": ["text"],
            "cost": { "input": 0, "output": 0, "cacheRead": 0, "cacheWrite": 0 },
            "contextWindow": 131_072, "maxTokens": 8_192
        }))
        .unwrap()
    }

    fn vertex_options(reasoning: ModelThinkingLevel) -> GoogleVertexOptions {
        let simple = SimpleStreamOptions {
            reasoning: Some(reasoning),
            ..SimpleStreamOptions::default()
        };
        let base = build_base_options(&gemma4_model(), Some(&simple), None);
        GoogleVertexOptions {
            thinking: Some(resolve_simple_thinking(&gemma4_model(), Some(&simple))),
            base,
            ..GoogleVertexOptions::default()
        }
    }

    /// Gemma 4 on Vertex rides `thinkingLevel`, never `thinkingBudget` — the Gemini API answers a
    /// budget for Gemma 4 with a 400 (TS #2946).
    #[test]
    fn gemma4_reasoning_uses_thinking_levels_not_budgets() {
        let model = gemma4_model();

        // off -> the disabled arm: thinkingLevel MINIMAL, no includeThoughts.
        let opts = vertex_options(ModelThinkingLevel::Off);
        let params = build_params(&model, &Context::default(), &opts);
        assert_eq!(
            params["generationConfig"]["thinkingConfig"],
            json!({ "thinkingLevel": "MINIMAL" })
        );

        // low -> includeThoughts + thinkingLevel MINIMAL, no budget.
        let thinking = vertex_options(ModelThinkingLevel::Low).thinking;
        let thinking = thinking.as_ref().expect("thinking options");
        assert!(thinking.enabled);
        assert_eq!(thinking.budget_tokens, None);
        assert_eq!(
            thinking
                .level
                .map(crate::providers::google_shared::GoogleThinkingLevel::as_str),
            Some("MINIMAL")
        );

        // high -> includeThoughts + thinkingLevel HIGH, no budget.
        let opts = vertex_options(ModelThinkingLevel::High);
        let params = build_params(&model, &Context::default(), &opts);
        assert_eq!(
            params["generationConfig"]["thinkingConfig"],
            json!({ "includeThoughts": true, "thinkingLevel": "HIGH" })
        );
    }

    /// A budget-based model keeps the budget arm (the level list must not swallow the default
    /// path).
    #[test]
    fn gemini2_keeps_the_budget_arm() {
        let model = serde_json::from_value::<Model>(json!({
            "id": "gemini-2.5-pro", "name": "Gemini 2.5 Pro",
            "api": "google-vertex", "provider": "google-vertex",
            "baseUrl": "https://{location}-aiplatform.googleapis.com",
            "reasoning": true, "input": ["text"],
            "cost": { "input": 0, "output": 0, "cacheRead": 0, "cacheWrite": 0 },
            "contextWindow": 1_000_000, "maxTokens": 65_536
        }))
        .unwrap();
        let simple = SimpleStreamOptions {
            reasoning: Some(ModelThinkingLevel::High),
            ..SimpleStreamOptions::default()
        };
        let thinking = resolve_simple_thinking(&model, Some(&simple));
        assert!(thinking.enabled);
        assert_eq!(thinking.level, None);
        assert_eq!(thinking.budget_tokens, Some(32768));
    }

    #[test]
    fn test_vertex_endpoint_urls() {
        let model = serde_json::from_value::<Model>(json!({
            "id": "gemini-2.5-flash", "name": "Gemini 2.5 Flash",
            "api": "google-vertex", "provider": "google-vertex",
            "baseUrl": "", "reasoning": false, "input": ["text"],
            "cost": { "input": 0, "output": 0, "cacheRead": 0, "cacheWrite": 0 },
            "contextWindow": 1_000_000, "maxTokens": 8_192
        }))
        .unwrap();

        // 1. Regional endpoint
        let opts_regional = GoogleVertexOptions {
            project: Some("my-vertex-proj".to_string()),
            location: Some("europe-west1".to_string()),
            ..GoogleVertexOptions::default()
        };
        let url_regional = build_vertex_url(&model, &opts_regional).unwrap();
        assert_eq!(
            url_regional,
            "https://europe-west1-aiplatform.googleapis.com/v1/projects/my-vertex-proj/locations/europe-west1/publishers/google/models/gemini-2.5-flash:streamGenerateContent?alt=sse"
        );

        // 2. Global endpoint
        let opts_global = GoogleVertexOptions {
            project: Some("my-vertex-proj".to_string()),
            location: Some("global".to_string()),
            ..GoogleVertexOptions::default()
        };
        let url_global = build_vertex_url(&model, &opts_global).unwrap();
        assert_eq!(
            url_global,
            "https://aiplatform.googleapis.com/v1/projects/my-vertex-proj/locations/global/publishers/google/models/gemini-2.5-flash:streamGenerateContent?alt=sse"
        );

        // 3. Custom base URL with API version
        let mut model_custom = model;
        model_custom.base_url = "https://custom.vertex.net/v1".to_string();
        let url_custom = build_vertex_url(&model_custom, &opts_regional).unwrap();
        assert_eq!(
            url_custom,
            "https://custom.vertex.net/v1/models/gemini-2.5-flash:streamGenerateContent?alt=sse"
        );

        // 4. Custom base URL without API version
        model_custom.base_url = "https://custom.vertex.net".to_string();
        let url_custom_no_v = build_vertex_url(&model_custom, &opts_regional).unwrap();
        assert_eq!(
            url_custom_no_v,
            "https://custom.vertex.net/v1/models/gemini-2.5-flash:streamGenerateContent?alt=sse"
        );

        // 5. Custom base URL with {location} template placeholder
        model_custom.base_url = "https://{location}-custom.vertex.net".to_string();
        let url_templated = build_vertex_url(&model_custom, &opts_regional).unwrap();
        assert_eq!(
            url_templated,
            "https://europe-west1-custom.vertex.net/v1/models/gemini-2.5-flash:streamGenerateContent?alt=sse"
        );

        // 6. Bundled template https://{location}-aiplatform.googleapis.com expands full Vertex path
        let mut model_bundled = model_custom;
        model_bundled.base_url = "https://{location}-aiplatform.googleapis.com".to_string();
        assert_eq!(
            build_vertex_url(&model_bundled, &opts_regional).unwrap(),
            "https://europe-west1-aiplatform.googleapis.com/v1/projects/my-vertex-proj/locations/europe-west1/publishers/google/models/gemini-2.5-flash:streamGenerateContent?alt=sse"
        );
        assert_eq!(
            build_vertex_url(&model_bundled, &opts_global).unwrap(),
            "https://aiplatform.googleapis.com/v1/projects/my-vertex-proj/locations/global/publishers/google/models/gemini-2.5-flash:streamGenerateContent?alt=sse"
        );

        // 7. Express Mode: API key without a project uses aiplatform.googleapis.com/v1/publishers/...
        let env_proj = std::env::var("GOOGLE_CLOUD_PROJECT").ok();
        if env_proj.is_none()
            && std::env::var("GCLOUD_PROJECT").is_err()
            && std::env::var("GOOGLE_VERTEX_PROJECT").is_err()
        {
            let opts_express = GoogleVertexOptions {
                base: StreamOptions {
                    api_key: Some("AQ.express-test-key".to_string()),
                    ..StreamOptions::default()
                },
                ..GoogleVertexOptions::default()
            };
            assert_eq!(
                build_vertex_url(&model_bundled, &opts_express).unwrap(),
                "https://aiplatform.googleapis.com/v1/publishers/google/models/gemini-2.5-flash:streamGenerateContent?alt=sse"
            );
        }
    }

    #[test]
    fn test_vertex_project_and_location_resolution() {
        // Options override
        let opts = GoogleVertexOptions {
            project: Some("explicit-proj".to_string()),
            location: Some("asia-northeast1".to_string()),
            ..GoogleVertexOptions::default()
        };
        assert_eq!(resolve_project(&opts).unwrap(), "explicit-proj");
        assert_eq!(resolve_location(&opts), "asia-northeast1");

        // Default location when none specified
        let empty_opts = GoogleVertexOptions::default();
        assert_eq!(resolve_location(&empty_opts), "us-central1");
    }

    #[test]
    fn test_vertex_api_key_resolution() {
        // Explicit base api key
        let opts = GoogleVertexOptions {
            base: StreamOptions {
                api_key: Some("AIzaSyTestApiKey".to_string()),
                ..StreamOptions::default()
            },
            ..GoogleVertexOptions::default()
        };
        assert_eq!(resolve_api_key(&opts), Some("AIzaSyTestApiKey".to_string()));

        // Filter placeholder markers
        let opts_marker = GoogleVertexOptions {
            base: StreamOptions {
                api_key: Some("gcp-vertex-credentials".to_string()),
                ..StreamOptions::default()
            },
            ..GoogleVertexOptions::default()
        };
        assert_eq!(resolve_api_key(&opts_marker), None);

        let opts_dummy = GoogleVertexOptions {
            base: StreamOptions {
                api_key: Some("<insert-key-here>".to_string()),
                ..StreamOptions::default()
            },
            ..GoogleVertexOptions::default()
        };
        assert_eq!(resolve_api_key(&opts_dummy), None);
    }

    #[test]
    fn test_vertex_adc_credentials_deserialization() {
        // Authorized user JSON fixture
        let auth_user_json = json!({
            "type": "authorized_user",
            "client_id": "test-client-id.apps.googleusercontent.com",
            "client_secret": "test-secret",
            "refresh_token": "1//test-refresh-token",
            "quota_project_id": "quota-project-123"
        });
        let creds: AdcCredentials = serde_json::from_value(auth_user_json).unwrap();
        assert_eq!(creds.cred_type.as_deref(), Some("authorized_user"));
        assert_eq!(
            creds.client_id.as_deref(),
            Some("test-client-id.apps.googleusercontent.com")
        );
        assert_eq!(
            creds.refresh_token.as_deref(),
            Some("1//test-refresh-token")
        );
        assert_eq!(creds.quota_project_id.as_deref(), Some("quota-project-123"));

        // Service account JSON fixture
        let sa_json = json!({
            "type": "service_account",
            "project_id": "sa-project-456",
            "private_key_id": "key-id-789",
            "private_key": "sk-test-sa-private-key",
            "client_email": "sa@sa-project-456.iam.gserviceaccount.com",
            "client_id": "11223344",
            "token_uri": "https://oauth2.googleapis.com/token"
        });
        let sa_creds: AdcCredentials = serde_json::from_value(sa_json).unwrap();
        assert_eq!(sa_creds.cred_type.as_deref(), Some("service_account"));
        assert_eq!(sa_creds.project_id.as_deref(), Some("sa-project-456"));
        assert_eq!(
            sa_creds.client_email.as_deref(),
            Some("sa@sa-project-456.iam.gserviceaccount.com")
        );
    }

    #[test]
    fn test_vertex_request_body_generation() {
        let model = gemma4_model();
        let mut labels = Map::new();
        labels.insert("environment".to_string(), json!("testing"));
        labels.insert("team".to_string(), json!("security"));

        let options = GoogleVertexOptions {
            project: Some("test-proj".to_string()),
            location: Some("us-central1".to_string()),
            labels: Some(labels),
            ..GoogleVertexOptions::default()
        };

        let context = Context {
            system_prompt: Some("You are a helpful assistant.".to_string()),
            tools: Some(vec![crate::types::Tool {
                name: "lookup".to_string(),
                description: "Lookup data".to_string(),
                parameters: json!({
                    "type": "object",
                    "properties": {
                        "id": { "type": "string" }
                    },
                    "required": ["id"],
                    "additionalProperties": false
                }),
            }]),
            ..Context::default()
        };

        let params = build_params(&model, &context, &options);

        // System prompt uses Gemini Content object shape
        assert_eq!(
            params["systemInstruction"],
            json!({ "parts": [{ "text": "You are a helpful assistant." }] })
        );

        // Labels attached
        assert_eq!(
            params["labels"],
            json!({
                "environment": "testing",
                "team": "security"
            })
        );

        // Tool declarations present and sanitized (additionalProperties stripped)
        let tools = params.get("tools").expect("tools present");
        let func_decl = &tools[0]["functionDeclarations"][0];
        assert_eq!(func_decl["name"], "lookup");
        let schema = &func_decl["parametersJsonSchema"];
        assert_eq!(schema["type"], "object");
        assert!(schema.get("additionalProperties").is_none());
        assert_eq!(schema["required"], json!(["id"]));
    }

    #[test]
    fn test_vertex_service_account_jwt_structure() {
        // Generate an ephemeral test RSA key to test JWT signing and structure
        let mut rng = rand::thread_rng();
        let priv_key = RsaPrivateKey::new(&mut rng, 2048).expect("generated rsa key");
        let pem = priv_key
            .to_pkcs8_pem(rsa::pkcs8::LineEnding::LF)
            .expect("pem encoded");

        let jwt = create_service_account_jwt(
            "test-sa@project.iam.gserviceaccount.com",
            pem.as_str(),
            "https://oauth2.googleapis.com/token",
        )
        .expect("jwt created");

        let parts: Vec<&str> = jwt.split('.').collect();
        assert_eq!(parts.len(), 3, "JWT must have header.claims.signature");

        // Verify header
        let header_bytes = URL_SAFE_NO_PAD.decode(parts[0]).expect("header decoded");
        let header: Value = serde_json::from_slice(&header_bytes).expect("header json");
        assert_eq!(header["alg"], "RS256");
        assert_eq!(header["typ"], "JWT");

        // Verify claims
        let claims_bytes = URL_SAFE_NO_PAD.decode(parts[1]).expect("claims decoded");
        let claims: Value = serde_json::from_slice(&claims_bytes).expect("claims json");
        assert_eq!(claims["iss"], "test-sa@project.iam.gserviceaccount.com");
        assert_eq!(claims["aud"], "https://oauth2.googleapis.com/token");
        assert!(claims.get("exp").is_some());
        assert!(claims.get("iat").is_some());

        // Verify signature with public key
        let pub_key = RsaPublicKey::from(&priv_key);
        let sig_bytes = URL_SAFE_NO_PAD.decode(parts[2]).expect("sig decoded");

        let signing_input = format!("{}.{}", parts[0], parts[1]);
        let mut hasher = Sha256::new();
        hasher.update(signing_input.as_bytes());
        let digest_bytes = hasher.finalize();

        pub_key
            .verify(Pkcs1v15Sign::new::<Sha256>(), &digest_bytes, &sig_bytes)
            .expect("RSA signature verified");
    }

    #[tokio::test]
    async fn test_vertex_sse_chunk_processing() {
        let (writer, mut reader) = create_assistant_message_event_stream();
        let mut output = AssistantMessage {
            content: Vec::new(),
            api: API_GOOGLE_VERTEX.to_string(),
            provider: "google-vertex".to_string(),
            model: "gemini-2.5-flash".to_string(),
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

        let mut state = GoogleStreamState::new();
        let model = gemma4_model();

        let sse_chunk = json!({
            "candidates": [{
                "content": {
                    "role": "model",
                    "parts": [{ "text": "Hello from Vertex!" }]
                },
                "finishReason": "STOP"
            }],
            "usageMetadata": {
                "promptTokenCount": 15,
                "candidatesTokenCount": 5,
                "totalTokenCount": 20
            }
        });

        state
            .handle_chunk(&sse_chunk, &model, &mut output, &writer)
            .expect("handled chunk");
        state.finish(&output, &writer);
        writer.end(None);

        assert_eq!(output.content.len(), 1);
        match &output.content[0] {
            crate::types::AssistantContent::Text(t) => {
                assert_eq!(t.text, "Hello from Vertex!");
            }
            _ => panic!("Expected text content block"),
        }
        assert_eq!(output.stop_reason, StopReason::Stop);
        assert_eq!(output.usage.input, 15);
        assert_eq!(output.usage.output, 5);
        assert_eq!(output.usage.total_tokens, 20);

        // Verify events were pushed to the stream
        let event = reader.next().await;
        assert!(event.is_some());
    }
}
