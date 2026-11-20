//! Google OAuth 2.0 PKCE installed-app loopback flow and token refresh.
//!
//! Note on security and clean-room policy:
//! Google OAuth requires a client ID created in Google Cloud Console.
//! No client ID or secret is hardcoded or borrowed from third-party products;
//! the user must configure their own `client_id` in `GoogleOAuthConfig`.

use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{Mutex, Notify};
use url::form_urlencoded;

use crate::oauth::{
    generate_pkce, OAuthLoginUi, ProviderHttp, ProviderHttpMethod, ProviderHttpRequest,
};

pub const DEFAULT_GOOGLE_AUTH_URL: &str = "https://accounts.google.com/o/oauth2/v2/auth";
pub const DEFAULT_GOOGLE_TOKEN_URL: &str = "https://oauth2.googleapis.com/token";
pub const DEFAULT_GOOGLE_SCOPES: &[&str] = &[
    "https://www.googleapis.com/auth/generative-language",
    "https://www.googleapis.com/auth/cloud-platform",
];
pub const DEFAULT_REDIRECT_PATH: &str = "/oauth2callback";
pub const LOGIN_CANCELLED: &str = "Login cancelled";
const CANCEL_POLL_INTERVAL: Duration = Duration::from_millis(100);
const DEFAULT_TIMEOUT_MS: u64 = 30_000;

const AUTH_INSTRUCTIONS: &str =
    "Complete Google sign-in in your browser. If running headless or in a container, paste the redirect URL or code below.";

/// Configuration for Google OAuth 2.0 PKCE flow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoogleOAuthConfig {
    /// User-supplied Google Cloud OAuth 2.0 Client ID.
    pub client_id: String,
    /// Optional OAuth 2.0 Client Secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    /// Optional port for the loopback server. None or 0 binds to an ephemeral free port.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_port: Option<u16>,
    /// Loopback callback path (defaults to `/oauth2callback`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redirect_path: Option<String>,
    /// Requested OAuth scopes.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// Custom authorization endpoint URL (defaults to Google's standard auth endpoint).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_url: Option<String>,
    /// Custom token endpoint URL (defaults to Google's standard token endpoint).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_url: Option<String>,
}

impl GoogleOAuthConfig {
    /// Create new config with the user-supplied client ID and default scopes.
    #[must_use]
    pub fn new(client_id: impl Into<String>) -> Self {
        Self {
            client_id: client_id.into(),
            client_secret: None,
            redirect_port: None,
            redirect_path: None,
            scopes: DEFAULT_GOOGLE_SCOPES
                .iter()
                .map(|&s| s.to_string())
                .collect(),
            auth_url: None,
            token_url: None,
        }
    }

    /// Validate configuration integrity.
    ///
    /// # Errors
    /// Returns error if `client_id` is empty.
    pub fn validate(&self) -> Result<(), String> {
        if self.client_id.trim().is_empty() {
            return Err("Google OAuth configuration requires a non-empty client_id".to_string());
        }
        Ok(())
    }

    #[must_use]
    pub fn auth_url(&self) -> &str {
        self.auth_url.as_deref().unwrap_or(DEFAULT_GOOGLE_AUTH_URL)
    }

    #[must_use]
    pub fn token_url(&self) -> &str {
        self.token_url
            .as_deref()
            .unwrap_or(DEFAULT_GOOGLE_TOKEN_URL)
    }

    #[must_use]
    pub fn redirect_path(&self) -> &str {
        self.redirect_path
            .as_deref()
            .unwrap_or(DEFAULT_REDIRECT_PATH)
    }
}

/// Google OAuth credentials resulting from code exchange or refresh.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoogleCredentials {
    pub access_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    #[serde(default = "default_token_type")]
    pub token_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
}

fn default_token_type() -> String {
    "Bearer".to_string()
}

impl GoogleCredentials {
    /// Check whether the credential has expired (with safety margin in seconds).
    #[must_use]
    pub fn is_expired(&self, margin_secs: i64) -> bool {
        if let Some(exp) = self.expires_at {
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
            exp.saturating_sub(margin_secs.saturating_mul(1000)) <= now_ms
        } else {
            false
        }
    }
}

/// Settle state for loopback server.
#[derive(Default)]
struct LoopbackShared {
    result: Mutex<Option<Result<String, String>>>,
    notify: Notify,
}

impl LoopbackShared {
    async fn settle(&self, res: Result<String, String>) {
        let mut slot = self.result.lock().await;
        if slot.is_none() {
            *slot = Some(res);
            drop(slot);
            self.notify.notify_one();
        }
    }
}

/// Localhost callback HTTP server for OAuth redirection.
pub struct GoogleLoopbackServer {
    shared: Arc<LoopbackShared>,
    port: u16,
    redirect_uri: String,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for GoogleLoopbackServer {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

impl GoogleLoopbackServer {
    /// Bind localhost listener on the requested port (or 0 for ephemeral).
    ///
    /// # Errors
    /// Returns error if TCP socket binding fails.
    pub async fn start(port: u16, expected_state: &str, path: &str) -> Result<Self, String> {
        let listener = TcpListener::bind(("127.0.0.1", port))
            .await
            .map_err(|e| format!("Failed to bind loopback callback server on port {port}: {e}"))?;

        let bound_port = listener
            .local_addr()
            .map_err(|e| format!("Failed to retrieve bound socket address: {e}"))?
            .port();

        let clean_path = if path.starts_with('/') {
            path.to_string()
        } else {
            format!("/{path}")
        };
        let redirect_uri = format!("http://127.0.0.1:{bound_port}{clean_path}");

        let shared = Arc::new(LoopbackShared::default());
        let task_shared = Arc::clone(&shared);
        let expected_state = expected_state.to_string();
        let expected_path = clean_path;

        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let shared = Arc::clone(&task_shared);
                let path = expected_path.clone();
                let state = expected_state.clone();
                tokio::spawn(async move {
                    process_loopback_connection(stream, &shared, &path, &state).await;
                });
            }
        });

        Ok(Self {
            shared,
            port: bound_port,
            redirect_uri,
            task: Some(task),
        })
    }

    #[must_use]
    pub fn bound_port(&self) -> u16 {
        self.port
    }

    #[must_use]
    pub fn redirect_uri(&self) -> &str {
        &self.redirect_uri
    }

    /// Wait for callback code or error.
    ///
    /// # Errors
    /// Returns error if callback fails, state mismatches, or error response is received.
    pub async fn wait_for_code(&self) -> Result<String, String> {
        loop {
            {
                let slot = self.shared.result.lock().await;
                if let Some(ref res) = *slot {
                    return res.clone();
                }
            }
            self.shared.notify.notified().await;
        }
    }
}

async fn process_loopback_connection(
    mut stream: tokio::net::TcpStream,
    task_shared: &Arc<LoopbackShared>,
    expected_path: &str,
    expected_state: &str,
) {
    let mut buf = [0u8; 4096];
    let Ok(n) = stream.read(&mut buf).await else {
        return;
    };
    if n == 0 {
        return;
    }

    let req_text = String::from_utf8_lossy(&buf[..n]);
    let first_line = req_text.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let uri = parts.next().unwrap_or("");

    if method != "GET" {
        let resp = "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n";
        let _ = stream.write_all(resp.as_bytes()).await;
        return;
    }

    let (req_path, query_str) = match uri.split_once('?') {
        Some((p, q)) => (p, q),
        None => (uri, ""),
    };

    if req_path != expected_path {
        let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
        let _ = stream.write_all(resp.as_bytes()).await;
        return;
    }

    let mut code: Option<String> = None;
    let mut state: Option<String> = None;
    let mut error: Option<String> = None;

    for (k, v) in form_urlencoded::parse(query_str.as_bytes()) {
        match k.as_ref() {
            "code" => code = Some(v.into_owned()),
            "state" => state = Some(v.into_owned()),
            "error" => error = Some(v.into_owned()),
            _ => {}
        }
    }

    if let Some(err) = error {
        let html = format!(
            "<!DOCTYPE html><html><body style=\"font-family:sans-serif;text-align:center;padding:40px;\"><h2>Authentication Failed</h2><p>{err}</p></body></html>"
        );
        let resp = format!(
            "HTTP/1.1 400 Bad Request\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}",
            html.len()
        );
        let _ = stream.write_all(resp.as_bytes()).await;
        task_shared.settle(Err(format!("OAuth error: {err}"))).await;
        return;
    }

    if state.as_deref() != Some(expected_state) {
        let html = "<!DOCTYPE html><html><body style=\"font-family:sans-serif;text-align:center;padding:40px;\"><h2>Authentication Failed</h2><p>State parameter mismatch or missing.</p></body></html>";
        let resp = format!(
            "HTTP/1.1 400 Bad Request\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}",
            html.len()
        );
        let _ = stream.write_all(resp.as_bytes()).await;
        task_shared
            .settle(Err(
                "State parameter mismatch during OAuth callback".to_string()
            ))
            .await;
        return;
    }

    if let Some(auth_code) = code {
        let html = "<!DOCTYPE html><html><body style=\"font-family:sans-serif;text-align:center;padding:40px;\"><h2>Authentication Successful</h2><p>You can close this window and return to ReSec AI.</p></body></html>";
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}",
            html.len()
        );
        let _ = stream.write_all(resp.as_bytes()).await;
        task_shared.settle(Ok(auth_code)).await;
        return;
    }

    let html = "<!DOCTYPE html><html><body style=\"font-family:sans-serif;text-align:center;padding:40px;\"><h2>Authentication Incomplete</h2><p>Missing authorization code.</p></body></html>";
    let resp = format!(
        "HTTP/1.1 400 Bad Request\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}",
        html.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    task_shared
        .settle(Err("Authorization code missing from callback".to_string()))
        .await;
}

/// Construct Google OAuth 2.0 authorization URL with PKCE parameters.
#[must_use]
pub fn build_authorization_url(
    config: &GoogleOAuthConfig,
    redirect_uri: &str,
    code_challenge: &str,
    state: &str,
) -> String {
    let scopes_str = config.scopes.join(" ");
    let mut serializer = form_urlencoded::Serializer::new(String::new());
    serializer
        .append_pair("client_id", &config.client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("response_type", "code")
        .append_pair("scope", &scopes_str)
        .append_pair("code_challenge", code_challenge)
        .append_pair("code_challenge_method", "S256")
        .append_pair("state", state)
        .append_pair("access_type", "offline")
        .append_pair("prompt", "consent");

    let query = serializer.finish();
    let auth_endpoint = config.auth_url();
    if auth_endpoint.contains('?') {
        format!("{auth_endpoint}&{query}")
    } else {
        format!("{auth_endpoint}?{query}")
    }
}

/// Parse an authorization code from full callback URL or raw code string.
#[must_use]
pub fn parse_authorization_code_or_url(
    input: &str,
    expected_state: Option<&str>,
) -> Option<String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return None;
    }

    if let Ok(parsed_url) = url::Url::parse(trimmed) {
        let mut code = None;
        let mut state = None;
        for (k, v) in parsed_url.query_pairs() {
            if k == "code" {
                code = Some(v.into_owned());
            } else if k == "state" {
                state = Some(v.into_owned());
            }
        }
        if let Some(expected) = expected_state {
            if state.as_deref() != Some(expected) {
                return None;
            }
        }
        return code;
    }

    // Direct code input
    Some(trimmed.to_string())
}

/// Exchange authorization code for Google access and refresh tokens.
///
/// # Errors
/// Returns error on transport failure, HTTP non-2xx, or malformed JSON.
pub async fn exchange_authorization_code(
    http: &dyn ProviderHttp,
    config: &GoogleOAuthConfig,
    code: &str,
    redirect_uri: &str,
    code_verifier: &str,
) -> Result<GoogleCredentials, String> {
    let mut serializer = form_urlencoded::Serializer::new(String::new());
    serializer
        .append_pair("code", code)
        .append_pair("client_id", &config.client_id)
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("grant_type", "authorization_code")
        .append_pair("code_verifier", code_verifier);

    if let Some(secret) = &config.client_secret {
        serializer.append_pair("client_secret", secret);
    }

    let body = serializer.finish();
    let request = ProviderHttpRequest {
        method: ProviderHttpMethod::Post,
        url: config.token_url().to_string(),
        headers: vec![
            (
                "Content-Type".to_string(),
                "application/x-www-form-urlencoded".to_string(),
            ),
            ("Accept".to_string(), "application/json".to_string()),
        ],
        body: Some(body),
        follow_redirects: true,
    };

    let response = http.request(request, DEFAULT_TIMEOUT_MS).await?;
    if !response.ok() {
        return Err(format!(
            "Token exchange failed with HTTP {}: {}",
            response.status, response.body
        ));
    }

    parse_token_response(&response.body, None)
}

/// Refresh an expired Google OAuth access token using a refresh token.
///
/// # Errors
/// Returns error on transport failure or HTTP error.
pub async fn refresh_google_token(
    http: &dyn ProviderHttp,
    config: &GoogleOAuthConfig,
    refresh_token: &str,
) -> Result<GoogleCredentials, String> {
    let mut serializer = form_urlencoded::Serializer::new(String::new());
    serializer
        .append_pair("client_id", &config.client_id)
        .append_pair("refresh_token", refresh_token)
        .append_pair("grant_type", "refresh_token");

    if let Some(secret) = &config.client_secret {
        serializer.append_pair("client_secret", secret);
    }

    let body = serializer.finish();
    let request = ProviderHttpRequest {
        method: ProviderHttpMethod::Post,
        url: config.token_url().to_string(),
        headers: vec![
            (
                "Content-Type".to_string(),
                "application/x-www-form-urlencoded".to_string(),
            ),
            ("Accept".to_string(), "application/json".to_string()),
        ],
        body: Some(body),
        follow_redirects: true,
    };

    let response = http.request(request, DEFAULT_TIMEOUT_MS).await?;
    if !response.ok() {
        return Err(format!(
            "Token refresh failed with HTTP {}: {}",
            response.status, response.body
        ));
    }

    parse_token_response(&response.body, Some(refresh_token))
}

fn parse_token_response(
    body: &str,
    fallback_refresh: Option<&str>,
) -> Result<GoogleCredentials, String> {
    let json_val: serde_json::Value =
        serde_json::from_str(body).map_err(|e| format!("Invalid JSON token response: {e}"))?;

    let access_token = json_val["access_token"]
        .as_str()
        .ok_or_else(|| "Missing access_token in token response".to_string())?
        .to_string();

    let refresh_token = json_val["refresh_token"]
        .as_str()
        .map(std::string::ToString::to_string)
        .or_else(|| fallback_refresh.map(std::string::ToString::to_string));

    let expires_in = json_val["expires_in"].as_i64();
    let expires_at = expires_in.map(|secs| {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX));
        now_ms.saturating_add(secs.saturating_mul(1000))
    });

    let token_type = json_val["token_type"]
        .as_str()
        .unwrap_or("Bearer")
        .to_string();

    let scope = json_val["scope"]
        .as_str()
        .map(std::string::ToString::to_string);

    Ok(GoogleCredentials {
        access_token,
        refresh_token,
        expires_at,
        token_type,
        scope,
    })
}

/// Execute interactive Google OAuth 2.0 PKCE login.
///
/// # Errors
/// Returns error on invalid config, bind failure, cancellation, or exchange failure.
pub async fn login_google_oauth(
    http: &dyn ProviderHttp,
    ui: &dyn OAuthLoginUi,
    config: &GoogleOAuthConfig,
) -> Result<GoogleCredentials, String> {
    config.validate()?;

    if ui.is_cancelled() {
        return Err(LOGIN_CANCELLED.to_string());
    }

    let (verifier, challenge) = generate_pkce();
    let state = generate_csrf_state();

    let port = config.redirect_port.unwrap_or(0);
    let path = config.redirect_path();
    let server = GoogleLoopbackServer::start(port, &state, path).await?;
    let redirect_uri = server.redirect_uri().to_string();

    let auth_url = build_authorization_url(config, &redirect_uri, &challenge, &state);
    ui.on_auth(&auth_url, Some(AUTH_INSTRUCTIONS));

    let code = wait_for_login_code(&server, ui, &state).await?;
    if ui.is_cancelled() {
        return Err(LOGIN_CANCELLED.to_string());
    }

    ui.on_progress("Exchanging authorization code for Google credentials...");
    exchange_authorization_code(http, config, &code, &redirect_uri, &verifier).await
}

async fn wait_for_login_code(
    server: &GoogleLoopbackServer,
    ui: &dyn OAuthLoginUi,
    state: &str,
) -> Result<String, String> {
    let mut manual_input_future = ui.on_manual_code_input();

    tokio::pin! {
        let server_future = server.wait_for_code();
    }

    loop {
        if ui.is_cancelled() {
            return Err(LOGIN_CANCELLED.to_string());
        }

        tokio::select! {
            server_res = &mut server_future => {
                return server_res;
            }
            manual_res = async {
                if let Some(ref mut fut) = manual_input_future {
                    fut.await
                } else {
                    futures::future::pending().await
                }
            } => {
                match manual_res {
                    Some(input) => {
                        if let Some(code) = parse_authorization_code_or_url(&input, Some(state)) {
                            return Ok(code);
                        }
                        return Err("Invalid authorization code or redirect URL pasted".to_string());
                    }
                    None => return Err(LOGIN_CANCELLED.to_string()),
                }
            }
            () = tokio::time::sleep(CANCEL_POLL_INTERVAL) => {}
        }
    }
}

fn generate_csrf_state() -> String {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use rand::Rng;

    let mut bytes = [0u8; 32];
    rand::thread_rng().fill(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oauth::{OAuthPrompt, ProviderHttpResponse};
    use std::pin::Pin;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::AsyncWriteExt;

    struct MockProviderHttp {
        expected_url: String,
        response_status: u16,
        response_body: String,
        captured_request: Arc<Mutex<Option<ProviderHttpRequest>>>,
    }

    impl ProviderHttp for MockProviderHttp {
        fn request(
            &self,
            request: ProviderHttpRequest,
            _timeout_ms: u64,
        ) -> Pin<
            Box<dyn std::future::Future<Output = Result<ProviderHttpResponse, String>> + Send + '_>,
        > {
            let captured = Arc::clone(&self.captured_request);
            let status = self.response_status;
            let body = self.response_body.clone();
            let expected_url = self.expected_url.clone();

            Box::pin(async move {
                assert!(request.url.starts_with(&expected_url));
                *captured.lock().await = Some(request);
                Ok(ProviderHttpResponse { status, body })
            })
        }
    }

    struct MockLoginUi {
        auth_url_captured: Arc<std::sync::Mutex<Option<String>>>,
        progress_captured: Arc<std::sync::Mutex<Vec<String>>>,
        cancelled: AtomicBool,
        manual_code: Option<String>,
    }

    impl OAuthLoginUi for MockLoginUi {
        fn on_auth(&self, url: &str, _instructions: Option<&str>) {
            let mut guard = self.auth_url_captured.lock().unwrap();
            *guard = Some(url.to_string());
        }

        fn on_prompt(
            &self,
            _prompt: &OAuthPrompt,
        ) -> Pin<Box<dyn std::future::Future<Output = Option<String>> + Send + '_>> {
            Box::pin(async { None })
        }

        fn on_progress(&self, message: &str) {
            let mut guard = self.progress_captured.lock().unwrap();
            guard.push(message.to_string());
        }

        fn on_manual_code_input(
            &self,
        ) -> Option<Pin<Box<dyn std::future::Future<Output = Option<String>> + Send + '_>>>
        {
            let code = self.manual_code.clone();
            code.map(|c| {
                Box::pin(async move { Some(c) })
                    as Pin<Box<dyn std::future::Future<Output = Option<String>> + Send>>
            })
        }

        fn is_cancelled(&self) -> bool {
            self.cancelled.load(Ordering::SeqCst)
        }
    }

    #[test]
    fn test_google_oauth_config_validation() {
        let invalid = GoogleOAuthConfig::new("   ");
        assert!(invalid.validate().is_err());

        let valid = GoogleOAuthConfig::new("test-client-123.apps.googleusercontent.com");
        assert!(valid.validate().is_ok());
        assert_eq!(valid.auth_url(), DEFAULT_GOOGLE_AUTH_URL);
        assert_eq!(valid.token_url(), DEFAULT_GOOGLE_TOKEN_URL);
        assert_eq!(valid.redirect_path(), DEFAULT_REDIRECT_PATH);
    }

    #[test]
    fn test_google_oauth_authorization_url_parameters() {
        let config = GoogleOAuthConfig::new("my-custom-client-id.apps.googleusercontent.com");
        let redirect_uri = "http://127.0.0.1:8085/oauth2callback";
        let challenge = "mock_challenge_abc";
        let state = "mock_state_xyz";

        let url = build_authorization_url(&config, redirect_uri, challenge, state);
        assert!(url.starts_with(DEFAULT_GOOGLE_AUTH_URL));
        assert!(url.contains("client_id=my-custom-client-id.apps.googleusercontent.com"));
        assert!(url.contains("redirect_uri=http%3A%2F%2F127.0.0.1%3A8085%2Foauth2callback"));
        assert!(url.contains("code_challenge=mock_challenge_abc"));
        assert!(url.contains("code_challenge_method=S256"));
        assert!(url.contains("state=mock_state_xyz"));
        assert!(url.contains("access_type=offline"));
        assert!(url.contains("prompt=consent"));
    }

    #[tokio::test]
    async fn test_google_oauth_loopback_callback_with_fake_idp() {
        // Spin up loopback server on ephemeral port
        let state = "test_csrf_state_123";
        let server = GoogleLoopbackServer::start(0, state, "/oauth2callback")
            .await
            .expect("Server started");

        let port = server.bound_port();
        assert!(port > 0);
        let redirect_uri = server.redirect_uri().to_string();
        assert_eq!(
            redirect_uri,
            format!("http://127.0.0.1:{port}/oauth2callback")
        );

        // Setup mock ProviderHttp acting as Fake IdP
        let captured = Arc::new(Mutex::new(None));
        let mock_http = MockProviderHttp {
            expected_url: "https://oauth2.googleapis.com/token".to_string(),
            response_status: 200,
            response_body: serde_json::json!({
                "access_token": "ya29.fake-token-abc",
                "refresh_token": "1//fake-refresh-xyz",
                "expires_in": 3600,
                "token_type": "Bearer",
                "scope": "https://www.googleapis.com/auth/generative-language"
            })
            .to_string(),
            captured_request: Arc::clone(&captured),
        };

        // Fire a real HTTP GET client to the loopback server simulating the user browser redirect
        let http_client_task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .expect("Connected to loopback");

            let request = format!(
                "GET /oauth2callback?code=fake_auth_code_999&state={state} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
            );
            stream
                .write_all(request.as_bytes())
                .await
                .expect("Written request");

            let mut response = Vec::new();
            stream
                .read_to_end(&mut response)
                .await
                .expect("Read response");
            let resp_str = String::from_utf8_lossy(&response);
            assert!(resp_str.starts_with("HTTP/1.1 200 OK"));
        });

        // Loopback server should wait and return the code
        let code = server.wait_for_code().await.expect("Got auth code");
        assert_eq!(code, "fake_auth_code_999");
        http_client_task.await.expect("HTTP task finished");

        // Exchange code with fake IdP
        let config = GoogleOAuthConfig::new("test-client.apps.googleusercontent.com");
        let creds =
            exchange_authorization_code(&mock_http, &config, &code, &redirect_uri, "test_verifier")
                .await
                .expect("Exchanged code");

        assert_eq!(creds.access_token, "ya29.fake-token-abc");
        assert_eq!(creds.refresh_token.as_deref(), Some("1//fake-refresh-xyz"));
        assert!(creds.expires_at.is_some());
        assert!(!creds.is_expired(60));

        let req = captured.lock().await.clone().expect("Captured request");
        assert_eq!(req.method, ProviderHttpMethod::Post);
        let body = req.body.expect("Request body");
        assert!(body.contains("code=fake_auth_code_999"));
        assert!(body.contains("grant_type=authorization_code"));
        assert!(body.contains("code_verifier=test_verifier"));
    }

    #[tokio::test]
    async fn test_google_oauth_state_mismatch_rejection() {
        let expected_state = "correct_state";
        let server = GoogleLoopbackServer::start(0, expected_state, "/oauth2callback")
            .await
            .expect("Server started");
        let port = server.bound_port();

        let client_task = tokio::spawn(async move {
            let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port))
                .await
                .expect("Connected");
            let request = format!(
                "GET /oauth2callback?code=abc&state=wrong_state HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
            );
            stream.write_all(request.as_bytes()).await.expect("Written");
            let mut response = Vec::new();
            stream.read_to_end(&mut response).await.expect("Read");
            let resp_str = String::from_utf8_lossy(&response);
            assert!(resp_str.starts_with("HTTP/1.1 400 Bad Request"));
        });

        let result = server.wait_for_code().await;
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("State parameter mismatch"));
        client_task.await.unwrap();
    }

    #[tokio::test]
    async fn test_google_oauth_refresh_token_roundtrip() {
        let captured = Arc::new(Mutex::new(None));
        let mock_http = MockProviderHttp {
            expected_url: "https://oauth2.googleapis.com/token".to_string(),
            response_status: 200,
            response_body: serde_json::json!({
                "access_token": "ya29.refreshed-token-456",
                "expires_in": 1800,
                "token_type": "Bearer"
            })
            .to_string(),
            captured_request: Arc::clone(&captured),
        };

        let config = GoogleOAuthConfig::new("test-client.apps.googleusercontent.com");
        let creds = refresh_google_token(&mock_http, &config, "1//initial-refresh-token")
            .await
            .expect("Refreshed token");

        assert_eq!(creds.access_token, "ya29.refreshed-token-456");
        // Preserves original refresh token when Google does not return a new one
        assert_eq!(
            creds.refresh_token.as_deref(),
            Some("1//initial-refresh-token")
        );

        let req = captured.lock().await.clone().expect("Captured request");
        assert_eq!(req.method, ProviderHttpMethod::Post);
        let body = req.body.expect("Request body");
        assert!(body.contains("grant_type=refresh_token"));
        assert!(body.contains("refresh_token=1%2F%2Finitial-refresh-token"));
    }

    #[tokio::test]
    async fn test_google_oauth_manual_code_paste_fallback() {
        let captured = Arc::new(Mutex::new(None));
        let mock_http = MockProviderHttp {
            expected_url: "https://oauth2.googleapis.com/token".to_string(),
            response_status: 200,
            response_body: serde_json::json!({
                "access_token": "ya29.manual-paste-token",
                "expires_in": 3600,
                "token_type": "Bearer"
            })
            .to_string(),
            captured_request: Arc::clone(&captured),
        };

        let ui = MockLoginUi {
            auth_url_captured: Arc::new(std::sync::Mutex::new(None)),
            progress_captured: Arc::new(std::sync::Mutex::new(Vec::new())),
            cancelled: AtomicBool::new(false),
            manual_code: Some("manual_code_pasted_by_user".to_string()),
        };

        let config = GoogleOAuthConfig::new("test-client.apps.googleusercontent.com");
        let creds = login_google_oauth(&mock_http, &ui, &config)
            .await
            .expect("Logged in");
        assert_eq!(creds.access_token, "ya29.manual-paste-token");

        let auth_url = ui
            .auth_url_captured
            .lock()
            .unwrap()
            .clone()
            .expect("Captured auth URL");
        assert!(auth_url.contains("client_id=test-client.apps.googleusercontent.com"));
    }

    #[tokio::test]
    async fn test_google_oauth_cancellation() {
        let captured = Arc::new(Mutex::new(None));
        let mock_http = MockProviderHttp {
            expected_url: "https://oauth2.googleapis.com/token".to_string(),
            response_status: 200,
            response_body: "{}".to_string(),
            captured_request: captured,
        };

        let ui = MockLoginUi {
            auth_url_captured: Arc::new(std::sync::Mutex::new(None)),
            progress_captured: Arc::new(std::sync::Mutex::new(Vec::new())),
            cancelled: AtomicBool::new(true), // Pre-cancelled
            manual_code: None,
        };

        let config = GoogleOAuthConfig::new("test-client.apps.googleusercontent.com");
        let result = login_google_oauth(&mock_http, &ui, &config).await;
        assert_eq!(result.err(), Some(LOGIN_CANCELLED.to_string()));
    }
}
