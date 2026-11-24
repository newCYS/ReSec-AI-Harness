//! Constant-time HTTP Basic authentication and loopback/allowlist CORS enforcement.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use http::header::{
    HeaderMap, HeaderValue, ACCESS_CONTROL_ALLOW_CREDENTIALS, ACCESS_CONTROL_ALLOW_HEADERS,
    ACCESS_CONTROL_ALLOW_METHODS, ACCESS_CONTROL_ALLOW_ORIGIN, AUTHORIZATION, ORIGIN, VARY,
};
use url::Url;

use crate::config::BasicAuthConfig;

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let mut diff = usize::from(a.len() != b.len());
    let max_len = a.len().max(b.len());
    for index in 0..max_len {
        let lhs = a.get(index).copied().unwrap_or(0);
        let rhs = b.get(index).copied().unwrap_or(0);
        diff |= usize::from(lhs ^ rhs);
    }
    diff == 0
}

/// Validate `Authorization: Basic ...` against `expected` when authentication is enabled.
pub(crate) fn check_basic_auth(headers: &HeaderMap, expected: Option<&BasicAuthConfig>) -> bool {
    let Some(expected) = expected else {
        return true;
    };
    let Some(raw) = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let Some(encoded) = raw
        .strip_prefix("Basic ")
        .or_else(|| raw.strip_prefix("basic "))
    else {
        return false;
    };
    let Ok(decoded_bytes) = STANDARD.decode(encoded.trim()) else {
        return false;
    };
    let Ok(decoded) = std::str::from_utf8(&decoded_bytes) else {
        return false;
    };
    let Some((user, pass)) = decoded.split_once(':') else {
        return false;
    };
    let user_ok = constant_time_eq(user.as_bytes(), expected.username.as_bytes());
    let pass_ok = constant_time_eq(pass.as_bytes(), expected.password.as_bytes());
    user_ok && pass_ok
}

fn is_loopback_http_origin(origin: &str) -> bool {
    let Ok(parsed) = Url::parse(origin) else {
        return false;
    };
    if parsed.scheme() != "http"
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return false;
    }
    let path = parsed.path();
    if !path.is_empty() && path != "/" {
        return false;
    }
    matches!(
        parsed.host_str(),
        Some("localhost" | "127.0.0.1" | "[::1]" | "::1")
    )
}

/// Resolve whether the request `Origin` header is permitted (explicit allowlist or HTTP loopback).
pub(crate) fn resolve_cors_origin(headers: &HeaderMap, extra_origins: &[String]) -> Option<String> {
    let origin = headers.get(ORIGIN)?.to_str().ok()?.trim();
    if origin.is_empty() {
        return None;
    }
    if extra_origins.iter().any(|allowed| allowed == origin) || is_loopback_http_origin(origin) {
        Some(origin.to_string())
    } else {
        None
    }
}

/// Attach CORS response headers only when `allowed_origin` matched an allowed origin.
pub(crate) fn apply_cors_headers(headers: &mut HeaderMap, allowed_origin: Option<&str>) {
    headers.insert(VARY, HeaderValue::from_static("Origin"));
    let Some(origin) = allowed_origin else {
        return;
    };
    let Ok(origin_header) = HeaderValue::from_str(origin) else {
        return;
    };
    headers.insert(ACCESS_CONTROL_ALLOW_ORIGIN, origin_header);
    headers.insert(
        ACCESS_CONTROL_ALLOW_CREDENTIALS,
        HeaderValue::from_static("true"),
    );
    headers.insert(
        ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, PATCH, PUT, DELETE, OPTIONS"),
    );
    headers.insert(
        ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static(
            "authorization, content-type, accept, x-resec-directory, x-opencode-directory",
        ),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constant_time_compare_checks_exact_equality() {
        assert!(constant_time_eq(b"secret", b"secret"));
        assert!(!constant_time_eq(b"secret", b"secreX"));
        assert!(!constant_time_eq(b"secret", b"secret2"));
        assert!(!constant_time_eq(b"", b"a"));
    }

    #[test]
    fn cors_allows_loopback_and_allowlist_but_rejects_unlisted_hosts() {
        let mut headers = HeaderMap::new();
        headers.insert(ORIGIN, HeaderValue::from_static("http://127.0.0.1:5173"));
        assert_eq!(
            resolve_cors_origin(&headers, &[]).as_deref(),
            Some("http://127.0.0.1:5173")
        );

        headers.insert(ORIGIN, HeaderValue::from_static("http://[::1]:3000"));
        assert_eq!(
            resolve_cors_origin(&headers, &[]).as_deref(),
            Some("http://[::1]:3000")
        );

        headers.insert(ORIGIN, HeaderValue::from_static("https://evil.example"));
        assert_eq!(resolve_cors_origin(&headers, &[]), None);
        assert_eq!(
            resolve_cors_origin(&headers, &["https://app.example".to_string()]),
            None
        );

        headers.insert(ORIGIN, HeaderValue::from_static("https://app.example"));
        assert_eq!(
            resolve_cors_origin(&headers, &["https://app.example".to_string()]).as_deref(),
            Some("https://app.example")
        );

        headers.insert(
            ORIGIN,
            HeaderValue::from_static("http://user@localhost:8080"),
        );
        assert_eq!(resolve_cors_origin(&headers, &[]), None);
    }

    #[test]
    fn basic_auth_accepts_exact_credentials_and_rejects_mismatches() {
        let cfg = BasicAuthConfig {
            username: "resec".to_string(),
            password: "test-password".to_string(),
        };
        let mut headers = HeaderMap::new();
        assert!(!check_basic_auth(&headers, Some(&cfg)));

        let valid = format!("Basic {}", STANDARD.encode("resec:test-password"));
        headers.insert(AUTHORIZATION, HeaderValue::from_str(&valid).unwrap());
        assert!(check_basic_auth(&headers, Some(&cfg)));

        let wrong = format!("Basic {}", STANDARD.encode("resec:wrong-password"));
        headers.insert(AUTHORIZATION, HeaderValue::from_str(&wrong).unwrap());
        assert!(!check_basic_auth(&headers, Some(&cfg)));
    }
}
