//! Shared application state, JSON/error response builders, and bounded request body reading.

use std::convert::Infallible;
use std::sync::Arc;

use bytes::Bytes;
use http::header::CONTENT_TYPE;
use http::{HeaderValue, Response, StatusCode};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Empty, Full};
use serde_json::{json, Value};
use tokio_util::sync::CancellationToken;

use crate::bridge::DaemonBridge;
use crate::config::ServerConfig;
use crate::events::EventBus;
use resec_core::mcp::McpClientManager;
use resec_core::pty::PtyManager;

pub(crate) mod formatter;
pub(crate) mod mcp;
pub(crate) mod meta;
pub(crate) mod plugin;
pub(crate) mod pty;
pub(crate) mod session;
pub(crate) mod sse;
pub(crate) mod vcs;

pub(crate) type ResponseBody = BoxBody<Bytes, Infallible>;

#[derive(Clone)]
pub(crate) struct AppState {
    pub(crate) config: ServerConfig,
    pub(crate) bridge: DaemonBridge,
    pub(crate) events: EventBus,
    pub(crate) mcp: Arc<McpClientManager>,
    pub(crate) pty: Arc<PtyManager>,
    pub(crate) shutdown: CancellationToken,
    pub(crate) version: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BodyReadError {
    InvalidJson,
}

pub(crate) fn json_response(status: StatusCode, body: &Value) -> Response<ResponseBody> {
    let encoded = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    let mut response = Response::new(Full::new(Bytes::from(encoded)).boxed());
    *response.status_mut() = status;
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    response
}

pub(crate) fn error_response(
    status: StatusCode,
    code: &str,
    message: &str,
) -> Response<ResponseBody> {
    json_response(
        status,
        &json!({
            "error": {
                "code": code,
                "message": message,
            }
        }),
    )
}

pub(crate) fn no_content_response() -> Response<ResponseBody> {
    let mut response = Response::new(Empty::new().boxed());
    *response.status_mut() = StatusCode::NO_CONTENT;
    response
}

pub(crate) fn parse_json_body(body: &Bytes) -> Result<Option<Value>, BodyReadError> {
    if body.is_empty() || body.iter().all(u8::is_ascii_whitespace) {
        return Ok(None);
    }
    let value: Value = serde_json::from_slice(body).map_err(|_| BodyReadError::InvalidJson)?;
    Ok(Some(value))
}

pub(crate) fn body_error_response(err: BodyReadError) -> Response<ResponseBody> {
    match err {
        BodyReadError::InvalidJson => error_response(
            StatusCode::BAD_REQUEST,
            "invalid_json",
            "Request body must be valid JSON",
        ),
    }
}
