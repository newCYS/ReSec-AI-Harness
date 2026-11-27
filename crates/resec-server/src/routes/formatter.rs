//! `OpenCode`-compatible HTTP endpoints for formatter status and workspace formatting.

use std::path::PathBuf;

use bytes::Bytes;
use http::{Response, StatusCode};
use resec_config::{discover_and_load, DiscoveryOptions};
use resec_core::formatter::{FormatterError, FormatterRegistry};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::routes::{
    body_error_response, error_response, json_response, parse_json_body, AppState, ResponseBody,
};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FormatFileRequest {
    path: PathBuf,
}

fn registry_for_state(state: &AppState) -> FormatterRegistry {
    let options = DiscoveryOptions::from_process_env(&state.config.cwd);
    let cfg = discover_and_load(&options)
        .ok()
        .and_then(|discovered| discovered.config.formatter);
    FormatterRegistry::from_config(state.config.cwd.clone(), cfg.as_ref())
}

fn map_formatter_error(err: &FormatterError) -> Response<ResponseBody> {
    match err {
        FormatterError::OutsideWorkspace(_) => error_response(
            StatusCode::FORBIDDEN,
            "formatter_forbidden_path",
            &err.to_string(),
        ),
        FormatterError::NotFound(_) => error_response(
            StatusCode::NOT_FOUND,
            "formatter_target_not_found",
            &err.to_string(),
        ),
        FormatterError::InvalidInput(_) => error_response(
            StatusCode::BAD_REQUEST,
            "invalid_formatter_request",
            &err.to_string(),
        ),
        FormatterError::ExecutionFailed { .. } => error_response(
            StatusCode::UNPROCESSABLE_ENTITY,
            "formatter_execution_failed",
            &err.to_string(),
        ),
        FormatterError::Io(_) => error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "formatter_io_error",
            &err.to_string(),
        ),
    }
}

pub(crate) fn list_formatters(state: &AppState) -> Response<ResponseBody> {
    let status = registry_for_state(state).status();
    let payload = serde_json::to_value(status).unwrap_or_else(|_| Value::Array(Vec::new()));
    json_response(StatusCode::OK, &payload)
}

pub(crate) async fn format_file_handler(state: &AppState, body: &Bytes) -> Response<ResponseBody> {
    let parsed = match parse_json_body(body) {
        Ok(Some(val)) => val,
        Ok(None) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "invalid_json",
                "Request body must contain JSON `{ \"path\": \"...\" }`",
            );
        }
        Err(err) => return body_error_response(err),
    };
    let req: FormatFileRequest = match serde_json::from_value(parsed) {
        Ok(req) => req,
        Err(err) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "invalid_formatter_request",
                &format!("Invalid format request payload: {err}"),
            );
        }
    };

    let registry = registry_for_state(state);
    match registry.format_file(&req.path).await {
        Ok(outcome) => {
            let payload = serde_json::to_value(outcome).unwrap_or_else(|_| json!({}));
            json_response(StatusCode::OK, &payload)
        }
        Err(err) => map_formatter_error(&err),
    }
}
