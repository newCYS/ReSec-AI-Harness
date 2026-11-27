//! `OpenCode`-compatible HTTP endpoints for interactive PTY / shell sessions.

use base64::Engine as _;
use bytes::Bytes;
use http::{Response, StatusCode};
use resec_core::pty::{PtyCreateInput, PtyError, PtyUpdateInput};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::routes::{
    body_error_response, error_response, json_response, parse_json_body, AppState, ResponseBody,
};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct WritePtyInputRequest {
    #[serde(default)]
    data: Option<String>,
    #[serde(default)]
    data_base64: Option<String>,
}

fn map_pty_error(err: &PtyError) -> Response<ResponseBody> {
    match err {
        PtyError::NotFound(_) => {
            error_response(StatusCode::NOT_FOUND, "pty_not_found", &err.to_string())
        }
        PtyError::ForbiddenCwd(_) => {
            error_response(StatusCode::FORBIDDEN, "pty_forbidden_cwd", &err.to_string())
        }
        PtyError::AlreadyExited(_) => {
            error_response(StatusCode::CONFLICT, "pty_exited", &err.to_string())
        }
        PtyError::InvalidInput(_) => error_response(
            StatusCode::BAD_REQUEST,
            "invalid_pty_request",
            &err.to_string(),
        ),
        PtyError::Spawn(_) | PtyError::Io(_) => error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "pty_error",
            &err.to_string(),
        ),
    }
}

fn parse_cursor_query(query: Option<&str>) -> Result<Option<u64>, String> {
    let Some(raw) = query else {
        return Ok(None);
    };
    for (key, value) in url::form_urlencoded::parse(raw.as_bytes()) {
        if key == "cursor" && !value.is_empty() {
            let parsed = value
                .parse::<u64>()
                .map_err(|err| format!("invalid cursor query `{value}`: {err}"))?;
            return Ok(Some(parsed));
        }
    }
    Ok(None)
}

pub(crate) fn list_pty(state: &AppState) -> Response<ResponseBody> {
    let list = state.pty.list();
    let body = serde_json::to_value(list).unwrap_or_else(|_| Value::Array(Vec::new()));
    json_response(StatusCode::OK, &body)
}

pub(crate) async fn create_pty(state: &AppState, body: &Bytes) -> Response<ResponseBody> {
    let input: PtyCreateInput = match parse_json_body(body) {
        Ok(Some(val)) => match serde_json::from_value(val) {
            Ok(parsed) => parsed,
            Err(err) => {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_pty_request",
                    &format!("Invalid PTY creation payload: {err}"),
                );
            }
        },
        Ok(None) => PtyCreateInput::default(),
        Err(err) => return body_error_response(err),
    };

    match state.pty.create(input).await {
        Ok(info) => {
            let payload = serde_json::to_value(info).unwrap_or_else(|_| json!({}));
            json_response(StatusCode::OK, &payload)
        }
        Err(err) => map_pty_error(&err),
    }
}

pub(crate) fn get_pty(state: &AppState, id: &str) -> Response<ResponseBody> {
    match state.pty.get(id) {
        Ok(info) => {
            let payload = serde_json::to_value(info).unwrap_or_else(|_| json!({}));
            json_response(StatusCode::OK, &payload)
        }
        Err(err) => map_pty_error(&err),
    }
}

pub(crate) fn update_pty(state: &AppState, id: &str, body: &Bytes) -> Response<ResponseBody> {
    let parsed = match parse_json_body(body) {
        Ok(Some(val)) => val,
        Ok(None) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "invalid_json",
                "Request body must contain PTY update fields",
            );
        }
        Err(err) => return body_error_response(err),
    };
    let update: PtyUpdateInput = match serde_json::from_value(parsed) {
        Ok(update) => update,
        Err(err) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "invalid_pty_request",
                &format!("Invalid PTY update payload: {err}"),
            );
        }
    };
    match state.pty.update(id, &update) {
        Ok(info) => {
            let payload = serde_json::to_value(info).unwrap_or_else(|_| json!({}));
            json_response(StatusCode::OK, &payload)
        }
        Err(err) => map_pty_error(&err),
    }
}

pub(crate) async fn remove_pty(state: &AppState, id: &str) -> Response<ResponseBody> {
    match state.pty.remove(id).await {
        Ok(()) => json_response(StatusCode::OK, &json!({ "removed": true })),
        Err(err) => map_pty_error(&err),
    }
}

pub(crate) async fn write_pty_input(
    state: &AppState,
    id: &str,
    body: &Bytes,
) -> Response<ResponseBody> {
    let parsed = match parse_json_body(body) {
        Ok(Some(val)) => val,
        Ok(None) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "invalid_json",
                "Request body must contain `data` or `dataBase64`",
            );
        }
        Err(err) => return body_error_response(err),
    };
    let req: WritePtyInputRequest = match serde_json::from_value(parsed) {
        Ok(req) => req,
        Err(err) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "invalid_pty_request",
                &format!("Invalid PTY input payload: {err}"),
            );
        }
    };
    let payload_bytes = match (req.data, req.data_base64) {
        (Some(_), Some(_)) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "invalid_pty_request",
                "Request must provide either `data` or `dataBase64`, not both",
            );
        }
        (None, Some(b64)) => match base64::engine::general_purpose::STANDARD.decode(b64.as_bytes())
        {
            Ok(bytes) => bytes,
            Err(err) => {
                return error_response(
                    StatusCode::BAD_REQUEST,
                    "invalid_pty_request",
                    &format!("Invalid base64 PTY input: {err}"),
                );
            }
        },
        (Some(text), None) => text.into_bytes(),
        (None, None) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "invalid_pty_request",
                "Request must provide `data` or `dataBase64`",
            );
        }
    };

    match state.pty.write_input(id, &payload_bytes).await {
        Ok(written) => json_response(StatusCode::OK, &json!({ "written": written })),
        Err(err) => map_pty_error(&err),
    }
}

pub(crate) fn read_pty_output(
    state: &AppState,
    id: &str,
    query: Option<&str>,
) -> Response<ResponseBody> {
    let cursor = match parse_cursor_query(query) {
        Ok(cursor) => cursor,
        Err(msg) => return error_response(StatusCode::BAD_REQUEST, "invalid_pty_cursor", &msg),
    };
    match state.pty.read_output(id, cursor) {
        Ok(slice) => {
            let payload = serde_json::to_value(slice).unwrap_or_else(|_| json!({}));
            json_response(StatusCode::OK, &payload)
        }
        Err(err) => map_pty_error(&err),
    }
}
