//! Session lifecycle, messaging, prompt submission, abort, fork, and diff endpoints.

use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, Response, StatusCode};
use serde_json::{json, Map, Value};

use crate::events::ServerEvent;
use crate::routes::{
    body_error_response, error_response, json_response, no_content_response, parse_json_body,
    AppState, ResponseBody,
};

const COMMAND_TIMEOUT: Duration = Duration::from_secs(30);
const PROMPT_WAIT_TIMEOUT: Duration = Duration::from_secs(300);

fn normalize_session_summary(summary: &Value, default_directory: &str) -> Value {
    let id = summary
        .get("id")
        .or_else(|| summary.get("activeSessionId"))
        .or_else(|| summary.get("sessionId"))
        .and_then(Value::as_str)
        .unwrap_or_default();
    let title = summary
        .get("sessionName")
        .or_else(|| summary.get("name"))
        .or_else(|| summary.get("title"))
        .or_else(|| summary.get("firstMessage"))
        .and_then(Value::as_str)
        .map(str::to_string);
    let directory = summary
        .get("cwd")
        .or_else(|| summary.get("directory"))
        .and_then(Value::as_str)
        .unwrap_or(default_directory);
    let is_busy = summary
        .get("isStreaming")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        || summary
            .get("isCompacting")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        || summary.get("activity").and_then(Value::as_str) == Some("working");
    let created = summary.get("created").cloned().unwrap_or(Value::Null);
    let updated = summary
        .get("lastActivityAt")
        .or_else(|| summary.get("modified"))
        .cloned()
        .unwrap_or_else(|| created.clone());
    json!({
        "id": id,
        "title": title,
        "directory": directory,
        "sessionFile": summary.get("sessionFile").cloned().unwrap_or(Value::Null),
        "status": if is_busy { "busy" } else { "idle" },
        "time": {
            "created": created,
            "updated": updated,
        },
        "usage": summary.get("usage").cloned().unwrap_or(Value::Null),
    })
}

fn daemon_failure_response(response: &Value) -> Response<ResponseBody> {
    let msg = response
        .get("error")
        .and_then(Value::as_str)
        .unwrap_or("Daemon command failed");
    let lower = msg.to_ascii_lowercase();
    if lower.contains("unknown active session")
        || lower.contains("not found")
        || lower.contains("does not exist")
    {
        error_response(StatusCode::NOT_FOUND, "session_not_found", msg)
    } else if lower.contains("cannot be empty")
        || lower.contains("invalid")
        || lower.contains("unavailable")
    {
        error_response(StatusCode::BAD_REQUEST, "bad_request", msg)
    } else {
        error_response(StatusCode::BAD_GATEWAY, "daemon_error", msg)
    }
}

fn bridge_failure_response(err: &anyhow::Error) -> Response<ResponseBody> {
    let msg = err.to_string();
    let lower = msg.to_ascii_lowercase();
    if lower.contains("unknown active session") || lower.contains("not found") {
        error_response(StatusCode::NOT_FOUND, "session_not_found", &msg)
    } else {
        error_response(StatusCode::BAD_GATEWAY, "daemon_unavailable", &msg)
    }
}

fn extract_prompt_text(body: &Value) -> Option<String> {
    if let Some(parts) = body.get("parts").and_then(Value::as_array) {
        let mut combined = String::new();
        for part in parts {
            let is_text = part
                .get("type")
                .and_then(Value::as_str)
                .is_none_or(|kind| kind == "text");
            if is_text {
                if let Some(text) = part.get("text").and_then(Value::as_str) {
                    if !combined.is_empty() && !text.is_empty() {
                        combined.push('\n');
                    }
                    combined.push_str(text);
                }
            }
        }
        if !combined.trim().is_empty() {
            return Some(combined);
        }
    }
    body.get("message")
        .and_then(Value::as_str)
        .filter(|text| !text.trim().is_empty())
        .map(str::to_string)
}

fn normalize_message_row(session_id: &str, message: &Value) -> Value {
    let role = message
        .get("role")
        .and_then(Value::as_str)
        .unwrap_or("assistant");
    let parts = match message.get("content") {
        Some(Value::String(text)) => vec![json!({ "type": "text", "text": text })],
        Some(Value::Array(blocks)) => blocks.clone(),
        _ => Vec::new(),
    };
    json!({
        "info": {
            "id": message.get("id").cloned().unwrap_or(Value::Null),
            "sessionID": session_id,
            "role": role,
            "timestamp": message.get("timestamp").cloned().unwrap_or(Value::Null),
        },
        "parts": parts,
    })
}

pub(crate) async fn list_sessions(state: &AppState, query: Option<&str>) -> Response<ResponseBody> {
    let all = query.is_some_and(|q| {
        q.split('&')
            .any(|pair| pair == "all=true" || pair == "all=1")
    });
    let sessions_dir = state
        .config
        .effective_sessions_dir()
        .to_string_lossy()
        .to_string();
    let resp = match state
        .bridge
        .request(
            json!({
                "type": "list",
                "all": all,
                "cwd": state.config.cwd.to_string_lossy(),
                "sessionDir": sessions_dir,
            }),
            COMMAND_TIMEOUT,
        )
        .await
    {
        Ok(resp) => resp,
        Err(error) => return bridge_failure_response(&error),
    };
    if resp.get("success").and_then(Value::as_bool) != Some(true) {
        return daemon_failure_response(&resp);
    }
    let default_dir = state.config.cwd.to_string_lossy().to_string();
    let rows = resp["data"]["sessions"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .map(|item| normalize_session_summary(item, &default_dir))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    json_response(StatusCode::OK, &Value::Array(rows))
}

pub(crate) async fn session_status(state: &AppState) -> Response<ResponseBody> {
    let resp = match state
        .bridge
        .request(json!({ "type": "list" }), COMMAND_TIMEOUT)
        .await
    {
        Ok(resp) => resp,
        Err(error) => return bridge_failure_response(&error),
    };
    if resp.get("success").and_then(Value::as_bool) != Some(true) {
        return daemon_failure_response(&resp);
    }
    let default_dir = state.config.cwd.to_string_lossy().to_string();
    let mut map = Map::new();
    if let Some(items) = resp["data"]["sessions"].as_array() {
        for item in items {
            let normalized = normalize_session_summary(item, &default_dir);
            if let Some(id) = normalized.get("id").and_then(Value::as_str) {
                if !id.is_empty() {
                    let status = normalized
                        .get("status")
                        .and_then(Value::as_str)
                        .unwrap_or("idle");
                    map.insert(id.to_string(), json!({ "type": status }));
                }
            }
        }
    }
    json_response(StatusCode::OK, &Value::Object(map))
}

pub(crate) async fn create_session(
    state: &AppState,
    headers: &HeaderMap,
    body: &Bytes,
) -> Response<ResponseBody> {
    let parsed = match parse_json_body(body) {
        Ok(val) => val.unwrap_or_else(|| json!({})),
        Err(err) => return body_error_response(err),
    };
    if !parsed.is_object() {
        return error_response(
            StatusCode::BAD_REQUEST,
            "invalid_body",
            "Request body must be a JSON object",
        );
    }
    let directory = parsed
        .get("directory")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .or_else(|| {
            headers
                .get("x-resec-directory")
                .or_else(|| headers.get("x-opencode-directory"))
                .and_then(|v| v.to_str().ok())
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        })
        .unwrap_or_else(|| state.config.cwd.to_string_lossy().to_string());

    let mut cfg = Map::new();
    cfg.insert("cwd".to_string(), json!(directory));
    cfg.insert(
        "sessionDir".to_string(),
        json!(state.config.effective_sessions_dir().to_string_lossy()),
    );
    for key in ["provider", "model", "script"] {
        if let Some(value) = parsed.get(key) {
            cfg.insert(key.to_string(), value.clone());
        }
    }
    let mut create_cmd = Map::new();
    create_cmd.insert("type".to_string(), json!("create"));
    create_cmd.insert("config".to_string(), Value::Object(cfg));
    if let Some(name) = parsed
        .get("title")
        .or_else(|| parsed.get("name"))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
    {
        create_cmd.insert("name".to_string(), json!(name));
    }

    let resp = match state
        .bridge
        .request(Value::Object(create_cmd), COMMAND_TIMEOUT)
        .await
    {
        Ok(resp) => resp,
        Err(error) => return bridge_failure_response(&error),
    };
    if resp.get("success").and_then(Value::as_bool) != Some(true) {
        return daemon_failure_response(&resp);
    }
    let normalized = normalize_session_summary(&resp["data"], &directory);
    if let Some(id) = normalized.get("id").and_then(Value::as_str) {
        if !id.is_empty() {
            let _ = state.bridge.ensure_attached(id).await;
        }
    }
    state.events.publish(ServerEvent::new(
        "session.created",
        json!({ "info": normalized }),
    ));
    json_response(StatusCode::OK, &normalized)
}

pub(crate) async fn get_session(state: &AppState, session_id: &str) -> Response<ResponseBody> {
    let resp = match state
        .bridge
        .request(
            json!({
                "type": "get_state",
                "activeSessionId": session_id,
            }),
            COMMAND_TIMEOUT,
        )
        .await
    {
        Ok(resp) => resp,
        Err(error) => return bridge_failure_response(&error),
    };
    if resp.get("success").and_then(Value::as_bool) != Some(true) {
        return daemon_failure_response(&resp);
    }
    let default_dir = state.config.cwd.to_string_lossy().to_string();
    json_response(
        StatusCode::OK,
        &normalize_session_summary(&resp["data"], &default_dir),
    )
}

pub(crate) async fn rename_session(
    state: &AppState,
    session_id: &str,
    body: &Bytes,
) -> Response<ResponseBody> {
    let parsed = match parse_json_body(body) {
        Ok(Some(val)) => val,
        Ok(None) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "invalid_body",
                "Expected JSON body with title or name",
            )
        }
        Err(err) => return body_error_response(err),
    };
    let Some(new_name) = parsed
        .get("title")
        .or_else(|| parsed.get("name"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return error_response(
            StatusCode::BAD_REQUEST,
            "invalid_title",
            "Missing non-empty 'title' or 'name' string",
        );
    };
    let resp = match state
        .bridge
        .request(
            json!({
                "type": "rename",
                "activeSessionId": session_id,
                "name": new_name,
            }),
            COMMAND_TIMEOUT,
        )
        .await
    {
        Ok(resp) => resp,
        Err(error) => return bridge_failure_response(&error),
    };
    if resp.get("success").and_then(Value::as_bool) != Some(true) {
        return daemon_failure_response(&resp);
    }
    let state_resp = state
        .bridge
        .request(
            json!({
                "type": "get_state",
                "activeSessionId": session_id,
            }),
            COMMAND_TIMEOUT,
        )
        .await;
    let default_dir = state.config.cwd.to_string_lossy().to_string();
    let info = match state_resp {
        Ok(ref s) if s.get("success").and_then(Value::as_bool) == Some(true) => {
            normalize_session_summary(&s["data"], &default_dir)
        }
        _ => json!({
            "id": session_id,
            "title": new_name,
            "directory": default_dir,
        }),
    };
    state
        .events
        .publish(ServerEvent::new("session.updated", json!({ "info": info })));
    json_response(StatusCode::OK, &info)
}

pub(crate) async fn delete_session(state: &AppState, session_id: &str) -> Response<ResponseBody> {
    let resp = match state
        .bridge
        .request(
            json!({
                "type": "kill",
                "activeSessionId": session_id,
            }),
            COMMAND_TIMEOUT,
        )
        .await
    {
        Ok(resp) => resp,
        Err(error) => return bridge_failure_response(&error),
    };
    if resp.get("success").and_then(Value::as_bool) != Some(true) {
        return daemon_failure_response(&resp);
    }
    state.bridge.forget_attached(session_id).await;
    state.events.publish(ServerEvent::new(
        "session.deleted",
        json!({ "info": { "id": session_id } }),
    ));
    json_response(StatusCode::OK, &json!(true))
}

pub(crate) async fn list_messages(state: &AppState, session_id: &str) -> Response<ResponseBody> {
    let resp = match state
        .bridge
        .request(
            json!({
                "type": "get_messages",
                "activeSessionId": session_id,
            }),
            COMMAND_TIMEOUT,
        )
        .await
    {
        Ok(resp) => resp,
        Err(error) => return bridge_failure_response(&error),
    };
    if resp.get("success").and_then(Value::as_bool) != Some(true) {
        return daemon_failure_response(&resp);
    }
    let rows = resp["data"]["messages"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .map(|msg| normalize_message_row(session_id, msg))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    json_response(StatusCode::OK, &Value::Array(rows))
}

pub(crate) async fn post_message(
    state: &AppState,
    session_id: &str,
    body: &Bytes,
) -> Response<ResponseBody> {
    let parsed = match parse_json_body(body) {
        Ok(Some(val)) => val,
        Ok(None) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "invalid_body",
                "Expected JSON body with 'parts' or 'message'",
            )
        }
        Err(err) => return body_error_response(err),
    };
    let Some(prompt_text) = extract_prompt_text(&parsed) else {
        return error_response(
            StatusCode::BAD_REQUEST,
            "empty_prompt",
            "Prompt text must not be empty",
        );
    };
    if let Err(error) = state.bridge.ensure_attached(session_id).await {
        return bridge_failure_response(&error);
    }
    let resp = match state
        .bridge
        .request(
            json!({
                "type": "prompt_and_wait",
                "activeSessionId": session_id,
                "message": prompt_text,
            }),
            PROMPT_WAIT_TIMEOUT,
        )
        .await
    {
        Ok(resp) => resp,
        Err(error) => return bridge_failure_response(&error),
    };
    if resp.get("success").and_then(Value::as_bool) != Some(true) {
        return daemon_failure_response(&resp);
    }
    let reply = match state
        .bridge
        .request(
            json!({
                "type": "get_last_assistant_text",
                "activeSessionId": session_id,
            }),
            COMMAND_TIMEOUT,
        )
        .await
    {
        Ok(r) if r.get("success").and_then(Value::as_bool) == Some(true) => {
            r["data"]["text"].as_str().unwrap_or_default().to_string()
        }
        _ => String::new(),
    };
    json_response(
        StatusCode::OK,
        &json!({
            "info": {
                "sessionID": session_id,
                "role": "assistant",
            },
            "parts": [{ "type": "text", "text": reply }],
        }),
    )
}

pub(crate) async fn prompt_async(
    state: &AppState,
    session_id: &str,
    body: &Bytes,
) -> Response<ResponseBody> {
    let parsed = match parse_json_body(body) {
        Ok(Some(val)) => val,
        Ok(None) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "invalid_body",
                "Expected JSON body with 'parts' or 'message'",
            )
        }
        Err(err) => return body_error_response(err),
    };
    let Some(prompt_text) = extract_prompt_text(&parsed) else {
        return error_response(
            StatusCode::BAD_REQUEST,
            "empty_prompt",
            "Prompt text must not be empty",
        );
    };
    if let Err(error) = state.bridge.ensure_attached(session_id).await {
        return bridge_failure_response(&error);
    }
    let resp = match state
        .bridge
        .request(
            json!({
                "type": "prompt",
                "activeSessionId": session_id,
                "message": prompt_text,
            }),
            COMMAND_TIMEOUT,
        )
        .await
    {
        Ok(resp) => resp,
        Err(error) => return bridge_failure_response(&error),
    };
    if resp.get("success").and_then(Value::as_bool) != Some(true) {
        return daemon_failure_response(&resp);
    }
    no_content_response()
}

pub(crate) async fn abort_session(state: &AppState, session_id: &str) -> Response<ResponseBody> {
    let resp = match state
        .bridge
        .request(
            json!({
                "type": "abort",
                "activeSessionId": session_id,
            }),
            COMMAND_TIMEOUT,
        )
        .await
    {
        Ok(resp) => resp,
        Err(error) => return bridge_failure_response(&error),
    };
    if resp.get("success").and_then(Value::as_bool) != Some(true) {
        return daemon_failure_response(&resp);
    }
    json_response(StatusCode::OK, &json!(true))
}

async fn fork_session_file_on_disk(
    source_file: std::path::PathBuf,
    target_cwd: String,
    sessions_dir: std::path::PathBuf,
) -> Result<std::path::PathBuf, Box<Response<ResponseBody>>> {
    let join_res = tokio::task::spawn_blocking(move || {
        std::fs::create_dir_all(&sessions_dir).map_err(|error| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "fork_failed",
                format!("Failed to create sessions directory: {error}"),
            )
        })?;
        let mut source = resec_daemon::session_store::SessionFile::open(&source_file)
            .map_err(|error| (StatusCode::BAD_REQUEST, "fork_failed", format!("{error:#}")))?;
        if !target_cwd.trim().is_empty() {
            source.header.cwd = target_cwd;
        }
        let path = if let Some(leaf_id) = source.leaf_id().map(str::to_string) {
            let forked = source
                .create_branched_file(&leaf_id, &sessions_dir)
                .map_err(|error| {
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "fork_failed",
                        format!("{error:#}"),
                    )
                })?;
            forked.path
        } else {
            let source_str = source_file.to_string_lossy().to_string();
            let depth = u32::try_from(source.header.rlm_depth.unwrap_or(0)).unwrap_or(0);
            let mut empty_fork = resec_daemon::session_store::SessionFile::create(
                &source.header.cwd,
                Some(&source_str),
                depth,
            );
            empty_fork.path = sessions_dir.join(resec_daemon::session_store::session_file_name(
                empty_fork.session_id(),
            ));
            empty_fork.rewrite().map_err(|error| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "fork_failed",
                    format!("{error:#}"),
                )
            })?;
            empty_fork.path
        };
        Ok::<std::path::PathBuf, (StatusCode, &'static str, String)>(path)
    })
    .await;

    match join_res {
        Ok(Ok(path)) => Ok(path),
        Ok(Err((status, code, message))) => Err(Box::new(error_response(status, code, &message))),
        Err(error) => Err(Box::new(error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "fork_failed",
            &format!("Fork task failed: {error}"),
        ))),
    }
}

async fn create_forked_worker_session(
    state: &AppState,
    forked_path: &std::path::Path,
    directory: &str,
    parsed: &Value,
) -> Response<ResponseBody> {
    let mut cfg = Map::new();
    cfg.insert("cwd".to_string(), json!(directory));
    cfg.insert(
        "sessionDir".to_string(),
        json!(state.config.effective_sessions_dir().to_string_lossy()),
    );
    for key in ["provider", "model", "script"] {
        if let Some(value) = parsed.get(key) {
            cfg.insert(key.to_string(), value.clone());
        }
    }
    let requested_title = parsed
        .get("title")
        .or_else(|| parsed.get("name"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let mut create_cmd = Map::new();
    create_cmd.insert("type".to_string(), json!("create"));
    create_cmd.insert(
        "sessionPath".to_string(),
        json!(forked_path.to_string_lossy()),
    );
    create_cmd.insert("config".to_string(), Value::Object(cfg));
    if let Some(title) = &requested_title {
        create_cmd.insert("name".to_string(), json!(title));
    }

    let create_resp = match state
        .bridge
        .request(Value::Object(create_cmd), COMMAND_TIMEOUT)
        .await
    {
        Ok(resp) => resp,
        Err(error) => return bridge_failure_response(&error),
    };
    if create_resp.get("success").and_then(Value::as_bool) != Some(true) {
        return daemon_failure_response(&create_resp);
    }
    let mut normalized = normalize_session_summary(&create_resp["data"], directory);
    let new_id = normalized["id"].as_str().unwrap_or_default().to_string();
    if let Some(title) = requested_title.filter(|title| {
        !new_id.is_empty()
            && normalized.get("title").and_then(Value::as_str) != Some(title.as_str())
    }) {
        let rename_resp = match state
            .bridge
            .request(
                json!({
                    "type": "rename",
                    "activeSessionId": new_id,
                    "name": title,
                }),
                COMMAND_TIMEOUT,
            )
            .await
        {
            Ok(resp) => resp,
            Err(error) => return bridge_failure_response(&error),
        };
        if rename_resp.get("success").and_then(Value::as_bool) != Some(true) {
            return daemon_failure_response(&rename_resp);
        }
        normalized["title"] = json!(title);
    }
    if !new_id.is_empty() {
        let _ = state.bridge.ensure_attached(&new_id).await;
    }
    state.events.publish(ServerEvent::new(
        "session.created",
        json!({ "info": normalized }),
    ));
    json_response(StatusCode::OK, &normalized)
}

async fn fork_whole_session(
    state: &AppState,
    session_id: &str,
    parsed: &Value,
) -> Response<ResponseBody> {
    let state_resp = match state
        .bridge
        .request(
            json!({
                "type": "get_state",
                "activeSessionId": session_id,
            }),
            COMMAND_TIMEOUT,
        )
        .await
    {
        Ok(resp) => resp,
        Err(error) => return bridge_failure_response(&error),
    };
    if state_resp.get("success").and_then(Value::as_bool) != Some(true) {
        return daemon_failure_response(&state_resp);
    }
    let Some(source_file) = state_resp["data"]["sessionFile"]
        .as_str()
        .filter(|path| !path.trim().is_empty())
        .map(std::path::PathBuf::from)
    else {
        return error_response(
            StatusCode::BAD_REQUEST,
            "session_unforkable",
            "Session has no persisted file to fork",
        );
    };
    let directory = parsed
        .get("directory")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .or_else(|| state_resp["data"]["cwd"].as_str().filter(|s| !s.is_empty()))
        .map_or_else(
            || state.config.cwd.to_string_lossy().to_string(),
            str::to_string,
        );
    let forked_path = match fork_session_file_on_disk(
        source_file,
        directory.clone(),
        state.config.effective_sessions_dir(),
    )
    .await
    {
        Ok(path) => path,
        Err(resp) => return *resp,
    };
    create_forked_worker_session(state, &forked_path, &directory, parsed).await
}

pub(crate) async fn fork_session(
    state: &AppState,
    session_id: &str,
    body: &Bytes,
) -> Response<ResponseBody> {
    let parsed = match parse_json_body(body) {
        Ok(Some(val)) => val,
        Ok(None) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "invalid_body",
                "Expected JSON body with 'messageID', 'entryId', or 'wholeSession'",
            )
        }
        Err(err) => return body_error_response(err),
    };
    if parsed.get("wholeSession").and_then(Value::as_bool) == Some(true) {
        return fork_whole_session(state, session_id, &parsed).await;
    }
    let Some(entry_id) = parsed
        .get("messageID")
        .or_else(|| parsed.get("entryId"))
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
    else {
        return error_response(
            StatusCode::BAD_REQUEST,
            "missing_entry_id",
            "Expected non-empty 'messageID' or 'entryId'",
        );
    };
    let resp = match state
        .bridge
        .request(
            json!({
                "type": "fork",
                "activeSessionId": session_id,
                "entryId": entry_id,
            }),
            COMMAND_TIMEOUT,
        )
        .await
    {
        Ok(resp) => resp,
        Err(error) => return bridge_failure_response(&error),
    };
    if resp.get("success").and_then(Value::as_bool) != Some(true) {
        return daemon_failure_response(&resp);
    }
    json_response(StatusCode::OK, &resp["data"])
}

pub(crate) async fn session_diff(state: &AppState, session_id: &str) -> Response<ResponseBody> {
    let resp = match state
        .bridge
        .request(
            json!({
                "type": "get_state",
                "activeSessionId": session_id,
            }),
            COMMAND_TIMEOUT,
        )
        .await
    {
        Ok(resp) => resp,
        Err(error) => return bridge_failure_response(&error),
    };
    if resp.get("success").and_then(Value::as_bool) != Some(true) {
        return daemon_failure_response(&resp);
    }
    json_response(StatusCode::OK, &json!([]))
}
