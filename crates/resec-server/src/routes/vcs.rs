//! `OpenCode`-compatible HTTP endpoints for VCS inspection and managed Git worktrees.

use std::path::PathBuf;

use bytes::Bytes;
use http::{Response, StatusCode};
use resec_config::{discover_and_load, DiscoveryOptions, WorktreeConfig};
use resec_core::vcs::{vcs_diff, vcs_snapshot, VcsError};
use resec_core::worktree::{
    create_worktree, list_worktrees, remove_worktree, reset_worktree, CreateWorktreeOptions,
    WorktreeError,
};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::events::ServerEvent;
use crate::routes::{
    body_error_response, error_response, json_response, parse_json_body, AppState, ResponseBody,
};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RemoveWorktreeRequest {
    directory: PathBuf,
    #[serde(default)]
    force: bool,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ResetWorktreeRequest {
    directory: PathBuf,
}

fn load_worktree_config(state: &AppState) -> Option<WorktreeConfig> {
    let options = DiscoveryOptions::from_process_env(&state.config.cwd);
    discover_and_load(&options)
        .ok()
        .and_then(|discovered| discovered.config.worktree)
}

fn map_vcs_error(err: &VcsError) -> Response<ResponseBody> {
    match err {
        VcsError::NotAGitRepo(_) => {
            error_response(StatusCode::BAD_REQUEST, "not_a_git_repo", &err.to_string())
        }
        VcsError::InvalidInput(_) => error_response(
            StatusCode::BAD_REQUEST,
            "invalid_vcs_input",
            &err.to_string(),
        ),
        VcsError::CommandFailed(_) | VcsError::Io(_) => error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "vcs_error",
            &err.to_string(),
        ),
    }
}

fn map_worktree_error(err: &WorktreeError) -> Response<ResponseBody> {
    match err {
        WorktreeError::CannotModifyMainWorktree(_) | WorktreeError::UnmanagedTarget(_) => {
            error_response(
                StatusCode::FORBIDDEN,
                "worktree_forbidden",
                &err.to_string(),
            )
        }
        WorktreeError::NotFound(_) => error_response(
            StatusCode::NOT_FOUND,
            "worktree_not_found",
            &err.to_string(),
        ),
        WorktreeError::AlreadyExists(_) => {
            error_response(StatusCode::CONFLICT, "worktree_exists", &err.to_string())
        }
        WorktreeError::NotAGitRepo(_) | WorktreeError::InvalidInput(_) => error_response(
            StatusCode::BAD_REQUEST,
            "invalid_worktree_request",
            &err.to_string(),
        ),
        WorktreeError::CommandFailed(_) | WorktreeError::Io(_) => error_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "worktree_error",
            &err.to_string(),
        ),
    }
}

fn parse_staged_flag(query: Option<&str>) -> bool {
    query.is_some_and(|raw| {
        url::form_urlencoded::parse(raw.as_bytes())
            .any(|(key, value)| key == "staged" && matches!(value.as_ref(), "1" | "true" | "yes"))
    })
}

fn parse_diff_flag(query: Option<&str>) -> bool {
    query.is_some_and(|raw| {
        url::form_urlencoded::parse(raw.as_bytes())
            .any(|(key, value)| key == "diff" && matches!(value.as_ref(), "1" | "true" | "yes"))
    })
}

pub(crate) async fn get_vcs(state: &AppState, query: Option<&str>) -> Response<ResponseBody> {
    let snapshot = match vcs_snapshot(&state.config.cwd).await {
        Ok(snapshot) => snapshot,
        Err(err) => return map_vcs_error(&err),
    };
    let mut payload = serde_json::to_value(&snapshot).unwrap_or_else(|_| json!({}));
    if snapshot.info.is_git && parse_diff_flag(query) {
        let staged = parse_staged_flag(query);
        match vcs_diff(&state.config.cwd, staged).await {
            Ok(diff) => {
                if let Value::Object(ref mut map) = payload {
                    map.insert("diff".to_string(), Value::String(diff));
                }
            }
            Err(err) => return map_vcs_error(&err),
        }
    }
    json_response(StatusCode::OK, &payload)
}

pub(crate) async fn list_worktrees_handler(state: &AppState) -> Response<ResponseBody> {
    let cfg = load_worktree_config(state);
    match list_worktrees(&state.config.cwd, &state.config.agent_dir, cfg.as_ref()).await {
        Ok(worktrees) => {
            let paths: Vec<String> = worktrees
                .iter()
                .map(|wt| wt.path.to_string_lossy().into_owned())
                .collect();
            json_response(
                StatusCode::OK,
                &json!({
                    "paths": paths,
                    "worktrees": worktrees,
                }),
            )
        }
        Err(err) => map_worktree_error(&err),
    }
}

pub(crate) async fn create_worktree_handler(
    state: &AppState,
    body: &Bytes,
) -> Response<ResponseBody> {
    let parsed = match parse_json_body(body) {
        Ok(Some(val)) => val,
        Ok(None) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "invalid_json",
                "Request body must be JSON containing worktree `name`",
            );
        }
        Err(err) => return body_error_response(err),
    };
    let opts: CreateWorktreeOptions = match serde_json::from_value(parsed) {
        Ok(opts) => opts,
        Err(err) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "invalid_worktree_request",
                &format!("Invalid worktree create payload: {err}"),
            );
        }
    };

    let cfg = load_worktree_config(state);
    match create_worktree(
        &state.config.cwd,
        &state.config.agent_dir,
        cfg.as_ref(),
        &opts,
    )
    .await
    {
        Ok(result) => {
            state.events.publish(ServerEvent::new(
                "worktree.ready",
                json!({
                    "name": result.worktree.name,
                    "directory": result.worktree.path,
                    "branch": result.worktree.branch,
                }),
            ));
            let payload = serde_json::to_value(result).unwrap_or_else(|_| json!({}));
            json_response(StatusCode::OK, &payload)
        }
        Err(err) => map_worktree_error(&err),
    }
}

pub(crate) async fn remove_worktree_handler(
    state: &AppState,
    body: &Bytes,
) -> Response<ResponseBody> {
    let parsed = match parse_json_body(body) {
        Ok(Some(val)) => val,
        Ok(None) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "invalid_json",
                "Request body must be JSON containing worktree `directory`",
            );
        }
        Err(err) => return body_error_response(err),
    };
    let req: RemoveWorktreeRequest = match serde_json::from_value(parsed) {
        Ok(req) => req,
        Err(err) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "invalid_worktree_request",
                &format!("Invalid worktree remove payload: {err}"),
            );
        }
    };

    let cfg = load_worktree_config(state);
    match remove_worktree(
        &state.config.cwd,
        &state.config.agent_dir,
        cfg.as_ref(),
        &req.directory,
        req.force,
    )
    .await
    {
        Ok(()) => {
            state.events.publish(ServerEvent::new(
                "worktree.removed",
                json!({ "directory": req.directory }),
            ));
            json_response(StatusCode::OK, &json!({ "removed": true }))
        }
        Err(err) => map_worktree_error(&err),
    }
}

pub(crate) async fn reset_worktree_handler(
    state: &AppState,
    body: &Bytes,
) -> Response<ResponseBody> {
    let parsed = match parse_json_body(body) {
        Ok(Some(val)) => val,
        Ok(None) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "invalid_json",
                "Request body must be JSON containing worktree `directory`",
            );
        }
        Err(err) => return body_error_response(err),
    };
    let req: ResetWorktreeRequest = match serde_json::from_value(parsed) {
        Ok(req) => req,
        Err(err) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "invalid_worktree_request",
                &format!("Invalid worktree reset payload: {err}"),
            );
        }
    };

    let cfg = load_worktree_config(state);
    match reset_worktree(
        &state.config.cwd,
        &state.config.agent_dir,
        cfg.as_ref(),
        &req.directory,
    )
    .await
    {
        Ok(worktree) => {
            let payload = serde_json::to_value(worktree).unwrap_or_else(|_| json!({}));
            json_response(StatusCode::OK, &payload)
        }
        Err(err) => map_worktree_error(&err),
    }
}
