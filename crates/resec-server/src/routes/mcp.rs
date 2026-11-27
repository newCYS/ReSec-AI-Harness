//! `OpenCode`-compatible HTTP endpoints for MCP server status, registration,
//! connect/disconnect lifecycle, tool listing, and auth credential removal.

use bytes::Bytes;
use http::{Response, StatusCode};
use resec_core::mcp::{is_valid_mcp_server_name, McpClientError, McpServerSpec};
use serde::Deserialize;
use serde_json::json;

use crate::events::ServerEvent;
use crate::routes::{
    body_error_response, error_response, json_response, parse_json_body, AppState, ResponseBody,
};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AddMcpRequest {
    name: String,
    config: resec_config::McpServerConfig,
}

pub(crate) async fn list_mcp(state: &AppState) -> Response<ResponseBody> {
    let statuses = state.mcp.status().await;
    let body = serde_json::to_value(statuses).unwrap_or_else(|_| json!({}));
    json_response(StatusCode::OK, &body)
}

pub(crate) async fn add_mcp(state: &AppState, body: &Bytes) -> Response<ResponseBody> {
    let parsed = match parse_json_body(body) {
        Ok(Some(val)) => val,
        Ok(None) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "invalid_json",
                "Request body must contain JSON object with `name` and `config`",
            );
        }
        Err(err) => return body_error_response(err),
    };
    let req: AddMcpRequest = match serde_json::from_value(parsed) {
        Ok(req) => req,
        Err(err) => {
            return error_response(
                StatusCode::BAD_REQUEST,
                "invalid_mcp_config",
                &format!("Invalid MCP server registration payload: {err}"),
            );
        }
    };
    if !is_valid_mcp_server_name(&req.name) {
        return error_response(
            StatusCode::BAD_REQUEST,
            "invalid_mcp_name",
            "MCP server name must match ^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$",
        );
    }

    let spec = McpServerSpec::from_config(&req.config, None);
    if let Err(err) = state.mcp.add_or_update(req.name.clone(), spec).await {
        return error_response(
            StatusCode::BAD_REQUEST,
            "invalid_mcp_config",
            &err.to_string(),
        );
    }

    state.events.publish(ServerEvent::new(
        "mcp.tools.changed",
        json!({ "name": req.name }),
    ));
    list_mcp(state).await
}

pub(crate) async fn connect_mcp(state: &AppState, name: &str) -> Response<ResponseBody> {
    if !is_valid_mcp_server_name(name) {
        return error_response(
            StatusCode::BAD_REQUEST,
            "invalid_mcp_name",
            "Invalid MCP server name",
        );
    }
    let Some(status) = state.mcp.connect(name).await else {
        return error_response(
            StatusCode::NOT_FOUND,
            "mcp_not_found",
            &format!("MCP server `{name}` is not configured"),
        );
    };
    state.events.publish(ServerEvent::new(
        "mcp.tools.changed",
        json!({ "name": name }),
    ));
    let body = serde_json::to_value(status).unwrap_or_else(|_| json!({}));
    json_response(StatusCode::OK, &body)
}

pub(crate) async fn disconnect_mcp(state: &AppState, name: &str) -> Response<ResponseBody> {
    if !is_valid_mcp_server_name(name) {
        return error_response(
            StatusCode::BAD_REQUEST,
            "invalid_mcp_name",
            "Invalid MCP server name",
        );
    }
    let Some(status) = state.mcp.disconnect(name).await else {
        return error_response(
            StatusCode::NOT_FOUND,
            "mcp_not_found",
            &format!("MCP server `{name}` is not configured"),
        );
    };
    state.events.publish(ServerEvent::new(
        "mcp.tools.changed",
        json!({ "name": name }),
    ));
    let body = serde_json::to_value(status).unwrap_or_else(|_| json!({}));
    json_response(StatusCode::OK, &body)
}

pub(crate) async fn list_mcp_tools(state: &AppState, name: &str) -> Response<ResponseBody> {
    if !is_valid_mcp_server_name(name) {
        return error_response(
            StatusCode::BAD_REQUEST,
            "invalid_mcp_name",
            "Invalid MCP server name",
        );
    }
    if !state.mcp.status().await.contains_key(name) {
        return error_response(
            StatusCode::NOT_FOUND,
            "mcp_not_found",
            &format!("MCP server `{name}` is not configured"),
        );
    }
    match state.mcp.list_tools(Some(name)).await {
        Ok(tools) => json_response(StatusCode::OK, &json!({ "tools": tools })),
        Err(McpClientError::Closed(msg)) => {
            error_response(StatusCode::CONFLICT, "mcp_not_connected", &msg)
        }
        Err(err) => error_response(StatusCode::BAD_GATEWAY, "mcp_error", &err.to_string()),
    }
}

pub(crate) async fn remove_mcp_auth(state: &AppState, name: &str) -> Response<ResponseBody> {
    if !is_valid_mcp_server_name(name) {
        return error_response(
            StatusCode::BAD_REQUEST,
            "invalid_mcp_name",
            "Invalid MCP server name",
        );
    }
    let removed = state.mcp.remove_auth(name).await;
    json_response(
        StatusCode::OK,
        &json!({ "success": true, "removed": removed }),
    )
}
