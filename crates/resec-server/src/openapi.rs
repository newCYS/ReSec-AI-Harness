//! `OpenAPI` 3.1 document served at `GET /doc`.

use serde_json::{json, Map, Value};

fn insert_paths(target: &mut Map<String, Value>, section: Value) {
    if let Value::Object(entries) = section {
        for (path, spec) in entries {
            target.insert(path, spec);
        }
    }
}

fn core_and_vcs_paths() -> Value {
    json!({
        "/global/health": {
            "get": { "summary": "Server health and daemon connection status" }
        },
        "/doc": {
            "get": { "summary": "OpenAPI 3.1 document" }
        },
        "/path": {
            "get": { "summary": "Configured workspace, agent, and session directories" }
        },
        "/project/current": {
            "get": { "summary": "Current workspace project descriptor" }
        },
        "/vcs": {
            "get": { "summary": "Git repository branch, head, and working-tree status" }
        },
        "/experimental/worktree": {
            "get": { "summary": "List git worktrees for the current repository" },
            "post": { "summary": "Create a managed git worktree" },
            "delete": { "summary": "Remove a managed git worktree" }
        },
        "/experimental/worktree/reset": {
            "post": { "summary": "Reset a managed git worktree to HEAD and clean untracked files" }
        },
        "/config": {
            "get": { "summary": "Effective configuration (with secrets redacted)" }
        },
        "/config/providers": {
            "get": { "summary": "Configured providers and models" }
        },
        "/provider": {
            "get": { "summary": "Configured providers and available models" }
        },
        "/agent": {
            "get": { "summary": "Configured agents" }
        },
        "/plugin": {
            "get": { "summary": "List discovered plugins, hooks, tools, and permission states" }
        },
        "/formatter": {
            "get": { "summary": "List configured code formatters and binary availability" }
        },
        "/formatter/format": {
            "post": { "summary": "Format a workspace file with its matching configured formatter" }
        }
    })
}

fn mcp_and_session_paths() -> Value {
    json!({
        "/mcp": {
            "get": { "summary": "List MCP server statuses" },
            "post": { "summary": "Add or update an MCP server configuration" }
        },
        "/mcp/{name}/connect": {
            "post": { "summary": "Connect an MCP server" }
        },
        "/mcp/{name}/disconnect": {
            "post": { "summary": "Disconnect an MCP server" }
        },
        "/mcp/{name}/tools": {
            "get": { "summary": "List tools exposed by a connected MCP server" }
        },
        "/mcp/{name}/auth": {
            "delete": { "summary": "Remove stored OAuth or token credentials for an MCP server" }
        },
        "/pty": {
            "get": { "summary": "List active interactive PTY sessions" },
            "post": { "summary": "Start an interactive PTY session" }
        },
        "/pty/{id}": {
            "get": { "summary": "Get PTY session metadata" },
            "put": { "summary": "Update PTY session title or dimensions" },
            "delete": { "summary": "Kill and remove a PTY session" }
        },
        "/pty/{id}/input": {
            "post": { "summary": "Write stdin bytes to a running PTY session" }
        },
        "/pty/{id}/output": {
            "get": { "summary": "Read buffered PTY output from a byte cursor" }
        },
        "/session": {
            "get": { "summary": "List active (or all) sessions" },
            "post": { "summary": "Create a new session" }
        },
        "/session/status": {
            "get": { "summary": "Live busy/idle status for active sessions" }
        },
        "/session/{id}": {
            "get": { "summary": "Get session summary" },
            "patch": { "summary": "Rename session" },
            "delete": { "summary": "Stop/delete session" }
        },
        "/session/{id}/message": {
            "get": { "summary": "List session messages" },
            "post": { "summary": "Send prompt and wait for assistant response" }
        },
        "/session/{id}/prompt_async": {
            "post": { "summary": "Submit asynchronous prompt (204 No Content)" }
        },
        "/session/{id}/abort": {
            "post": { "summary": "Abort an in-flight turn" }
        },
        "/session/{id}/fork": {
            "post": { "summary": "Fork a session at a message entry" }
        },
        "/session/{id}/diff": {
            "get": { "summary": "Session workspace file diffs" }
        },
        "/event": {
            "get": { "summary": "Server-Sent Events stream for workspace events" }
        },
        "/global/event": {
            "get": { "summary": "Server-Sent Events stream wrapped with directory envelope" }
        }
    })
}

/// Build the `OpenAPI` 3.1 specification describing the `resec-server` HTTP/SSE surface.
#[must_use]
pub(crate) fn openapi_document(version: &str) -> Value {
    let mut paths = Map::new();
    insert_paths(&mut paths, core_and_vcs_paths());
    insert_paths(&mut paths, mcp_and_session_paths());

    json!({
        "openapi": "3.1.0",
        "info": {
            "title": "ReSec AI Server API",
            "version": version,
            "description": "OpenCode-compatible HTTP and Server-Sent Events API for ReSec AI."
        },
        "components": {
            "securitySchemes": {
                "basicAuth": {
                    "type": "http",
                    "scheme": "basic"
                }
            }
        },
        "paths": Value::Object(paths)
    })
}
