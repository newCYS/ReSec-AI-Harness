//! HTTP method/path dispatch, CORS preflight, Basic auth gate, and path segment decoding.

use std::sync::Arc;

use bytes::Bytes;
use http::header::WWW_AUTHENTICATE;
use http::{HeaderValue, Method, Request, Response, StatusCode};

use crate::auth::{apply_cors_headers, check_basic_auth, resolve_cors_origin};
use crate::routes::{
    error_response, formatter, mcp, meta, no_content_response, plugin, pty, session, sse, vcs,
    AppState, ResponseBody,
};

fn decode_path_segment(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let hi = *bytes.get(index + 1)?;
            let lo = *bytes.get(index + 2)?;
            let pair = [hi, lo];
            let hex = std::str::from_utf8(&pair).ok()?;
            let decoded = u8::from_str_radix(hex, 16).ok()?;
            out.push(decoded);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    let decoded = String::from_utf8(out).ok()?;
    if decoded.is_empty()
        || decoded == "."
        || decoded == ".."
        || decoded.contains('\0')
        || decoded.contains('/')
        || decoded.contains('\\')
    {
        return None;
    }
    Some(decoded)
}

async fn dispatch_session_route(
    state: &AppState,
    method: &Method,
    raw_id: &str,
    sub_segment: Option<&str>,
    body: &Bytes,
) -> Response<ResponseBody> {
    let Some(id) = decode_path_segment(raw_id) else {
        return error_response(
            StatusCode::BAD_REQUEST,
            "invalid_session_id",
            "Invalid session id",
        );
    };
    match (method, sub_segment) {
        (&Method::GET, None) => session::get_session(state, &id).await,
        (&Method::PATCH, None) => session::rename_session(state, &id, body).await,
        (&Method::DELETE, None) => session::delete_session(state, &id).await,
        (&Method::GET, Some("message")) => session::list_messages(state, &id).await,
        (&Method::POST, Some("message")) => session::post_message(state, &id, body).await,
        (&Method::POST, Some("prompt_async")) => session::prompt_async(state, &id, body).await,
        (&Method::POST, Some("abort")) => session::abort_session(state, &id).await,
        (&Method::POST, Some("fork")) => session::fork_session(state, &id, body).await,
        (&Method::GET, Some("diff")) => session::session_diff(state, &id).await,
        _ => error_response(StatusCode::NOT_FOUND, "not_found", "Unknown endpoint"),
    }
}

async fn dispatch_mcp_route(
    state: &AppState,
    method: &Method,
    raw_name: &str,
    action: &str,
) -> Response<ResponseBody> {
    let Some(name) = decode_path_segment(raw_name) else {
        return error_response(
            StatusCode::BAD_REQUEST,
            "invalid_mcp_name",
            "Invalid MCP server name",
        );
    };
    match (method, action) {
        (&Method::POST, "connect") => mcp::connect_mcp(state, &name).await,
        (&Method::POST, "disconnect") => mcp::disconnect_mcp(state, &name).await,
        (&Method::GET, "tools") => mcp::list_mcp_tools(state, &name).await,
        (&Method::DELETE, "auth") => mcp::remove_mcp_auth(state, &name).await,
        _ => error_response(StatusCode::NOT_FOUND, "not_found", "Unknown endpoint"),
    }
}

async fn dispatch_pty_route(
    state: &AppState,
    method: &Method,
    raw_id: &str,
    sub_segment: Option<&str>,
    query: Option<&str>,
    body: &Bytes,
) -> Response<ResponseBody> {
    let Some(id) = decode_path_segment(raw_id) else {
        return error_response(StatusCode::BAD_REQUEST, "invalid_pty_id", "Invalid PTY id");
    };
    match (method, sub_segment) {
        (&Method::GET, None) => pty::get_pty(state, &id),
        (&Method::PUT, None) => pty::update_pty(state, &id, body),
        (&Method::DELETE, None) => pty::remove_pty(state, &id).await,
        (&Method::POST, Some("input")) => pty::write_pty_input(state, &id, body).await,
        (&Method::GET, Some("output")) => pty::read_pty_output(state, &id, query),
        _ => error_response(StatusCode::NOT_FOUND, "not_found", "Unknown endpoint"),
    }
}

async fn dispatch_route(state: &AppState, req: Request<Bytes>) -> Response<ResponseBody> {
    let (parts, body) = req.into_parts();
    let method = parts.method;
    let headers = parts.headers;
    let path = parts.uri.path();
    let query = parts.uri.query();
    let trimmed = path.trim_matches('/');
    let segments: Vec<&str> = if trimmed.is_empty() {
        Vec::new()
    } else {
        trimmed.split('/').collect()
    };

    match (&method, segments.as_slice()) {
        (&Method::GET, ["global", "health"]) => meta::health(state).await,
        (&Method::GET, ["global", "event"]) => sse::stream_events(state, true),
        (&Method::GET, ["doc"]) => meta::doc(state),
        (&Method::GET, ["path"]) => meta::path_info(state).await,
        (&Method::GET, ["project", "current"]) => meta::project_current(state).await,
        (&Method::GET, ["vcs"]) => vcs::get_vcs(state, query).await,
        (&Method::GET, ["experimental", "worktree"]) => vcs::list_worktrees_handler(state).await,
        (&Method::POST, ["experimental", "worktree"]) => {
            vcs::create_worktree_handler(state, &body).await
        }
        (&Method::DELETE, ["experimental", "worktree"]) => {
            vcs::remove_worktree_handler(state, &body).await
        }
        (&Method::POST, ["experimental", "worktree", "reset"]) => {
            vcs::reset_worktree_handler(state, &body).await
        }
        (&Method::GET, ["config"]) => meta::config_get(state),
        (&Method::GET, ["config", "providers"] | ["provider"]) => meta::providers_list(state),
        (&Method::GET, ["agent"]) => meta::agents_list(state),
        (&Method::GET, ["plugin"]) => plugin::list_plugins(state),
        (&Method::GET, ["formatter"]) => formatter::list_formatters(state),
        (&Method::POST, ["formatter", "format"]) => {
            formatter::format_file_handler(state, &body).await
        }
        (&Method::GET, ["mcp"]) => mcp::list_mcp(state).await,
        (&Method::POST, ["mcp"]) => mcp::add_mcp(state, &body).await,
        (method, ["mcp", raw_name, action]) => {
            dispatch_mcp_route(state, method, raw_name, action).await
        }
        (&Method::GET, ["pty"]) => pty::list_pty(state),
        (&Method::POST, ["pty"]) => pty::create_pty(state, &body).await,
        (method, ["pty", raw_id]) => {
            dispatch_pty_route(state, method, raw_id, None, query, &body).await
        }
        (method, ["pty", raw_id, sub]) => {
            dispatch_pty_route(state, method, raw_id, Some(sub), query, &body).await
        }
        (&Method::GET, ["event"]) => sse::stream_events(state, false),
        (&Method::GET, ["session"]) => session::list_sessions(state, query).await,
        (&Method::POST, ["session"]) => session::create_session(state, &headers, &body).await,
        (&Method::GET, ["session", "status"]) => session::session_status(state).await,
        (_, ["session", raw_id]) => {
            dispatch_session_route(state, &method, raw_id, None, &body).await
        }
        (_, ["session", raw_id, sub]) => {
            dispatch_session_route(state, &method, raw_id, Some(sub), &body).await
        }
        _ => error_response(StatusCode::NOT_FOUND, "not_found", "Unknown endpoint"),
    }
}

/// Top-level HTTP handler applying CORS headers, `OPTIONS` preflight, and HTTP Basic auth.
pub(crate) async fn handle_request(
    state: Arc<AppState>,
    req: Request<Bytes>,
) -> Response<ResponseBody> {
    let allowed_origin = resolve_cors_origin(req.headers(), &state.config.cors_origins);
    let mut response = if req.method() == Method::OPTIONS {
        no_content_response()
    } else if !check_basic_auth(req.headers(), state.config.auth.as_ref()) {
        let mut resp = error_response(
            StatusCode::UNAUTHORIZED,
            "unauthorized",
            "Authentication required",
        );
        resp.headers_mut().insert(
            WWW_AUTHENTICATE,
            HeaderValue::from_static("Basic realm=\"resec\""),
        );
        resp
    } else {
        dispatch_route(&state, req).await
    };
    apply_cors_headers(response.headers_mut(), allowed_origin.as_deref());
    response
}

#[cfg(test)]
mod tests {
    use super::decode_path_segment;

    #[test]
    fn decode_path_segment_rejects_traversal_and_null_bytes() {
        assert_eq!(
            decode_path_segment("sess-123"),
            Some("sess-123".to_string())
        );
        assert_eq!(decode_path_segment("sess%2D1"), Some("sess-1".to_string()));
        assert_eq!(decode_path_segment(".."), None);
        assert_eq!(decode_path_segment("a%2Fb"), None);
        assert_eq!(decode_path_segment("a%00b"), None);
        assert_eq!(decode_path_segment(""), None);
    }
}
