//! Metadata, health, `OpenAPI`, configuration (with redaction), agent, and provider endpoints.

use std::collections::{BTreeMap, HashSet};
use std::path::Path;

use http::{Response, StatusCode};
use resec_config::{discover_and_load, DiscoveryOptions};
use resec_core::agents::AgentRegistry;
use resec_core::auth::AuthStorage;
use resec_core::models::ModelRegistry;
use serde_json::{json, Value};

use crate::openapi::openapi_document;
use crate::routes::{error_response, json_response, AppState, ResponseBody};

fn is_sensitive_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower.contains("apikey")
        || lower.contains("api_key")
        || lower.contains("secret")
        || lower.contains("password")
        || lower.contains("token")
        || lower.contains("authorization")
        || lower.contains("private_key")
}

pub(crate) fn redact_secrets(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for (key, val) in map.iter_mut() {
                if is_sensitive_key(key) && !val.is_null() {
                    *val = Value::String("[REDACTED]".to_string());
                } else {
                    redact_secrets(val);
                }
            }
        }
        Value::Array(items) => {
            for item in items.iter_mut() {
                redact_secrets(item);
            }
        }
        _ => {}
    }
}

fn project_id_for_path(path: &Path) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in path.to_string_lossy().as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!("proj-{hash:016x}")
}

pub(crate) async fn health(state: &AppState) -> Response<ResponseBody> {
    let daemon_connected = state.bridge.is_connected().await;
    json_response(
        StatusCode::OK,
        &json!({
            "healthy": true,
            "version": state.version,
            "daemonConnected": daemon_connected,
        }),
    )
}

pub(crate) fn doc(state: &AppState) -> Response<ResponseBody> {
    json_response(StatusCode::OK, &openapi_document(state.version))
}

pub(crate) async fn path_info(state: &AppState) -> Response<ResponseBody> {
    let cwd = state.config.cwd.to_string_lossy().to_string();
    let worktree = resec_core::vcs::vcs_info(&state.config.cwd)
        .await
        .ok()
        .and_then(|info| info.root)
        .map_or_else(|| cwd.clone(), |root| root.to_string_lossy().to_string());
    let config_dir = state.config.agent_dir.to_string_lossy().to_string();
    let sessions_dir = state
        .config
        .effective_sessions_dir()
        .to_string_lossy()
        .to_string();
    json_response(
        StatusCode::OK,
        &json!({
            "directory": cwd,
            "worktree": worktree,
            "config": config_dir,
            "sessions": sessions_dir,
        }),
    )
}

pub(crate) async fn project_current(state: &AppState) -> Response<ResponseBody> {
    let root_path = resec_core::vcs::vcs_info(&state.config.cwd)
        .await
        .ok()
        .and_then(|info| info.root)
        .unwrap_or_else(|| state.config.cwd.clone());
    let worktree = root_path.to_string_lossy().to_string();
    let name = root_path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| worktree.clone());
    json_response(
        StatusCode::OK,
        &json!({
            "id": project_id_for_path(&root_path),
            "worktree": worktree,
            "name": name,
        }),
    )
}

pub(crate) fn config_get(state: &AppState) -> Response<ResponseBody> {
    let options = DiscoveryOptions::from_process_env(&state.config.cwd);
    let discovered = match discover_and_load(&options) {
        Ok(discovered) => discovered,
        Err(error) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "config_error",
                &format!("Failed to load configuration: {error}"),
            );
        }
    };
    let mut payload = serde_json::to_value(&discovered.config).unwrap_or_else(|_| json!({}));
    redact_secrets(&mut payload);
    json_response(StatusCode::OK, &payload)
}

pub(crate) fn agents_list(state: &AppState) -> Response<ResponseBody> {
    let options = DiscoveryOptions::from_process_env(&state.config.cwd);
    let registry = discover_and_load(&options)
        .ok()
        .and_then(|discovered| {
            AgentRegistry::from_discovered(&discovered, options.home_dir.as_deref()).ok()
        })
        .unwrap_or_else(|| AgentRegistry::with_builtins(options.home_dir.as_deref()));
    let mut entries: Vec<Value> = registry
        .list()
        .into_iter()
        .map(|agent| {
            let built_in = matches!(
                agent.id.as_str(),
                "build" | "plan" | "general" | "explore" | "compaction" | "title" | "summary"
            );
            json!({
                "id": agent.id,
                "name": agent.name,
                "description": agent.description,
                "mode": agent.mode,
                "builtIn": built_in,
                "hidden": agent.hidden,
                "model": agent.model,
                "temperature": agent.temperature,
                "topP": agent.top_p,
            })
        })
        .collect();
    entries.sort_by(|a, b| {
        a.get("id")
            .and_then(Value::as_str)
            .cmp(&b.get("id").and_then(Value::as_str))
    });
    json_response(StatusCode::OK, &Value::Array(entries))
}

pub(crate) fn providers_list(state: &AppState) -> Response<ResponseBody> {
    let auth = AuthStorage::create(&state.config.agent_dir);
    let registry = ModelRegistry::create(auth, state.config.agent_dir.join("models.json"));
    let connected_providers: HashSet<String> = registry
        .get_available()
        .into_iter()
        .map(|model| model.provider.clone())
        .collect();

    let mut grouped: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    for model in registry.get_all() {
        grouped
            .entry(model.provider.clone())
            .or_default()
            .push(json!({
                "id": model.id,
                "name": model.name,
                "reasoning": model.reasoning,
                "limit": {
                    "context": model.context_window,
                    "output": model.max_tokens,
                }
            }));
    }

    let providers: Vec<Value> = grouped
        .into_iter()
        .map(|(provider_id, mut models)| {
            models.sort_by(|a, b| {
                a.get("id")
                    .and_then(Value::as_str)
                    .cmp(&b.get("id").and_then(Value::as_str))
            });
            let connected = connected_providers.contains(&provider_id);
            json!({
                "id": provider_id,
                "name": provider_id,
                "connected": connected,
                "models": models,
            })
        })
        .collect();

    json_response(
        StatusCode::OK,
        &json!({
            "providers": providers,
            "default": Value::Object(serde_json::Map::new()),
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_secrets_scrubs_nested_credentials() {
        let mut payload = json!({
            "model": "anthropic/claude-sonnet-4-5",
            "apiKey": "sk-test-1234",
            "nested": {
                "provider_secret": "secret-val",
                "auth_token": "tok-val",
                "safe": "visible"
            },
            "list": [{ "password": "pw", "name": "item" }]
        });
        redact_secrets(&mut payload);
        assert_eq!(payload["model"], "anthropic/claude-sonnet-4-5");
        assert_eq!(payload["apiKey"], "[REDACTED]");
        assert_eq!(payload["nested"]["provider_secret"], "[REDACTED]");
        assert_eq!(payload["nested"]["auth_token"], "[REDACTED]");
        assert_eq!(payload["nested"]["safe"], "visible");
        assert_eq!(payload["list"][0]["password"], "[REDACTED]");
        assert_eq!(payload["list"][0]["name"], "item");
    }
}
