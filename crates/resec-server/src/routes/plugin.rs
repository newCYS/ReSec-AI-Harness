//! `OpenCode`-compatible HTTP endpoint reporting discovered plugins and permission/fault states.

use http::{Response, StatusCode};
use resec_config::discover_and_load;
use resec_core::plugin::PluginHost;
use serde_json::Value;

use crate::routes::{error_response, json_response, AppState, ResponseBody};

pub(crate) fn list_plugins(state: &AppState) -> Response<ResponseBody> {
    let options = state.config.discovery_options();
    let config = match discover_and_load(&options) {
        Ok(discovered) => discovered.config,
        Err(error) => {
            return error_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "config_error",
                &format!("Failed to load configuration: {error}"),
            );
        }
    };
    let host = PluginHost::discover(&state.config.cwd, Some(&state.config.agent_dir), &config);
    let payload =
        serde_json::to_value(host.statuses()).unwrap_or_else(|_| Value::Array(Vec::new()));
    json_response(StatusCode::OK, &payload)
}
