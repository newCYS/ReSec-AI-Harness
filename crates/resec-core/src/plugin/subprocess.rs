//! Bounded JSON-RPC 2.0 subprocess plugin adapter using `resec_sandbox::process::Process`.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{json, Value};

use resec_sandbox::process::{Process, StdinMode};

use super::{
    HookOutcome, Plugin, PluginError, PluginFuture, PluginHookKind, PluginMetadata,
    ToolContentBlock, ToolExecutionResult,
};

const PLUGIN_STDOUT_CAP: usize = 1024 * 1024;
const PLUGIN_STDERR_CAP: usize = 256 * 1024;

/// Configuration required to run an out-of-process JSON-RPC plugin.
#[derive(Debug, Clone)]
pub(crate) struct SubprocessPluginConfig {
    pub metadata: PluginMetadata,
    pub command: Vec<String>,
    pub plugin_dir: PathBuf,
    pub workspace_cwd: PathBuf,
    pub env: BTreeMap<String, String>,
    pub timeout: Duration,
}

/// Plugin implementation spawning a fresh sandboxed process per hook or tool call.
#[derive(Debug, Clone)]
pub(crate) struct SubprocessPlugin {
    cfg: SubprocessPluginConfig,
}

impl SubprocessPlugin {
    pub(crate) const fn new(cfg: SubprocessPluginConfig) -> Self {
        Self { cfg }
    }

    async fn invoke_rpc(&self, method: &str, params: Value) -> Result<Value, PluginError> {
        let request = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });
        let mut encoded = serde_json::to_vec(&request)
            .map_err(|err| PluginError::Protocol(format!("serialize RPC request: {err}")))?;
        encoded.push(b'\n');

        let (program, args) = resolve_plugin_argv(
            &self.cfg.command,
            &self.cfg.plugin_dir,
            &self.cfg.workspace_cwd,
        )?;
        let cwd = self.cfg.workspace_cwd.clone();
        let plugin_dir = self.cfg.plugin_dir.to_string_lossy().into_owned();
        let ws_str = self.cfg.workspace_cwd.to_string_lossy().into_owned();
        let env = self.cfg.env.clone();
        let timeout = self.cfg.timeout;
        let label = format!("plugin:{}", self.cfg.metadata.name);

        let output = tokio::task::spawn_blocking(move || {
            let mut builder = Process::new(&program)
                .args(&args)
                .cwd(&cwd)
                .stdin(StdinMode::Bytes(encoded))
                .timeout(timeout)
                .stdout_cap(PLUGIN_STDOUT_CAP)
                .stderr_cap(PLUGIN_STDERR_CAP)
                .env("RESEC_PLUGIN_DIR", plugin_dir)
                .env("RESEC_WORKSPACE", ws_str)
                .label(label);
            for (k, v) in &env {
                builder = builder.env(k, v);
            }
            builder.run()
        })
        .await
        .map_err(|err| PluginError::ExecutionFailed(format!("plugin join failed: {err}")))?
        .map_err(|err| PluginError::ExecutionFailed(err.to_string()))?;

        if !output.success {
            let stderr = output.stderr_text();
            let detail = if stderr.trim().is_empty() {
                output.stdout_text().trim().to_string()
            } else {
                stderr.trim().to_string()
            };
            return Err(PluginError::ExecutionFailed(format!(
                "exited with code {:?}: {detail}",
                output.code
            )));
        }

        if output.stdout_truncated {
            return Err(PluginError::Protocol(
                "plugin stdout exceeded 1 MiB output cap".to_string(),
            ));
        }

        parse_rpc_result(&output.stdout_text())
    }
}

impl Plugin for SubprocessPlugin {
    fn metadata(&self) -> &PluginMetadata {
        &self.cfg.metadata
    }

    fn on_hook(&self, hook: PluginHookKind, payload: Value) -> PluginFuture<'_, HookOutcome> {
        Box::pin(async move {
            let result = self
                .invoke_rpc(
                    "hook/invoke",
                    json!({
                        "hook": hook,
                        "payload": payload,
                    }),
                )
                .await?;
            if hook.is_cancellable() && result.get("cancel").and_then(Value::as_bool) == Some(true)
            {
                let reason = result
                    .get("reason")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("cancelled by plugin")
                    .to_string();
                return Ok(HookOutcome::Cancelled {
                    plugin: self.cfg.metadata.name.clone(),
                    reason,
                });
            }
            let updated_payload = result.get("payload").cloned().unwrap_or(payload);
            Ok(HookOutcome::Proceed {
                payload: updated_payload,
            })
        })
    }

    fn call_tool<'a>(
        &'a self,
        tool_name: &'a str,
        arguments: Value,
    ) -> PluginFuture<'a, ToolExecutionResult> {
        Box::pin(async move {
            let result = self
                .invoke_rpc(
                    "tool/execute",
                    json!({
                        "name": tool_name,
                        "arguments": arguments,
                    }),
                )
                .await?;
            Ok(parse_tool_result(&result))
        })
    }
}

fn resolve_plugin_argv(
    command: &[String],
    plugin_dir: &Path,
    workspace_cwd: &Path,
) -> Result<(OsString, Vec<OsString>), PluginError> {
    let Some((raw_prog, raw_args)) = command.split_first() else {
        return Err(PluginError::InvalidManifest(
            "plugin command cannot be empty".to_string(),
        ));
    };
    let plugin_dir_str = plugin_dir.to_string_lossy();
    let ws_str = workspace_cwd.to_string_lossy();

    let substituted_prog = raw_prog
        .replace("$PLUGIN_DIR", &plugin_dir_str)
        .replace("$WORKSPACE", &ws_str);
    let prog_path = std::path::Path::new(&substituted_prog);
    let program = if !prog_path.is_absolute()
        && (substituted_prog.contains('/') || substituted_prog.contains('\\'))
    {
        plugin_dir.join(prog_path).into_os_string()
    } else {
        OsString::from(substituted_prog)
    };

    let args = raw_args
        .iter()
        .map(|arg| {
            OsString::from(
                arg.replace("$PLUGIN_DIR", &plugin_dir_str)
                    .replace("$WORKSPACE", &ws_str),
            )
        })
        .collect();
    Ok((program, args))
}

fn parse_rpc_result(stdout: &str) -> Result<Value, PluginError> {
    for line in stdout.lines().rev() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(frame) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        if frame.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            continue;
        }
        if let Some(err) = frame.get("error") {
            let msg = err
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("plugin JSON-RPC error");
            return Err(PluginError::ExecutionFailed(msg.to_string()));
        }
        if let Some(result) = frame.get("result") {
            return Ok(result.clone());
        }
    }
    Err(PluginError::Protocol(
        "plugin produced no valid JSON-RPC 2.0 response frame".to_string(),
    ))
}

fn parse_tool_result(result: &Value) -> ToolExecutionResult {
    let is_error = result
        .get("isError")
        .or_else(|| result.get("is_error"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let details = result.get("details").cloned();
    let content = match result.get("content") {
        Some(Value::String(text)) => vec![ToolContentBlock::text(text.clone())],
        Some(Value::Array(items)) => items
            .iter()
            .filter_map(|item| {
                if let Some(text) = item.as_str() {
                    Some(ToolContentBlock::text(text.to_string()))
                } else {
                    item.get("text")
                        .and_then(Value::as_str)
                        .map(|text| ToolContentBlock::text(text.to_string()))
                }
            })
            .collect(),
        _ => result.get("text").and_then(Value::as_str).map_or_else(
            || vec![ToolContentBlock::text(result.to_string())],
            |text| vec![ToolContentBlock::text(text.to_string())],
        ),
    };
    ToolExecutionResult {
        content,
        details,
        is_error,
    }
}
