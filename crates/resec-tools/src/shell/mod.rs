//! `OpenCode`-parity shell command execution tool with portable command scanning,
//! foreground-timeout-to-background promotion, tail truncation + file spill,
//! and cancellation via [`resec_sandbox::Process`].

pub mod jobs;
pub mod result;
pub mod scan;
pub mod select;

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::json;

use self::jobs::{ForegroundWaitOutcome, ShellJobInfo, ShellJobManager, SpawnShellRequest};
use self::result::{
    format_background_text, format_exit_notice, format_interrupted, BACKGROUND_INSTRUCTION,
    DEFAULT_MAX_BYTES, DEFAULT_MAX_LINES, DEFAULT_TIMEOUT_MS,
};
use self::scan::{scan_command, ShellScanOutput};
use self::select::{host_os_label, resolve_shell, shell_args, shell_name, ResolvePriority};
use crate::error::{ErrorCode, ToolError};
use crate::tool_def::{schema_of, Tool, ToolContent, ToolContext, ToolFuture, ToolOutput};

/// Parameters for the `shell` tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ShellParams {
    /// Shell command string to execute.
    pub command: String,
    /// Working directory to execute the command in. Defaults to the current working directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub workdir: Option<String>,
    /// Optional timeout in milliseconds (default 120000). When it expires, a foreground command
    /// moves to the background and a background command is stopped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout: Option<u64>,
    /// Run the command in the background and return immediately.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub background: Option<bool>,
}

/// The `shell` tool (`OpenCode`-parity command execution + portable scanner).
#[derive(Debug, Clone)]
pub struct ShellTool {
    jobs: ShellJobManager,
    configured_shell: Option<String>,
    max_lines: usize,
    max_bytes: usize,
}

impl Default for ShellTool {
    fn default() -> Self {
        Self::new()
    }
}

impl ShellTool {
    /// Create a [`ShellTool`] with its own default [`ShellJobManager`] and standard limits.
    #[must_use]
    pub fn new() -> Self {
        Self::with_jobs(ShellJobManager::default())
    }

    /// Create a [`ShellTool`] backed by a shared [`ShellJobManager`].
    #[must_use]
    pub fn with_jobs(jobs: ShellJobManager) -> Self {
        Self {
            jobs,
            configured_shell: None,
            max_lines: DEFAULT_MAX_LINES,
            max_bytes: DEFAULT_MAX_BYTES,
        }
    }

    /// Override the shell executable used instead of auto-detecting the host shell.
    #[must_use]
    pub fn with_shell(mut self, shell: impl Into<String>) -> Self {
        self.configured_shell = Some(shell.into());
        self
    }

    /// Override inline truncation limits (`max_lines`, `max_bytes`) before file spill.
    #[must_use]
    pub fn with_limits(mut self, max_lines: usize, max_bytes: usize) -> Self {
        self.max_lines = max_lines.max(1);
        self.max_bytes = max_bytes.max(1);
        self
    }

    /// Access the underlying job registry for listing/stopping/inspecting background shells.
    #[must_use]
    pub fn jobs(&self) -> &ShellJobManager {
        &self.jobs
    }
}

impl Tool for ShellTool {
    fn id(&self) -> &'static str {
        "shell"
    }

    fn description(&self) -> &'static str {
        "Execute a shell command and return its output. Quote file paths containing spaces or special characters. Prefer dedicated tools over shell commands when possible. When output is large, the full result is saved to a file and a truncated preview is returned. Rely on automatic truncation unless filtering the output is more useful. Commands still running after their timeout move to the background. Background commands return immediately, and you will be notified when they complete."
    }

    fn parameters_schema(&self) -> serde_json::Value {
        schema_of::<ShellParams>()
    }

    fn run<'a>(&'a self, ctx: &'a ToolContext, args: serde_json::Value) -> ToolFuture<'a> {
        let this = self.clone();
        Box::pin(async move { run_shell(&this, ctx, args).await })
    }
}

/// Build an environment-tailored tool description matching `OpenCode`.
#[must_use]
pub fn shell_description_for(shell: Option<&str>) -> String {
    let mut parts = vec!["Execute a shell command and return its output.".to_string()];
    if let Some(sh) = shell {
        parts.push(format!(
            "Commands run on {} using {}.",
            host_os_label(),
            shell_name(sh)
        ));
    }
    parts.extend(
        [
            "Quote file paths containing spaces or special characters.",
            "Prefer dedicated tools over shell commands when possible.",
            "When output is large, the full result is saved to a file and a truncated preview is returned.",
            "Rely on automatic truncation unless filtering the output is more useful.",
            "Commands still running after their timeout move to the background.",
            "Background commands return immediately, and you will be notified when they complete.",
            "The current session ID is available in the OPENCODE_SESSION_ID environment variable.",
        ]
        .into_iter()
        .map(str::to_string),
    );
    parts.join(" ")
}

#[allow(clippy::too_many_lines, clippy::cast_precision_loss)]
async fn run_shell(
    tool: &ShellTool,
    ctx: &ToolContext,
    args: serde_json::Value,
) -> Result<ToolOutput, ToolError> {
    if ctx.cancel.is_cancelled() {
        return Err(ToolError::cancelled());
    }

    let params: ShellParams = serde_json::from_value(args).map_err(|err| {
        ToolError::invalid(format!("Invalid arguments for tool \"shell\": {err}"))
    })?;

    let workdir = resolve_workdir(ctx, params.workdir.as_deref())?;
    let shell = resolve_shell(tool.configured_shell.as_deref(), ResolvePriority::Compat);
    let shell_argv = shell_args(&shell, &params.command);

    // Scan BEFORE spawning so malformed/opaque commands fail without running any prefix.
    let scanned = scan_command(&params.command, &shell, &workdir).map_err(|reason| {
        ToolError::invalid(format!(
            "Portable shell scanner cannot analyze command: {reason}"
        ))
    })?;

    let env = build_shell_env(ctx);
    let background = params.background == Some(true);
    let fg_timeout_ms = params
        .timeout
        .filter(|&ms| ms > 0)
        .unwrap_or(DEFAULT_TIMEOUT_MS);
    let bg_timeout = if background {
        params
            .timeout
            .filter(|&ms| ms > 0)
            .map(Duration::from_millis)
    } else {
        None
    };

    let info = tool.jobs.spawn_managed(SpawnShellRequest {
        command: params.command.clone(),
        shell,
        args: shell_argv,
        cwd: workdir,
        env,
        background_timeout: bg_timeout,
        max_lines: tool.max_lines,
        max_bytes: tool.max_bytes,
    })?;

    if background {
        let elapsed_s = now_secs_since(info.started_ms);
        return Ok(background_tool_output(&info, None, elapsed_s, &scanned));
    }

    let jobs = tool.jobs.clone();
    let job_id = info.id.clone();
    let cancel = ctx.cancel.clone();
    let outcome = tokio::task::spawn_blocking(move || {
        jobs.wait_foreground(&job_id, Some(Duration::from_millis(fg_timeout_ms)), &cancel)
    })
    .await
    .map_err(|err| ToolError::internal(format!("Shell waiter task failed: {err}")))??;

    match outcome {
        ForegroundWaitOutcome::TimedOutToBackground(bg_info) => {
            let elapsed_s = now_secs_since(bg_info.started_ms);
            Ok(background_tool_output(
                &bg_info,
                Some(fg_timeout_ms),
                elapsed_s,
                &scanned,
            ))
        }
        ForegroundWaitOutcome::Cancelled {
            result,
            still_running,
        } => {
            let interrupted = format_interrupted(
                &result.info.id,
                still_running,
                &result.capture,
                &result.info.output_path,
            );
            Err(
                ToolError::new(ErrorCode::Cancelled, interrupted.message).with_details(json!({
                    "interrupted": true,
                    "truncated": result.capture.truncated,
                    "shellID": result.info.id,
                    "notice": interrupted.notice,
                    "scanned": scanned,
                })),
            )
        }
        ForegroundWaitOutcome::Completed(job_res) => {
            if let Some(err_msg) = job_res.error_message {
                return Err(ToolError::new(ErrorCode::ProgramFailed, err_msg));
            }
            let wall_time_seconds = job_res.info.completed_ms.map_or(0.0, |end| {
                (end.saturating_sub(job_res.info.started_ms)) as f64 / 1000.0
            });
            let notice = format_exit_notice(
                job_res.info.exit_code,
                None,
                false,
                Some(fg_timeout_ms),
                job_res.capture.killed_reason.as_deref(),
            );
            let mut content = Vec::new();
            if !job_res.capture.output.is_empty() {
                content.push(ToolContent::text(job_res.capture.output.clone()));
            }
            if let Some(n) = notice {
                content.push(ToolContent::text(n));
            }
            let output_path_str = job_res
                .capture
                .output_path
                .as_ref()
                .map(|p| p.display().to_string());
            let mut details = json!({
                "status": "completed",
                "output": job_res.capture.output,
                "exit": job_res.info.exit_code,
                "exitCode": job_res.info.exit_code,
                "truncated": job_res.capture.truncated,
                "wallTimeSeconds": wall_time_seconds,
                "scanned": scanned,
            });
            if let Some(path_str) = output_path_str {
                details["outputPath"] = json!(path_str);
            }
            Ok(ToolOutput {
                content,
                details: Some(details),
                is_error: false,
            })
        }
    }
}

#[allow(clippy::cast_precision_loss)]
fn background_tool_output(
    info: &ShellJobInfo,
    timeout_ms: Option<u64>,
    wall_time_seconds: f64,
    scanned: &ShellScanOutput,
) -> ToolOutput {
    let text = format_background_text(&info.id, info.pid, &info.output_path, timeout_ms);
    let details = json!({
        "status": "running",
        "shellID": info.id,
        "pid": info.pid,
        "output": text,
        "outputPath": info.output_path.display().to_string(),
        "exitCode": serde_json::Value::Null,
        "truncated": false,
        "wallTimeSeconds": wall_time_seconds,
        "scanned": scanned,
    });
    ToolOutput {
        content: vec![
            ToolContent::text(text),
            ToolContent::text(BACKGROUND_INSTRUCTION),
        ],
        details: Some(details),
        is_error: false,
    }
}

fn resolve_workdir(ctx: &ToolContext, raw: Option<&str>) -> Result<PathBuf, ToolError> {
    let candidate = match raw {
        Some(p) if !p.is_empty() && p != "undefined" && p != "null" => {
            let pb = PathBuf::from(p);
            if pb.is_absolute() {
                pb
            } else {
                ctx.cwd.join(pb)
            }
        }
        _ => ctx.cwd.clone(),
    };
    let meta = std::fs::metadata(&candidate).map_err(|_| {
        ToolError::not_found(format!(
            "Working directory does not exist: {}",
            candidate.display()
        ))
    })?;
    if !meta.is_dir() {
        return Err(ToolError::invalid(format!(
            "Working directory is not a directory: {}",
            candidate.display()
        )));
    }
    Ok(candidate)
}

fn build_shell_env(ctx: &ToolContext) -> HashMap<String, String> {
    let mut env = HashMap::new();
    env.insert("AGENT".to_string(), "1".to_string());
    env.insert("OPENCODE".to_string(), "1".to_string());
    env.insert("RESEC".to_string(), "1".to_string());
    env.insert("TERM".to_string(), "xterm-256color".to_string());
    env.insert("OPENCODE_TERMINAL".to_string(), "1".to_string());

    // Prevent interactive prompts, editors, and pagers from stalling on closed stdin.
    for (k, v) in [
        ("GIT_EDITOR", "true"),
        ("GIT_SEQUENCE_EDITOR", "true"),
        ("GIT_TERMINAL_PROMPTS", "0"),
        ("GIT_ASKPASS", "true"),
        ("SSH_ASKPASS_REQUIRE", "never"),
        ("EDITOR", "true"),
        ("VISUAL", "true"),
        ("PAGER", "cat"),
        ("GIT_PAGER", "cat"),
        ("DEBIAN_FRONTEND", "noninteractive"),
    ] {
        env.insert(k.to_string(), v.to_string());
    }

    let ai_agent = std::env::var("AI_AGENT")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "resec".to_string());
    env.insert("AI_AGENT".to_string(), ai_agent);

    if let Some(sid) = ctx
        .metadata
        .get("sessionId")
        .or_else(|| ctx.metadata.get("sessionID"))
        .and_then(serde_json::Value::as_str)
    {
        env.insert("OPENCODE_SESSION_ID".to_string(), sid.to_string());
        env.insert("RESEC_SESSION_ID".to_string(), sid.to_string());
    }
    env
}

#[allow(clippy::cast_precision_loss)]
fn now_secs_since(started_ms: u64) -> f64 {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    now.saturating_sub(started_ms) as f64 / 1000.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    use tempfile::tempdir;

    fn make_ctx(cwd: &Path) -> ToolContext {
        ToolContext {
            cwd: cwd.to_path_buf(),
            cancel: resec_sandbox::CancelToken::new(),
            on_update: None,
            metadata: json!({ "sessionId": "ses_shell_test" }),
        }
    }

    #[cfg(windows)]
    fn host_tool(jobs: ShellJobManager) -> ShellTool {
        // Test host resolves pwsh/powershell/cmd cleanly; explicit fallback is fast and deterministic.
        ShellTool::with_jobs(jobs)
    }

    #[cfg(not(windows))]
    fn host_tool(jobs: ShellJobManager) -> ShellTool {
        ShellTool::with_jobs(jobs)
    }

    fn cmd_echo(msg: &str) -> String {
        let shell = resolve_shell(None, ResolvePriority::Compat);
        if is_ps_or_cmd(&shell) == Some("cmd") {
            format!("echo {msg}")
        } else if is_ps_or_cmd(&shell) == Some("ps") {
            format!("[Console]::Out.Write('{msg}')")
        } else {
            format!("printf '%s' '{msg}'")
        }
    }

    fn cmd_stderr(msg: &str) -> String {
        let shell = resolve_shell(None, ResolvePriority::Compat);
        if is_ps_or_cmd(&shell) == Some("cmd") {
            format!("echo {msg} 1>&2")
        } else if is_ps_or_cmd(&shell) == Some("ps") {
            format!("[Console]::Error.Write('{msg}')")
        } else {
            format!("printf '%s' '{msg}' >&2")
        }
    }

    #[allow(clippy::cast_precision_loss)]
    fn cmd_sleep_ms(ms: u64) -> String {
        let shell = resolve_shell(None, ResolvePriority::Compat);
        if is_ps_or_cmd(&shell) == Some("ps") {
            format!("[Console]::Out.Write('starting'); [Console]::Out.Flush(); Start-Sleep -Milliseconds {ms}; [Console]::Out.Write('-done')")
        } else if is_ps_or_cmd(&shell) == Some("cmd") {
            let secs = (ms / 1000).max(1);
            format!("echo starting & ping -n {} 127.0.0.1 >nul", secs + 1)
        } else {
            let s = ms as f64 / 1000.0;
            format!("printf starting; sleep {s}; printf -- -done")
        }
    }

    fn is_ps_or_cmd(shell: &str) -> Option<&'static str> {
        let name = shell_name(shell);
        if name == "pwsh" || name == "powershell" {
            Some("ps")
        } else if name == "cmd" {
            Some("cmd")
        } else {
            None
        }
    }

    #[tokio::test]
    async fn executes_foreground_command_captures_output_and_exit_code() {
        let dir = tempdir().unwrap();
        let jobs = ShellJobManager::new(dir.path().join("jobs"));
        let tool = host_tool(jobs);
        let ctx = make_ctx(dir.path());

        let out = tool
            .run(&ctx, json!({ "command": cmd_echo("hello-resec") }))
            .await
            .unwrap();

        let details = out.details.as_ref().unwrap();
        assert_eq!(details["status"], "completed");
        assert_eq!(details["exit"], 0);
        assert_eq!(details["truncated"], false);
        assert!(out.first_text().unwrap().contains("hello-resec"));

        // Stderr capture
        let err_out = tool
            .run(&ctx, json!({ "command": cmd_stderr("stderr-only") }))
            .await
            .unwrap();
        assert!(err_out.first_text().unwrap().contains("stderr-only"));
    }

    #[tokio::test]
    async fn reports_nonzero_exit_code_and_missing_or_file_workdir() {
        let dir = tempdir().unwrap();
        let jobs = ShellJobManager::new(dir.path().join("jobs"));
        let tool = host_tool(jobs);
        let ctx = make_ctx(dir.path());

        let fail_cmd = if is_ps_or_cmd(&resolve_shell(None, ResolvePriority::Compat)) == Some("ps")
        {
            "[Console]::Out.Write('body'); exit 7"
        } else {
            "printf body; exit 7"
        };
        let res = tool
            .run(&ctx, json!({ "command": fail_cmd }))
            .await
            .unwrap();
        assert_eq!(res.details.as_ref().unwrap()["exit"], 7);
        assert_eq!(res.content.len(), 2);
        assert_eq!(res.content[1].as_text().unwrap(), "Exit code: 7");

        let missing = tool
            .run(
                &ctx,
                json!({ "command": "echo hi", "workdir": "does_not_exist" }),
            )
            .await
            .unwrap_err();
        assert!(missing
            .message
            .starts_with("Working directory does not exist:"));

        let file_path = dir.path().join("not_a_dir.txt");
        std::fs::write(&file_path, "hi").unwrap();
        let not_dir = tool
            .run(
                &ctx,
                json!({ "command": "echo hi", "workdir": "not_a_dir.txt" }),
            )
            .await
            .unwrap_err();
        assert!(not_dir
            .message
            .starts_with("Working directory is not a directory:"));
    }

    #[tokio::test]
    async fn rejects_malformed_syntax_without_executing() {
        let dir = tempdir().unwrap();
        let jobs = ShellJobManager::new(dir.path().join("jobs"));
        let tool = host_tool(jobs);
        let ctx = make_ctx(dir.path());
        let marker = dir.path().join("should_not_exist");

        let err = tool
            .run(
                &ctx,
                json!({ "command": format!("echo ok > {} &&", marker.display()) }),
            )
            .await
            .unwrap_err();
        assert!(err
            .message
            .contains("Portable shell scanner cannot analyze command"));
        assert!(!marker.exists());
    }

    #[tokio::test]
    async fn truncates_large_output_and_preserves_spill_file() {
        let dir = tempdir().unwrap();
        let jobs = ShellJobManager::new(dir.path().join("jobs"));
        let tool = host_tool(jobs).with_limits(2, 1000);
        let ctx = make_ctx(dir.path());

        let cmd = if is_ps_or_cmd(&resolve_shell(None, ResolvePriority::Compat)) == Some("ps") {
            "Write-Output 'line1'; Write-Output 'line2'; Write-Output 'line3'"
        } else {
            "printf 'line1\\nline2\\nline3\\n'"
        };
        let out = tool.run(&ctx, json!({ "command": cmd })).await.unwrap();
        let d = out.details.as_ref().unwrap();
        assert_eq!(d["truncated"], true);
        let output_path = PathBuf::from(d["outputPath"].as_str().unwrap());
        assert!(output_path.is_file());
        let text = out.first_text().unwrap().replace("\r\n", "\n");
        assert!(!text.contains("line1"));
        assert!(text.contains("line2"));
        assert!(text.contains("line3"));
        assert!(text.contains("showing lines 2-3 of 3; full output saved to"));
    }

    #[tokio::test]
    async fn background_mode_and_stop_and_foreground_timeout_promotion() {
        let dir = tempdir().unwrap();
        let jobs = ShellJobManager::new(dir.path().join("jobs"));
        let tool = host_tool(jobs.clone());
        let ctx = make_ctx(dir.path());

        // Explicit background launch returns running immediately
        let bg = tool
            .run(
                &ctx,
                json!({ "command": cmd_sleep_ms(3000), "background": true }),
            )
            .await
            .unwrap();
        let bg_id = bg.details.as_ref().unwrap()["shellID"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(bg.details.as_ref().unwrap()["status"], "running");
        assert!(bg.content[0]
            .as_text()
            .unwrap()
            .contains("Command moved to the background"));
        assert!(!jobs.list().is_empty());

        jobs.stop(&bg_id).unwrap();
        let waited = jobs.wait(&bg_id, Some(Duration::from_secs(5))).unwrap();
        assert_eq!(waited.status, jobs::ShellStatus::Killed);

        // Foreground command exceeding short timeout moves to background cleanly without killing
        let promoted = tool
            .run(&ctx, json!({ "command": cmd_sleep_ms(300), "timeout": 40 }))
            .await
            .unwrap();
        let d = promoted.details.as_ref().unwrap();
        assert_eq!(d["status"], "running");
        let p_id = d["shellID"].as_str().unwrap().to_string();
        assert!(promoted.content[0]
            .as_text()
            .unwrap()
            .contains("did not finish within its timeout"));

        let finished = jobs.wait(&p_id, Some(Duration::from_secs(10))).unwrap();
        assert_eq!(finished.status, jobs::ShellStatus::Exited);
        assert_eq!(finished.exit_code, Some(0));
        let final_out = jobs.output(&p_id).unwrap();
        assert!(final_out.capture.output.contains("starting"));
        assert!(final_out.capture.output.contains("-done"));
    }

    #[tokio::test]
    async fn cancellation_stops_running_foreground_command_with_partial_notice() {
        let dir = tempdir().unwrap();
        let jobs = ShellJobManager::new(dir.path().join("jobs"));
        let tool = host_tool(jobs.clone());
        let ctx = make_ctx(dir.path());

        let cancel = ctx.cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(80)).await;
            cancel.cancel();
        });

        let err = tool
            .run(&ctx, json!({ "command": cmd_sleep_ms(5000) }))
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::Cancelled);
        assert!(err
            .message
            .contains("Command interrupted by the user (shell ID: sh_"));
        assert_eq!(err.details.as_ref().unwrap()["interrupted"], true);
    }

    #[tokio::test]
    async fn sets_agent_and_session_environment_variables() {
        let dir = tempdir().unwrap();
        let jobs = ShellJobManager::new(dir.path().join("jobs"));
        let tool = host_tool(jobs);
        let ctx = make_ctx(dir.path());

        let cmd = if is_ps_or_cmd(&resolve_shell(None, ResolvePriority::Compat)) == Some("ps") {
            r#"[Console]::Out.Write("$env:AGENT|$env:OPENCODE|$env:RESEC|$env:OPENCODE_SESSION_ID")"#
        } else {
            r#"printf '%s' "$AGENT|$OPENCODE|$RESEC|$OPENCODE_SESSION_ID""#
        };
        let out = tool.run(&ctx, json!({ "command": cmd })).await.unwrap();
        assert_eq!(out.first_text().unwrap(), "1|1|1|ses_shell_test");
    }
}
