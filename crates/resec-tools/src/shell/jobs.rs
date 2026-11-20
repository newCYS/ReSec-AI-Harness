//! Managed shell process registry and foreground/background lifecycle.
//!
//! Behaviour spec: `OpenCode` (`packages/core/src/shell.ts`), running every
//! child process through [`resec_sandbox::Process`].

use std::collections::HashMap;
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use resec_sandbox::{CancelToken, ErrorCode, Process};
use serde::{Deserialize, Serialize};

use super::result::{capture_from_file, ShellCapture, DEFAULT_MAX_BYTES, DEFAULT_MAX_LINES};
use crate::error::ToolError;

/// Maximum exited shell jobs retained in memory for post-exit `output`/`get`.
pub const EXITED_JOB_LIMIT: usize = 25;
const INTERRUPT_WAIT: Duration = Duration::from_millis(500);
const POLL_STEP: Duration = Duration::from_millis(25);
const UNBOUNDED_WALL: Duration = Duration::from_hours(365 * 24);

/// Lifecycle state of a managed shell execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ShellStatus {
    Running,
    Exited,
    Timeout,
    Killed,
}

/// Snapshot metadata for a shell job.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShellJobInfo {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    pub command: String,
    pub cwd: PathBuf,
    pub shell: String,
    pub output_path: PathBuf,
    pub status: ShellStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    pub started_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_ms: Option<u64>,
    pub truncated: bool,
}

/// Finalized result for a completed or interrupted shell job.
#[derive(Debug, Clone)]
pub struct ShellJobResult {
    pub info: ShellJobInfo,
    pub capture: ShellCapture,
    pub error_message: Option<String>,
}

/// Outcome of waiting for a foreground shell invocation.
#[derive(Debug, Clone)]
pub enum ForegroundWaitOutcome {
    Completed(ShellJobResult),
    TimedOutToBackground(ShellJobInfo),
    Cancelled {
        result: ShellJobResult,
        still_running: bool,
    },
}

/// Parameters required to spawn a managed shell job.
#[derive(Debug, Clone)]
pub struct SpawnShellRequest {
    pub command: String,
    pub shell: String,
    pub args: Vec<String>,
    pub cwd: PathBuf,
    pub env: HashMap<String, String>,
    /// Explicit wall-clock deadline (applied only when started in `background` mode).
    pub background_timeout: Option<Duration>,
    pub max_lines: usize,
    pub max_bytes: usize,
}

#[derive(Default)]
struct OutputWriter {
    file: Option<File>,
    error: Option<String>,
}

impl OutputWriter {
    fn open(path: &Path) -> Self {
        if let Some(parent) = path.parent() {
            if let Err(err) = std::fs::create_dir_all(parent) {
                return Self {
                    file: None,
                    error: Some(err.to_string()),
                };
            }
        }
        match File::create(path) {
            Ok(file) => Self {
                file: Some(file),
                error: None,
            },
            Err(err) => Self {
                file: None,
                error: Some(err.to_string()),
            },
        }
    }

    fn write_chunk(&mut self, bytes: &[u8]) {
        let Some(file) = self.file.as_mut() else {
            return;
        };
        if let Err(err) = file.write_all(bytes).and_then(|()| file.flush()) {
            self.error = Some(err.to_string());
            self.file = None;
        }
    }

    fn flush(&mut self) {
        if let Some(file) = self.file.as_mut() {
            let _ = file.flush();
        }
    }

    fn close(&mut self) {
        if let Some(mut file) = self.file.take() {
            let _ = file.flush();
        }
    }
}

struct MutableJobState {
    status: ShellStatus,
    exit_code: Option<i32>,
    completed_ms: Option<u64>,
    truncated: bool,
    stop_requested: Option<ShellStatus>,
    error_message: Option<String>,
}

struct ShellJobEntry {
    id: String,
    pid: Option<u32>,
    command: String,
    cwd: PathBuf,
    shell: String,
    output_path: PathBuf,
    started_ms: u64,
    max_lines: usize,
    max_bytes: usize,
    job_cancel: CancelToken,
    writer: Arc<Mutex<OutputWriter>>,
    state: Mutex<MutableJobState>,
    done_cvar: Condvar,
}

impl ShellJobEntry {
    fn snapshot(&self) -> ShellJobInfo {
        let g = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        ShellJobInfo {
            id: self.id.clone(),
            pid: self.pid,
            command: self.command.clone(),
            cwd: self.cwd.clone(),
            shell: self.shell.clone(),
            output_path: self.output_path.clone(),
            status: g.status,
            exit_code: g.exit_code,
            started_ms: self.started_ms,
            completed_ms: g.completed_ms,
            truncated: g.truncated,
        }
    }

    fn capture(&self) -> ShellCapture {
        self.writer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .flush();
        let mut cap = capture_from_file(&self.output_path, self.max_lines, self.max_bytes);
        let g = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if g.status == ShellStatus::Killed && g.stop_requested.is_none() {
            cap.killed_reason = Some("Command was killed".to_string());
        }
        cap
    }
}

struct RegistryData {
    entries: HashMap<String, Arc<ShellJobEntry>>,
    exit_order: Vec<String>,
}

struct ManagerInner {
    output_dir: PathBuf,
    seq: AtomicU64,
    data: Mutex<RegistryData>,
}

impl Drop for ManagerInner {
    fn drop(&mut self) {
        let entries: Vec<Arc<ShellJobEntry>> = {
            let g = self.data.lock().unwrap_or_else(PoisonError::into_inner);
            g.entries.values().cloned().collect()
        };
        for entry in entries {
            let is_running = entry
                .state
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .completed_ms
                .is_none();
            if is_running {
                entry.job_cancel.cancel();
            }
        }
    }
}

/// Thread-safe manager tracking running and recently exited shell jobs.
#[derive(Clone)]
pub struct ShellJobManager {
    inner: Arc<ManagerInner>,
}

impl std::fmt::Debug for ShellJobManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShellJobManager")
            .field("output_dir", &self.inner.output_dir)
            .finish_non_exhaustive()
    }
}

impl Default for ShellJobManager {
    fn default() -> Self {
        Self::new(std::env::temp_dir().join("resec-shell"))
    }
}

impl ShellJobManager {
    /// Create a job manager storing spilled/streamed output files under `output_dir`.
    #[must_use]
    pub fn new(output_dir: PathBuf) -> Self {
        Self {
            inner: Arc::new(ManagerInner {
                output_dir,
                seq: AtomicU64::new(1),
                data: Mutex::new(RegistryData {
                    entries: HashMap::new(),
                    exit_order: Vec::new(),
                }),
            }),
        }
    }

    fn next_id(&self) -> String {
        let seq = self.inner.seq.fetch_add(1, Ordering::Relaxed);
        let ts = now_millis();
        format!("sh_{ts:08x}{seq:04x}")
    }

    /// Spawn a new managed shell process under `resec_sandbox::Process`.
    ///
    /// # Errors
    ///
    /// Returns [`ToolError`] if launching the child process or its waiter thread fails.
    #[allow(clippy::too_many_lines)]
    pub fn spawn_managed(&self, req: SpawnShellRequest) -> Result<ShellJobInfo, ToolError> {
        let id = self.next_id();
        let output_path = self.inner.output_dir.join(format!("{id}.out"));
        let writer = Arc::new(Mutex::new(OutputWriter::open(&output_path)));
        let job_cancel = CancelToken::new();

        let wall = req.background_timeout.unwrap_or(UNBOUNDED_WALL);
        let out_writer = writer.clone();
        let err_writer = writer.clone();

        let mut proc = Process::new(&req.shell)
            .args(&req.args)
            .cwd(&req.cwd)
            .timeout(wall)
            .stdout_cap(0)
            .stderr_cap(0)
            .cancel(job_cancel.clone())
            .label(format!("shell:{id}"))
            .on_stdout_bytes(move |chunk| {
                out_writer
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .write_chunk(chunk);
            })
            .on_stderr_bytes(move |chunk| {
                err_writer
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .write_chunk(chunk);
            });

        for (k, v) in &req.env {
            proc = proc.env(k, v);
        }

        let running = proc.spawn().map_err(|err| {
            ToolError::new(
                crate::error::ErrorCode::ProgramFailed,
                format!("Failed to start shell process: {}", err.message),
            )
        })?;

        let pid = Some(running.pid());
        let started_ms = now_millis();
        let entry = Arc::new(ShellJobEntry {
            id: id.clone(),
            pid,
            command: req.command,
            cwd: req.cwd,
            shell: req.shell,
            output_path,
            started_ms,
            max_lines: if req.max_lines == 0 {
                DEFAULT_MAX_LINES
            } else {
                req.max_lines
            },
            max_bytes: if req.max_bytes == 0 {
                DEFAULT_MAX_BYTES
            } else {
                req.max_bytes
            },
            job_cancel,
            writer,
            state: Mutex::new(MutableJobState {
                status: ShellStatus::Running,
                exit_code: None,
                completed_ms: None,
                truncated: false,
                stop_requested: None,
                error_message: None,
            }),
            done_cvar: Condvar::new(),
        });

        {
            let mut g = self
                .inner
                .data
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            g.entries.insert(id.clone(), entry.clone());
        }

        let inner_weak = Arc::downgrade(&self.inner);
        let entry_for_thread = entry.clone();
        std::thread::Builder::new()
            .name(format!("shell-job-{id}"))
            .spawn(move || {
                let outcome = running.wait();
                entry_for_thread
                    .writer
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .close();

                let capture = capture_from_file(
                    &entry_for_thread.output_path,
                    entry_for_thread.max_lines,
                    entry_for_thread.max_bytes,
                );
                let finished_at = now_millis();

                {
                    let mut st = entry_for_thread
                        .state
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    let requested = st.stop_requested;
                    match outcome {
                        Ok(out) => {
                            st.status = requested.unwrap_or(ShellStatus::Exited);
                            st.exit_code = out.code;
                        }
                        Err(err) => {
                            if requested == Some(ShellStatus::Killed)
                                || err.code == ErrorCode::Cancelled
                            {
                                st.status = ShellStatus::Killed;
                            } else if err.code == ErrorCode::TimedOut {
                                st.status = ShellStatus::Timeout;
                            } else {
                                st.status = ShellStatus::Exited;
                                st.error_message = Some(err.message.clone());
                            }
                        }
                    }
                    st.completed_ms = Some(finished_at);
                    st.truncated = capture.truncated;
                }
                entry_for_thread.done_cvar.notify_all();

                if let Some(inner) = inner_weak.upgrade() {
                    record_exit_and_evict(&inner, &entry_for_thread.id);
                }
            })
            .map_err(|err| {
                entry.job_cancel.cancel();
                ToolError::internal(format!("Failed to start shell waiter thread: {err}"))
            })?;

        Ok(entry.snapshot())
    }

    /// Wait for `id` in foreground until completion, `timeout` promotion to background, or `cancel`.
    ///
    /// # Errors
    ///
    /// Returns [`ToolError`] if `id` is unknown.
    pub fn wait_foreground(
        &self,
        id: &str,
        timeout: Option<Duration>,
        cancel: &CancelToken,
    ) -> Result<ForegroundWaitOutcome, ToolError> {
        let entry = self.entry(id)?;
        let deadline = timeout.map(|d| Instant::now() + d);

        let mut st = entry.state.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            if st.completed_ms.is_some() {
                let error_message = st.error_message.clone();
                drop(st);
                let capture = entry.capture();
                let info = entry.snapshot();
                return Ok(ForegroundWaitOutcome::Completed(ShellJobResult {
                    info,
                    capture,
                    error_message,
                }));
            }

            if cancel.is_cancelled() {
                st.stop_requested = Some(ShellStatus::Killed);
                entry.job_cancel.cancel();
                let stop_deadline = Instant::now() + INTERRUPT_WAIT;
                while st.completed_ms.is_none() {
                    let rem = stop_deadline.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        break;
                    }
                    let (guard, _) = entry
                        .done_cvar
                        .wait_timeout(st, rem.min(POLL_STEP))
                        .unwrap_or_else(PoisonError::into_inner);
                    st = guard;
                }
                let still_running = st.completed_ms.is_none();
                let error_message = st.error_message.clone();
                drop(st);
                let capture = entry.capture();
                let info = entry.snapshot();
                return Ok(ForegroundWaitOutcome::Cancelled {
                    result: ShellJobResult {
                        info,
                        capture,
                        error_message,
                    },
                    still_running,
                });
            }

            let step = match deadline {
                Some(dl) => {
                    let rem = dl.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        drop(st);
                        return Ok(ForegroundWaitOutcome::TimedOutToBackground(
                            entry.snapshot(),
                        ));
                    }
                    rem.min(POLL_STEP)
                }
                None => POLL_STEP,
            };
            let (guard, _) = entry
                .done_cvar
                .wait_timeout(st, step)
                .unwrap_or_else(PoisonError::into_inner);
            st = guard;
        }
    }

    /// List all currently running shell jobs.
    #[must_use]
    pub fn list(&self) -> Vec<ShellJobInfo> {
        let entries: Vec<Arc<ShellJobEntry>> = {
            let g = self
                .inner
                .data
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            g.entries.values().cloned().collect()
        };
        entries
            .into_iter()
            .map(|e| e.snapshot())
            .filter(|info| info.status == ShellStatus::Running)
            .collect()
    }

    /// Fetch the latest snapshot for `id`.
    ///
    /// # Errors
    ///
    /// Returns [`ToolError`] if `id` is unknown or evicted.
    pub fn get(&self, id: &str) -> Result<ShellJobInfo, ToolError> {
        Ok(self.entry(id)?.snapshot())
    }

    /// Block until `id` terminates (or `wait_limit` elapses) and return its info.
    ///
    /// # Errors
    ///
    /// Returns [`ToolError`] if `id` is unknown.
    pub fn wait(&self, id: &str, wait_limit: Option<Duration>) -> Result<ShellJobInfo, ToolError> {
        let entry = self.entry(id)?;
        let deadline = wait_limit.map(|d| Instant::now() + d);
        let mut st = entry.state.lock().unwrap_or_else(PoisonError::into_inner);
        while st.completed_ms.is_none() {
            let step = match deadline {
                Some(dl) => {
                    let rem = dl.saturating_duration_since(Instant::now());
                    if rem.is_zero() {
                        break;
                    }
                    rem.min(POLL_STEP)
                }
                None => POLL_STEP,
            };
            let (guard, _) = entry
                .done_cvar
                .wait_timeout(st, step)
                .unwrap_or_else(PoisonError::into_inner);
            st = guard;
        }
        drop(st);
        Ok(entry.snapshot())
    }

    /// Stop a running shell job without removing its output log.
    ///
    /// # Errors
    ///
    /// Returns [`ToolError`] if `id` is unknown.
    pub fn stop(&self, id: &str) -> Result<ShellJobInfo, ToolError> {
        let entry = self.entry(id)?;
        {
            let mut st = entry.state.lock().unwrap_or_else(PoisonError::into_inner);
            if st.completed_ms.is_none() {
                st.stop_requested = Some(ShellStatus::Killed);
                entry.job_cancel.cancel();
            }
        }
        Ok(entry.snapshot())
    }

    /// Read the current bounded capture for `id`.
    ///
    /// # Errors
    ///
    /// Returns [`ToolError`] if `id` is unknown.
    pub fn output(&self, id: &str) -> Result<ShellJobResult, ToolError> {
        let entry = self.entry(id)?;
        let capture = entry.capture();
        let error_message = entry
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .error_message
            .clone();
        Ok(ShellJobResult {
            info: entry.snapshot(),
            capture,
            error_message,
        })
    }

    /// Stop (if running) and delete a shell entry and its output file.
    ///
    /// # Errors
    ///
    /// Returns [`ToolError`] if `id` is unknown.
    pub fn remove(&self, id: &str) -> Result<(), ToolError> {
        let entry = {
            let mut g = self
                .inner
                .data
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            g.exit_order.retain(|item| item != id);
            g.entries
                .remove(id)
                .ok_or_else(|| ToolError::not_found(format!("Shell command not found: {id}")))?
        };
        entry.job_cancel.cancel();
        let _ = std::fs::remove_file(&entry.output_path);
        Ok(())
    }

    fn entry(&self, id: &str) -> Result<Arc<ShellJobEntry>, ToolError> {
        let g = self
            .inner
            .data
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        g.entries
            .get(id)
            .cloned()
            .ok_or_else(|| ToolError::not_found(format!("Shell command not found: {id}")))
    }
}

fn record_exit_and_evict(inner: &ManagerInner, id: &str) {
    let mut evicted = Vec::new();
    {
        let mut g = inner.data.lock().unwrap_or_else(PoisonError::into_inner);
        if !g.entries.contains_key(id) {
            return;
        }
        g.exit_order.push(id.to_string());
        while g.exit_order.len() > EXITED_JOB_LIMIT {
            let oldest = g.exit_order.remove(0);
            if let Some(removed) = g.entries.remove(&oldest) {
                evicted.push(removed);
            }
        }
    }
    for entry in evicted {
        let _ = std::fs::remove_file(&entry.output_path);
    }
}

fn now_millis() -> u64 {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis());
    u64::try_from(millis).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shell::select::{resolve_shell, shell_args, shell_name, ResolvePriority};
    use tempfile::tempdir;

    #[test]
    fn dropping_manager_cancels_running_background_jobs() {
        let dir = tempdir().unwrap();
        let manager = ShellJobManager::new(dir.path().to_path_buf());
        let shell = resolve_shell(None, ResolvePriority::Compat);
        let cmd = match shell_name(&shell).as_str() {
            "pwsh" | "powershell" => "Start-Sleep -Seconds 30",
            "cmd" => "ping -n 30 127.0.0.1 >nul",
            _ => "sleep 30",
        };
        let info = manager
            .spawn_managed(SpawnShellRequest {
                command: cmd.to_string(),
                args: shell_args(&shell, cmd),
                shell,
                cwd: dir.path().to_path_buf(),
                env: HashMap::new(),
                background_timeout: None,
                max_lines: DEFAULT_MAX_LINES,
                max_bytes: DEFAULT_MAX_BYTES,
            })
            .unwrap();
        assert_eq!(info.status, ShellStatus::Running);
        assert_eq!(manager.list().len(), 1);
        drop(manager);
    }
}
