//! Interactive PTY / shell session manager built on `resec_sandbox::process::Process`.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::process::ChildStdin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

use resec_perm::really_inside;
use resec_sandbox::process::{Process, RunningProcess, StdinMode};

/// Default per-session rolling output ring buffer capacity (256 KiB).
pub const DEFAULT_PTY_BUFFER_LIMIT: usize = 256 * 1024;
/// Default terminal height advertised in `LINES`.
pub const DEFAULT_PTY_ROWS: u16 = 24;
/// Default terminal width advertised in `COLUMNS`.
pub const DEFAULT_PTY_COLS: u16 = 80;

const MIN_BUFFER_LIMIT: usize = 16;
const MIN_DIM: u16 = 1;
const MAX_DIM: u16 = 500;
const PROCESS_POLL_INTERVAL: Duration = Duration::from_millis(25);
const EVENT_CHANNEL_CAPACITY: usize = 256;
const OUTPUT_CHANNEL_CAPACITY: usize = 256;

const BLOCKED_ENV_VARS: [&str; 6] = [
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "IFS",
];

/// Errors returned by [`PtyManager`].
#[derive(Debug, thiserror::Error)]
pub enum PtyError {
    #[error("PTY session not found: {0}")]
    NotFound(String),
    #[error("invalid PTY request: {0}")]
    InvalidInput(String),
    #[error("requested PTY working directory is outside workspace: {0}")]
    ForbiddenCwd(PathBuf),
    #[error("PTY session `{0}` has already exited")]
    AlreadyExited(String),
    #[error("failed to start PTY session: {0}")]
    Spawn(String),
    #[error("PTY I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Lifecycle state of an interactive PTY session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PtyRunState {
    Running,
    Exited,
}

/// Terminal dimensions attached to a PTY session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PtySize {
    pub rows: u16,
    pub cols: u16,
}

/// Public summary metadata for a PTY session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PtySessionInfo {
    pub id: String,
    pub title: String,
    pub command: String,
    pub args: Vec<String>,
    pub cwd: PathBuf,
    pub rows: u16,
    pub cols: u16,
    pub pid: u32,
    pub status: PtyRunState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    pub next_cursor: u64,
}

/// Creation parameters for starting a new PTY session.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PtyCreateInput {
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub cwd: Option<PathBuf>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub rows: Option<u16>,
    #[serde(default)]
    pub cols: Option<u16>,
}

/// Metadata updates accepted by [`PtyManager::update`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PtyUpdateInput {
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub size: Option<PtySize>,
    #[serde(default)]
    pub rows: Option<u16>,
    #[serde(default)]
    pub cols: Option<u16>,
}

/// Incremental slice of buffered PTY output with monotonic cursor tracking.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PtyOutputSlice {
    pub id: String,
    pub cursor: u64,
    pub next_cursor: u64,
    pub truncated: bool,
    pub data: String,
    pub data_base64: String,
    pub status: PtyRunState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
}

/// Live streamed byte chunk emitted on output arrival.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PtyOutputChunk {
    pub cursor: u64,
    pub next_cursor: u64,
    pub bytes: Vec<u8>,
}

/// Session lifecycle events emitted by [`PtyManager`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "camelCase")]
pub enum PtyEvent {
    Created {
        info: PtySessionInfo,
    },
    Updated {
        info: PtySessionInfo,
    },
    Exited {
        id: String,
        exit_code: Option<i32>,
        info: PtySessionInfo,
    },
    Deleted {
        id: String,
    },
}

struct PtyBufferState {
    info: PtySessionInfo,
    ring: VecDeque<u8>,
    start_cursor: u64,
    next_cursor: u64,
    limit: usize,
}

impl PtyBufferState {
    fn push_bytes(&mut self, bytes: &[u8]) -> Option<PtyOutputChunk> {
        if bytes.is_empty() {
            return None;
        }
        let cursor = self.next_cursor;
        let len_u64 = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        self.next_cursor = self.next_cursor.saturating_add(len_u64);

        if bytes.len() >= self.limit {
            self.ring.clear();
            let keep_from = bytes.len().saturating_sub(self.limit);
            if let Some(tail) = bytes.get(keep_from..) {
                self.ring.extend(tail.iter().copied());
            }
            let kept_u64 = u64::try_from(self.ring.len()).unwrap_or(0);
            self.start_cursor = self.next_cursor.saturating_sub(kept_u64);
        } else {
            self.ring.extend(bytes.iter().copied());
            let overflow = self.ring.len().saturating_sub(self.limit);
            if overflow > 0 {
                self.ring.drain(..overflow);
                let dropped_u64 = u64::try_from(overflow).unwrap_or(0);
                self.start_cursor = self.start_cursor.saturating_add(dropped_u64);
            }
        }

        self.info.next_cursor = self.next_cursor;
        self.info.updated_at_ms = now_ms();
        Some(PtyOutputChunk {
            cursor,
            next_cursor: self.next_cursor,
            bytes: bytes.to_vec(),
        })
    }

    fn read_slice(&self, requested_cursor: Option<u64>) -> PtyOutputSlice {
        let effective = requested_cursor
            .unwrap_or(self.start_cursor)
            .max(self.start_cursor)
            .min(self.next_cursor);
        let truncated = requested_cursor.is_some_and(|c| c < self.start_cursor);
        let offset = usize::try_from(effective.saturating_sub(self.start_cursor)).unwrap_or(0);
        let slice: Vec<u8> = self.ring.iter().skip(offset).copied().collect();
        let data = String::from_utf8_lossy(&slice).into_owned();
        let data_base64 = base64::engine::general_purpose::STANDARD.encode(&slice);
        PtyOutputSlice {
            id: self.info.id.clone(),
            cursor: effective,
            next_cursor: self.next_cursor,
            truncated,
            data,
            data_base64,
            status: self.info.status,
            exit_code: self.info.exit_code,
        }
    }
}

struct PtySessionHandle {
    state: Mutex<PtyBufferState>,
    stdin: Arc<Mutex<Option<ChildStdin>>>,
    write_lock: tokio::sync::Mutex<()>,
    process: Arc<Mutex<Option<RunningProcess>>>,
    output_tx: broadcast::Sender<PtyOutputChunk>,
    monitor_cancel: CancellationToken,
}

impl PtySessionHandle {
    fn snapshot(&self) -> PtySessionInfo {
        let guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.info.clone()
    }

    fn terminate_blocking(&self) {
        {
            let mut stdin_guard = self.stdin.lock().unwrap_or_else(PoisonError::into_inner);
            drop(stdin_guard.take());
        }
        let mut proc_guard = self.process.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(mut running) = proc_guard.take() {
            let _ = running.kill_and_wait(Duration::from_millis(500));
        }
    }
}

/// Manager owning active and recently-exited interactive PTY / shell sessions.
pub struct PtyManager {
    workspace_cwd: PathBuf,
    buffer_limit: usize,
    sessions: Arc<Mutex<HashMap<String, Arc<PtySessionHandle>>>>,
    events: broadcast::Sender<PtyEvent>,
}

impl PtyManager {
    /// Construct a new manager anchored to `workspace_cwd`.
    #[must_use]
    pub fn new(workspace_cwd: PathBuf) -> Self {
        let (events, _) = broadcast::channel(EVENT_CHANNEL_CAPACITY);
        Self {
            workspace_cwd,
            buffer_limit: DEFAULT_PTY_BUFFER_LIMIT,
            sessions: Arc::new(Mutex::new(HashMap::new())),
            events,
        }
    }

    /// Override the per-session rolling byte ring buffer capacity (clamped to `>= 16`).
    #[must_use]
    pub fn with_buffer_limit(mut self, limit: usize) -> Self {
        self.buffer_limit = limit.max(MIN_BUFFER_LIMIT);
        self
    }

    /// Subscribe to lifecycle events (`created`, `updated`, `exited`, `deleted`).
    #[must_use]
    pub fn subscribe_events(&self) -> broadcast::Receiver<PtyEvent> {
        self.events.subscribe()
    }

    fn resolve_cwd(&self, requested: Option<&Path>) -> Result<PathBuf, PtyError> {
        let candidate = match requested {
            Some(path) if !path.as_os_str().is_empty() => {
                if path.to_string_lossy().contains('\0') {
                    return Err(PtyError::InvalidInput(
                        "cwd cannot contain NUL bytes".to_string(),
                    ));
                }
                if path.is_absolute() {
                    path.to_path_buf()
                } else {
                    self.workspace_cwd.join(path)
                }
            }
            _ => self.workspace_cwd.clone(),
        };

        if !really_inside(&self.workspace_cwd, &candidate) {
            return Err(PtyError::ForbiddenCwd(candidate));
        }
        if !candidate.is_dir() {
            return Err(PtyError::InvalidInput(format!(
                "PTY cwd does not exist or is not a directory: {}",
                candidate.display()
            )));
        }
        Ok(resec_perm::real_path(&candidate).unwrap_or(candidate))
    }

    /// List all tracked PTY sessions ordered deterministically by session id.
    #[must_use]
    pub fn list(&self) -> Vec<PtySessionInfo> {
        let handles: Vec<Arc<PtySessionHandle>> = {
            let guard = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
            guard.values().cloned().collect()
        };
        let mut items: Vec<PtySessionInfo> = handles.into_iter().map(|h| h.snapshot()).collect();
        items.sort_by(|a, b| a.id.cmp(&b.id));
        items
    }

    /// Retrieve summary metadata for a single session.
    ///
    /// # Errors
    ///
    /// Returns [`PtyError::NotFound`] if the session does not exist.
    pub fn get(&self, id: &str) -> Result<PtySessionInfo, PtyError> {
        let handle = self.lookup(id)?;
        Ok(handle.snapshot())
    }

    /// Start a new sandboxed interactive PTY / shell session.
    ///
    /// # Errors
    ///
    /// Returns [`PtyError`] on invalid inputs, workspace-boundary violation, or spawn failure.
    pub async fn create(&self, input: PtyCreateInput) -> Result<PtySessionInfo, PtyError> {
        let cwd = self.resolve_cwd(input.cwd.as_deref())?;
        let command = resolve_command(input.command.as_deref())?;
        validate_args(&input.args)?;
        validate_env(&input.env)?;

        let rows = validate_dim(input.rows.unwrap_or(DEFAULT_PTY_ROWS), "rows")?;
        let cols = validate_dim(input.cols.unwrap_or(DEFAULT_PTY_COLS), "cols")?;
        let title = match input
            .title
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(t) => t.to_string(),
            None => default_title(&command),
        };
        let id = format!("pty_{}", Uuid::now_v7().simple());
        let created_at_ms = now_ms();

        let (output_tx, _) = broadcast::channel(OUTPUT_CHANNEL_CAPACITY);
        let initial_info = PtySessionInfo {
            id: id.clone(),
            title,
            command: command.clone(),
            args: input.args.clone(),
            cwd: cwd.clone(),
            rows,
            cols,
            pid: 0,
            status: PtyRunState::Running,
            exit_code: None,
            created_at_ms,
            updated_at_ms: created_at_ms,
            next_cursor: 0,
        };

        let handle = Arc::new(PtySessionHandle {
            state: Mutex::new(PtyBufferState {
                info: initial_info,
                ring: VecDeque::new(),
                start_cursor: 0,
                next_cursor: 0,
                limit: self.buffer_limit,
            }),
            stdin: Arc::new(Mutex::new(None)),
            write_lock: tokio::sync::Mutex::new(()),
            process: Arc::new(Mutex::new(None)),
            output_tx,
            monitor_cancel: CancellationToken::new(),
        });

        let mut proc_builder = Process::new(&command)
            .args(&input.args)
            .cwd(&cwd)
            .stdin(StdinMode::Piped)
            .timeout(Duration::from_hours(24))
            .env("TERM", "xterm-256color")
            .env("LINES", rows.to_string())
            .env("COLUMNS", cols.to_string())
            .label(format!("pty:{id}"));
        for (k, v) in &input.env {
            proc_builder = proc_builder.env(k, v);
        }

        let out_handle = Arc::clone(&handle);
        let err_handle = Arc::clone(&handle);
        proc_builder = proc_builder
            .on_stdout_bytes(move |bytes| append_stream_bytes(&out_handle, bytes))
            .on_stderr_bytes(move |bytes| append_stream_bytes(&err_handle, bytes));

        let mut running = tokio::task::spawn_blocking(move || proc_builder.spawn())
            .await
            .map_err(|err| PtyError::Spawn(format!("spawn join failed: {err}")))?
            .map_err(|err| PtyError::Spawn(err.to_string()))?;

        let pid = running.pid();
        let child_stdin = running.take_stdin();
        {
            let mut stdin_guard = handle.stdin.lock().unwrap_or_else(PoisonError::into_inner);
            *stdin_guard = child_stdin;
        }
        {
            let mut proc_guard = handle
                .process
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            *proc_guard = Some(running);
        }
        {
            let mut state_guard = handle.state.lock().unwrap_or_else(PoisonError::into_inner);
            state_guard.info.pid = pid;
        }

        {
            let mut map = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
            map.insert(id.clone(), Arc::clone(&handle));
        }

        let info = handle.snapshot();
        let _ = self.events.send(PtyEvent::Created { info: info.clone() });
        spawn_exit_monitor(id, Arc::clone(&handle), self.events.clone());
        Ok(info)
    }

    /// Update a session's title and/or terminal geometry metadata.
    ///
    /// # Errors
    ///
    /// Returns [`PtyError`] when the session is missing or dimensions are out of bounds.
    pub fn update(&self, id: &str, update: &PtyUpdateInput) -> Result<PtySessionInfo, PtyError> {
        let handle = self.lookup(id)?;
        let next_rows = match update.size.map(|s| s.rows).or(update.rows) {
            Some(r) => Some(validate_dim(r, "rows")?),
            None => None,
        };
        let next_cols = match update.size.map(|s| s.cols).or(update.cols) {
            Some(c) => Some(validate_dim(c, "cols")?),
            None => None,
        };

        let info = {
            let mut guard = handle.state.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(title) = update.title.as_deref().map(str::trim) {
                if title.is_empty() {
                    return Err(PtyError::InvalidInput(
                        "PTY title cannot be empty".to_string(),
                    ));
                }
                guard.info.title = title.to_string();
            }
            if let Some(r) = next_rows {
                guard.info.rows = r;
            }
            if let Some(c) = next_cols {
                guard.info.cols = c;
            }
            guard.info.updated_at_ms = now_ms();
            guard.info.clone()
        };

        let _ = self.events.send(PtyEvent::Updated { info: info.clone() });
        Ok(info)
    }

    /// Write raw bytes to the session's `stdin` pipe.
    ///
    /// # Errors
    ///
    /// Returns [`PtyError`] if the session does not exist, already exited, or writing fails.
    pub async fn write_input(&self, id: &str, data: &[u8]) -> Result<usize, PtyError> {
        let handle = self.lookup(id)?;
        let _write_guard = handle.write_lock.lock().await;
        if handle.snapshot().status == PtyRunState::Exited {
            return Err(PtyError::AlreadyExited(id.to_string()));
        }

        let payload = data.to_vec();
        let len = payload.len();
        let stdin_arc = Arc::clone(&handle.stdin);
        let id_owned = id.to_string();
        tokio::task::spawn_blocking(move || {
            use std::io::Write;
            let mut guard = stdin_arc.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(pipe) = guard.as_mut() else {
                return Err(PtyError::AlreadyExited(id_owned));
            };
            if let Err(err) = pipe.write_all(&payload) {
                return Err(if err.kind() == std::io::ErrorKind::BrokenPipe {
                    PtyError::AlreadyExited(id_owned)
                } else {
                    PtyError::Io(err)
                });
            }
            if let Err(err) = pipe.flush() {
                return Err(if err.kind() == std::io::ErrorKind::BrokenPipe {
                    PtyError::AlreadyExited(id_owned)
                } else {
                    PtyError::Io(err)
                });
            }
            Ok(())
        })
        .await
        .map_err(|err| PtyError::InvalidInput(format!("stdin write task failed: {err}")))??;

        Ok(len)
    }

    /// Read buffered output beginning from `cursor` (or the oldest retained byte when `None`).
    ///
    /// # Errors
    ///
    /// Returns [`PtyError::NotFound`] if the session does not exist.
    pub fn read_output(&self, id: &str, cursor: Option<u64>) -> Result<PtyOutputSlice, PtyError> {
        let handle = self.lookup(id)?;
        let guard = handle.state.lock().unwrap_or_else(PoisonError::into_inner);
        Ok(guard.read_slice(cursor))
    }

    /// Subscribe to live byte chunks emitted by session `id`.
    ///
    /// # Errors
    ///
    /// Returns [`PtyError::NotFound`] if the session does not exist.
    pub fn subscribe_output(
        &self,
        id: &str,
    ) -> Result<broadcast::Receiver<PtyOutputChunk>, PtyError> {
        let handle = self.lookup(id)?;
        Ok(handle.output_tx.subscribe())
    }

    /// Kill a PTY session if still running and remove it from tracking.
    ///
    /// # Errors
    ///
    /// Returns [`PtyError::NotFound`] if the session does not exist.
    pub async fn remove(&self, id: &str) -> Result<(), PtyError> {
        let removed = {
            let mut map = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
            map.remove(id)
        };
        let Some(handle) = removed else {
            return Err(PtyError::NotFound(id.to_string()));
        };
        handle.monitor_cancel.cancel();
        let kill_handle = Arc::clone(&handle);
        let _ = tokio::task::spawn_blocking(move || kill_handle.terminate_blocking()).await;
        let _ = self.events.send(PtyEvent::Deleted { id: id.to_string() });
        Ok(())
    }

    /// Terminate all active PTY sessions and clear the manager.
    pub async fn shutdown(&self) {
        let handles: Vec<(String, Arc<PtySessionHandle>)> = {
            let mut map = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
            map.drain().collect()
        };
        for (_, handle) in &handles {
            handle.monitor_cancel.cancel();
        }
        let _ = tokio::task::spawn_blocking(move || {
            for (_, handle) in handles {
                handle.terminate_blocking();
            }
        })
        .await;
    }

    fn lookup(&self, id: &str) -> Result<Arc<PtySessionHandle>, PtyError> {
        let guard = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .get(id)
            .cloned()
            .ok_or_else(|| PtyError::NotFound(id.to_string()))
    }
}

impl Drop for PtyManager {
    fn drop(&mut self) {
        let handles: Vec<Arc<PtySessionHandle>> = {
            let mut map = self.sessions.lock().unwrap_or_else(PoisonError::into_inner);
            map.drain().map(|(_, handle)| handle).collect()
        };
        for handle in handles {
            handle.monitor_cancel.cancel();
            {
                let mut stdin_guard = handle.stdin.lock().unwrap_or_else(PoisonError::into_inner);
                drop(stdin_guard.take());
            }
            let mut proc_guard = handle
                .process
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            drop(proc_guard.take());
        }
    }
}

fn append_stream_bytes(handle: &Arc<PtySessionHandle>, bytes: &[u8]) {
    let chunk = {
        let mut guard = handle.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.push_bytes(bytes)
    };
    if let Some(chunk) = chunk {
        let _ = handle.output_tx.send(chunk);
    }
}

fn spawn_exit_monitor(
    id: String,
    handle: Arc<PtySessionHandle>,
    events: broadcast::Sender<PtyEvent>,
) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(PROCESS_POLL_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                () = handle.monitor_cancel.cancelled() => break,
                _ = ticker.tick() => {
                    let exit_status = {
                        let mut proc_guard = handle.process.lock().unwrap_or_else(PoisonError::into_inner);
                        if let Some(running) = proc_guard.as_mut() {
                            running.try_result().map(|res| match res {
                                Ok(out) => out.code,
                                Err(_) => None,
                            })
                        } else {
                            Some(None)
                        }
                    };
                    if let Some(exit_code) = exit_status {
                        {
                            let mut stdin_guard = handle.stdin.lock().unwrap_or_else(PoisonError::into_inner);
                            drop(stdin_guard.take());
                        }
                        let info = {
                            let mut state_guard = handle.state.lock().unwrap_or_else(PoisonError::into_inner);
                            state_guard.info.status = PtyRunState::Exited;
                            state_guard.info.exit_code = exit_code;
                            state_guard.info.updated_at_ms = now_ms();
                            state_guard.info.clone()
                        };
                        let _ = events.send(PtyEvent::Exited { id, exit_code, info });
                        break;
                    }
                }
            }
        }
    });
}

fn resolve_command(requested: Option<&str>) -> Result<String, PtyError> {
    if let Some(raw) = requested {
        let trimmed = raw.trim();
        if trimmed.contains('\0') {
            return Err(PtyError::InvalidInput(
                "command cannot contain NUL bytes".to_string(),
            ));
        }
        if !trimmed.is_empty() {
            return Ok(trimmed.to_string());
        }
    }

    #[cfg(windows)]
    {
        Ok(std::env::var("COMSPEC")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .unwrap_or_else(|| "cmd.exe".to_string()))
    }
    #[cfg(not(windows))]
    {
        Ok(std::env::var("SHELL")
            .ok()
            .filter(|v| !v.trim().is_empty() && Path::new(v).exists())
            .unwrap_or_else(|| "/bin/sh".to_string()))
    }
}

fn validate_args(args: &[String]) -> Result<(), PtyError> {
    if args.iter().any(|arg| arg.contains('\0')) {
        return Err(PtyError::InvalidInput(
            "command arguments cannot contain NUL bytes".to_string(),
        ));
    }
    Ok(())
}

fn validate_env(env: &BTreeMap<String, String>) -> Result<(), PtyError> {
    for (key, value) in env {
        if key.is_empty() || key.contains('\0') || key.contains('=') {
            return Err(PtyError::InvalidInput(format!(
                "invalid environment variable name `{key}`"
            )));
        }
        if value.contains('\0') {
            return Err(PtyError::InvalidInput(format!(
                "environment variable `{key}` value cannot contain NUL bytes"
            )));
        }
        if BLOCKED_ENV_VARS
            .iter()
            .any(|blocked| key.eq_ignore_ascii_case(blocked))
        {
            return Err(PtyError::InvalidInput(format!(
                "environment variable `{key}` is blocked for sandbox safety"
            )));
        }
    }
    Ok(())
}

fn validate_dim(val: u16, field: &str) -> Result<u16, PtyError> {
    if (MIN_DIM..=MAX_DIM).contains(&val) {
        Ok(val)
    } else {
        Err(PtyError::InvalidInput(format!(
            "PTY {field} must be between {MIN_DIM} and {MAX_DIM}"
        )))
    }
}

fn default_title(command: &str) -> String {
    Path::new(command).file_name().map_or_else(
        || command.to_string(),
        |name| name.to_string_lossy().into_owned(),
    )
}

fn now_ms() -> u64 {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
}
