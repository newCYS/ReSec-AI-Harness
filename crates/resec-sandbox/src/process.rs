//! Owned processes: sandboxed process runner for ReSec AI.
//!
//! Adapted from Craft Anything (`crates/platform/src/process.rs`), MIT OR Apache-2.0.
//!
//! # Guarantees
//! - `stdin` is closed by default (`/dev/null`), fed from bytes we own, or a caller-controlled pipe; never inherited.
//! - A wall-clock deadline always applies (default 2 minutes) plus an optional idle deadline (no output produced).
//! - `stdout` and `stderr` are drained on their own background threads and capped, so OS pipes never fill or hang.
//! - On timeout, cancel, or drop, the whole process group (Unix) or Job Object (Windows) is killed.
//! - Missing programs or non-zero exits (with [`Process::run_checked`]) produce structured [`ProcessError`]s with plain-English remediation.
//! - Never panics.

use std::ffi::{OsStr, OsString};
use std::fmt::Write as FmtWrite;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{ChildStdin, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, TryRecvError};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use process_wrap::std::{ChildWrapper, CommandWrap};

use crate::cancel::CancelToken;
use crate::error::{ErrorCode, ProcessError};

/// Callback returning true when execution should be cancelled.
pub type Cancel = Arc<dyn Fn() -> bool + Send + Sync>;
/// Line sink receiving lossily-decoded UTF-8 lines from stdout/stderr.
pub type LineSink = Arc<dyn Fn(&str) + Send + Sync>;
/// Raw byte chunk sink receiving streamed bytes immediately as they arrive.
pub type ByteSink = Arc<dyn Fn(&[u8]) + Send + Sync>;

/// Connection mode for the child's `stdin`.
#[derive(Debug, Clone, Default)]
pub enum StdinMode {
    /// Closed: child receives EOF immediately and never hangs at an interactive prompt.
    #[default]
    Closed,
    /// Bytes written on a background thread, after which the stdin pipe is closed.
    Bytes(Vec<u8>),
    /// Piped: caller takes the stdin handle via [`RunningProcess::take_stdin`].
    Piped,
}

/// Default wall-clock deadline (120 seconds).
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(120);
/// Default stdout output cap (16 MiB).
pub const DEFAULT_STDOUT_CAP: usize = 16 * 1024 * 1024;
/// Default stderr output cap (1 MiB).
pub const DEFAULT_STDERR_CAP: usize = 1024 * 1024;

const DRAIN_GRACE: Duration = Duration::from_secs(2);
const MAX_LINE: usize = 16 * 1024 * 1024;

/// Fluent builder for a sandboxed process.
#[derive(Clone)]
pub struct Process {
    program: OsString,
    args: Vec<OsString>,
    env: Vec<(OsString, Option<OsString>)>,
    env_clear: bool,
    cwd: Option<PathBuf>,
    stdin: StdinMode,
    wall: Duration,
    idle: Option<Duration>,
    stdout_cap: usize,
    stderr_cap: usize,
    cancel: Option<Cancel>,
    on_stdout: Option<LineSink>,
    on_stderr: Option<LineSink>,
    on_stdout_bytes: Option<ByteSink>,
    on_stderr_bytes: Option<ByteSink>,
    label: Option<String>,
    remediation: Option<String>,
    hands_off: bool,
}

impl std::fmt::Debug for Process {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Redact args and env to prevent accidental secret leaks in debug formats.
        f.debug_struct("Process")
            .field("program", &self.program)
            .field("args_count", &self.args.len())
            .field("timeout", &self.wall)
            .finish_non_exhaustive()
    }
}

/// Output collected from a finished process execution.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Output {
    pub code: Option<i32>,
    pub success: bool,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub duration: Duration,
}

impl Output {
    #[must_use]
    pub fn stdout_text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }

    #[must_use]
    pub fn stderr_text(&self) -> String {
        String::from_utf8_lossy(&self.stderr).into_owned()
    }
}

impl Process {
    #[must_use]
    pub fn new(program: impl AsRef<OsStr>) -> Self {
        Self {
            program: program.as_ref().to_owned(),
            args: Vec::new(),
            env: Vec::new(),
            env_clear: false,
            cwd: None,
            stdin: StdinMode::Closed,
            wall: DEFAULT_TIMEOUT,
            idle: None,
            stdout_cap: DEFAULT_STDOUT_CAP,
            stderr_cap: DEFAULT_STDERR_CAP,
            cancel: None,
            on_stdout: None,
            on_stderr: None,
            on_stdout_bytes: None,
            on_stderr_bytes: None,
            label: None,
            remediation: None,
            hands_off: false,
        }
    }

    #[must_use]
    pub fn arg(mut self, a: impl AsRef<OsStr>) -> Self {
        self.args.push(a.as_ref().to_owned());
        self
    }

    #[must_use]
    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        self.args
            .extend(args.into_iter().map(|a| a.as_ref().to_owned()));
        self
    }

    #[must_use]
    pub fn env(mut self, k: impl AsRef<OsStr>, v: impl AsRef<OsStr>) -> Self {
        self.env
            .push((k.as_ref().to_owned(), Some(v.as_ref().to_owned())));
        self
    }

    #[must_use]
    pub fn env_remove(mut self, k: impl AsRef<OsStr>) -> Self {
        self.env.push((k.as_ref().to_owned(), None));
        self
    }

    #[must_use]
    pub fn env_clear(mut self) -> Self {
        self.env_clear = true;
        self
    }

    #[must_use]
    pub fn cwd(mut self, dir: impl Into<PathBuf>) -> Self {
        self.cwd = Some(dir.into());
        self
    }

    #[must_use]
    pub fn stdin(mut self, mode: StdinMode) -> Self {
        self.stdin = mode;
        self
    }

    #[must_use]
    pub fn stdin_bytes(self, bytes: impl Into<Vec<u8>>) -> Self {
        self.stdin(StdinMode::Bytes(bytes.into()))
    }

    #[must_use]
    pub fn timeout(mut self, d: Duration) -> Self {
        self.wall = d;
        self
    }

    #[must_use]
    pub fn idle_timeout(mut self, d: Duration) -> Self {
        self.idle = Some(d);
        self
    }

    #[must_use]
    pub fn stdout_cap(mut self, bytes: usize) -> Self {
        self.stdout_cap = bytes;
        self
    }

    #[must_use]
    pub fn stderr_cap(mut self, bytes: usize) -> Self {
        self.stderr_cap = bytes;
        self
    }

    #[must_use]
    pub fn cancel_when(mut self, f: impl Fn() -> bool + Send + Sync + 'static) -> Self {
        self.cancel = Some(Arc::new(f));
        self
    }

    #[must_use]
    pub fn cancel(mut self, c: CancelToken) -> Self {
        self.cancel = Some(Arc::new(move || c.is_cancelled()));
        self
    }

    #[must_use]
    pub fn on_stdout_line(mut self, f: impl Fn(&str) + Send + Sync + 'static) -> Self {
        self.on_stdout = Some(Arc::new(f));
        self
    }

    #[must_use]
    pub fn on_stderr_line(mut self, f: impl Fn(&str) + Send + Sync + 'static) -> Self {
        self.on_stderr = Some(Arc::new(f));
        self
    }

    #[must_use]
    pub fn on_stdout_bytes(mut self, f: impl Fn(&[u8]) + Send + Sync + 'static) -> Self {
        self.on_stdout_bytes = Some(Arc::new(f));
        self
    }

    #[must_use]
    pub fn on_stderr_bytes(mut self, f: impl Fn(&[u8]) + Send + Sync + 'static) -> Self {
        self.on_stderr_bytes = Some(Arc::new(f));
        self
    }

    #[must_use]
    pub fn label(mut self, l: impl Into<String>) -> Self {
        self.label = Some(l.into());
        self
    }

    #[must_use]
    pub fn remediation(mut self, r: impl Into<String>) -> Self {
        self.remediation = Some(r.into());
        self
    }

    #[must_use]
    pub fn hands_off(mut self) -> Self {
        self.hands_off = true;
        self
    }

    fn display(&self) -> String {
        self.label.clone().unwrap_or_else(|| {
            Path::new(&self.program).file_name().map_or_else(
                || self.program.to_string_lossy().into_owned(),
                |n| n.to_string_lossy().into_owned(),
            )
        })
    }

    /// Run to completion (blocking the caller).
    ///
    /// # Errors
    ///
    /// Returns [`ProcessError`] if spawning fails, a deadline expires, or execution is cancelled.
    pub fn run(self) -> Result<Output, ProcessError> {
        let running = self.spawn()?;
        running.wait()
    }

    /// Run to completion, converting any non-zero exit code to `ProcessError`.
    ///
    /// # Errors
    ///
    /// Returns [`ProcessError`] if the program fails, exits with non-zero status, times out, or is cancelled.
    pub fn run_checked(self) -> Result<Output, ProcessError> {
        let name = self.display();
        let command = printable_command(&self.program, &self.args);
        let out = self.run()?;
        if out.success {
            Ok(out)
        } else {
            Err(nonzero_error_with(&name, &out, Some(&command)))
        }
    }

    /// Spawn the process under background supervision.
    ///
    /// # Errors
    ///
    /// Returns [`ProcessError`] if spawning the child process fails.
    #[allow(clippy::too_many_lines)]
    pub fn spawn(self) -> Result<RunningProcess, ProcessError> {
        let name = self.display();
        let (program, lead) = crate::which::launch_target(&self.program);

        let mut wrap = CommandWrap::with_new(&program, |cmd| {
            cmd.args(&lead).args(&self.args);
            if self.env_clear {
                cmd.env_clear();
            } else {
                use_search_path(cmd);
            }
            for (k, v) in &self.env {
                match v {
                    Some(val) => cmd.env(k, val),
                    None => cmd.env_remove(k),
                };
            }
            if let Some(dir) = &self.cwd {
                cmd.current_dir(dir);
            }
            cmd.stdin(match self.stdin {
                StdinMode::Closed => Stdio::null(),
                StdinMode::Bytes(_) | StdinMode::Piped => Stdio::piped(),
            });
            cmd.stdout(Stdio::piped());
            cmd.stderr(Stdio::piped());
        });

        #[cfg(unix)]
        wrap.wrap(process_wrap::std::ProcessGroup::leader());

        #[cfg(windows)]
        wrap.wrap(process_wrap::std::JobObject)
            .wrap(process_wrap::std::CreationFlags(
                windows::Win32::System::Threading::CREATE_NO_WINDOW,
            ));

        let mut child = spawn_retrying(|| wrap.spawn()).map_err(|e| {
            spawn_error(
                &name,
                &self.program,
                self.cwd.as_deref(),
                &e,
                self.remediation.as_deref(),
            )
        })?;

        let pid = child.id();
        let start = Instant::now();
        let activity = Arc::new(AtomicU64::new(0));

        let mut stdin_pipe = child.stdin().take();
        let mut user_stdin = None;
        match &self.stdin {
            StdinMode::Bytes(bytes) => {
                if let Some(mut pipe) = stdin_pipe.take() {
                    let bytes = bytes.clone();
                    let _ =
                        std::thread::Builder::new()
                            .name("proc-stdin".into())
                            .spawn(move || {
                                let _ = pipe.write_all(&bytes);
                                let _ = pipe.flush();
                            });
                }
            }
            StdinMode::Piped => user_stdin = stdin_pipe.take(),
            StdinMode::Closed => {}
        }

        let out_buf = Arc::new(Mutex::new(Capped::new(self.stdout_cap)));
        let err_buf = Arc::new(Mutex::new(Capped::new(self.stderr_cap)));
        let mut readers = Vec::new();
        if let Some(r) = child.stdout().take() {
            readers.push(spawn_reader(
                r,
                out_buf.clone(),
                self.on_stdout.clone(),
                self.on_stdout_bytes.clone(),
                activity.clone(),
                start,
            ));
        }
        if let Some(r) = child.stderr().take() {
            readers.push(spawn_reader(
                r,
                err_buf.clone(),
                self.on_stderr.clone(),
                self.on_stderr_bytes.clone(),
                activity.clone(),
                start,
            ));
        }

        let kill = Arc::new(AtomicBool::new(false));
        let (tx, rx) = std::sync::mpsc::channel();
        let sup = Supervisor {
            child,
            name: name.clone(),
            start,
            wall: self.wall,
            idle: self.idle,
            hands_off: self.hands_off,
            cancel: self.cancel.clone(),
            kill: kill.clone(),
            activity,
            readers,
            out_buf,
            err_buf,
        };

        let spawned = std::thread::Builder::new()
            .name(format!("proc-{name}"))
            .spawn(move || {
                let r = sup.run();
                let _ = tx.send(r);
            });

        if let Err(e) = spawned {
            return Err(ProcessError::new(
                ErrorCode::ProgramFailed,
                format!("Could not start supervision thread for {name}: {e}"),
            ));
        }

        Ok(RunningProcess {
            pid,
            name,
            stdin: user_stdin,
            kill,
            rx,
            result: None,
            hands_off: self.hands_off,
        })
    }
}

fn spawn_retrying<T>(mut spawn: impl FnMut() -> std::io::Result<T>) -> std::io::Result<T> {
    let mut wait = Duration::from_millis(5);
    for _ in 0..6 {
        match spawn() {
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                std::thread::sleep(wait);
            }
            started => return started,
        }
        wait = wait.saturating_mul(2);
    }
    spawn()
}

fn use_search_path(cmd: &mut std::process::Command) {
    if let Some(p) = crate::which::search_path() {
        cmd.env("PATH", p);
    }
}

fn spawn_error(
    name: &str,
    program: &OsStr,
    cwd: Option<&Path>,
    e: &std::io::Error,
    remediation: Option<&str>,
) -> ProcessError {
    let looked_up = if cfg!(unix) {
        started_from(program, cwd)
    } else {
        PathBuf::from(program)
    };
    let found = crate::which::which_in(&looked_up.to_string_lossy(), crate::which::search_path())
        .into_iter()
        .next();
    spawn_error_for(name, program, e, remediation, found)
}

fn started_from(program: &OsStr, cwd: Option<&Path>) -> PathBuf {
    let path = Path::new(program);
    match cwd {
        Some(dir) if path.is_relative() && path.components().count() > 1 => dir.join(path),
        _ => path.to_path_buf(),
    }
}

fn spawn_error_for(
    name: &str,
    program: &OsStr,
    e: &std::io::Error,
    remediation: Option<&str>,
    found: Option<PathBuf>,
) -> ProcessError {
    match (e.kind(), found) {
        (std::io::ErrorKind::NotFound, Some(path)) => ProcessError::new(
            ErrorCode::ProgramFailed,
            format!("{name} is at {} but could not be started: {e}.", path.display()),
        )
        .with_remediation(format!(
            "The executable file exists, but a dependency or interpreter is missing. Run `{}` in a terminal to diagnose.",
            program.to_string_lossy()
        ))
        .with_details(serde_json::json!({
            "program": program.to_string_lossy(),
            "reason": "found_but_not_started",
            "path": path.to_string_lossy(),
        })),
        (kind, _) => spawn_error_kind(name, program, e, kind, remediation),
    }
}

fn spawn_error_kind(
    name: &str,
    program: &OsStr,
    e: &std::io::Error,
    kind: std::io::ErrorKind,
    remediation: Option<&str>,
) -> ProcessError {
    match kind {
        std::io::ErrorKind::NotFound
            if Path::new(program)
                .parent()
                .is_some_and(|p| !p.as_os_str().is_empty()) =>
        {
            ProcessError::new(
                ErrorCode::NotFound,
                format!(
                    "{name} should be at {}, but the file was not found.",
                    program.to_string_lossy()
                ),
            )
            .with_remediation(remediation.map_or_else(
                || format!("Install {name}, or configure its absolute path in settings."),
                str::to_string,
            ))
            .with_details(serde_json::json!({
                "program": program.to_string_lossy(),
                "reason": "path_missing",
            }))
        }
        std::io::ErrorKind::NotFound => ProcessError::new(
            ErrorCode::NotFound,
            format!("{name} is not installed or was not found on PATH."),
        )
        .with_remediation(remediation.map_or_else(
            || format!("Install {name}, or configure its absolute path in settings."),
            str::to_string,
        ))
        .with_details(serde_json::json!({
            "program": program.to_string_lossy(),
            "reason": "not_found",
        })),
        std::io::ErrorKind::PermissionDenied => ProcessError::new(
            ErrorCode::NoPermission,
            format!("{name} could not be started: permission denied."),
        )
        .with_remediation("Verify file execution permissions and user access rights."),
        _ => ProcessError::new(
            ErrorCode::ProgramFailed,
            format!("{name} could not be started: {e}"),
        ),
    }
}

fn tail(bytes: &[u8], n: usize) -> String {
    let start = bytes.len().saturating_sub(n);
    String::from_utf8_lossy(bytes.get(start..).unwrap_or_default()).into_owned()
}

const MAX_SHOWN_ARG: usize = 200;
const SHOWN_OUTPUT_LINES: usize = 15;
const SHOWN_OUTPUT_LINE_CHARS: usize = 300;

#[must_use]
pub fn printable_command<S: AsRef<OsStr>>(program: &OsStr, args: &[S]) -> String {
    let mut words = vec![shell_word(&program.to_string_lossy())];
    let mut mask_next = false;
    for arg in args {
        let arg = arg.as_ref().to_string_lossy();
        let secret_flag =
            arg.starts_with('-') && is_secret_name(arg.split('=').next().unwrap_or_default());
        words.push(if mask_next {
            "<hidden>".to_string()
        } else if let (true, Some((flag, _))) = (secret_flag, arg.split_once('=')) {
            format!("{}=<hidden>", shell_word(flag))
        } else if arg.chars().count() > MAX_SHOWN_ARG {
            format!("<{} characters omitted>", arg.chars().count())
        } else {
            shell_word(&arg)
        });
        mask_next = secret_flag && !arg.contains('=');
    }
    words.join(" ")
}

fn is_secret_name(flag: &str) -> bool {
    let flag = flag.to_ascii_lowercase();
    [
        "token",
        "secret",
        "password",
        "passwd",
        "api-key",
        "api_key",
        "apikey",
        "credential",
    ]
    .iter()
    .any(|s| flag.contains(s))
}

fn shell_word(s: &str) -> String {
    if !s.is_empty()
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./=:@%+,\\".contains(c))
    {
        return s.to_string();
    }
    format!("'{}'", s.replace('\'', "'\\''"))
}

#[must_use]
pub fn output_excerpt(text: &str) -> String {
    let lines: Vec<&str> = text.lines().filter(|l| !l.trim().is_empty()).collect();
    let from = lines.len().saturating_sub(SHOWN_OUTPUT_LINES);
    lines
        .get(from..)
        .unwrap_or_default()
        .iter()
        .map(|l| {
            if l.chars().count() > SHOWN_OUTPUT_LINE_CHARS {
                format!(
                    "{}…",
                    l.chars().take(SHOWN_OUTPUT_LINE_CHARS).collect::<String>()
                )
            } else {
                (*l).to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn headline(text: &str) -> String {
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    let above_trace = lines
        .iter()
        .rposition(|l| is_stack_frame(l))
        .and_then(|last| {
            let frames_start = lines
                .get(..=last)
                .unwrap_or_default()
                .iter()
                .rposition(|l| !is_stack_frame(l))?;
            lines.get(frames_start)
        });
    above_trace
        .or_else(|| lines.last())
        .map(|l| (*l).to_string())
        .unwrap_or_default()
}

fn is_stack_frame(line: &str) -> bool {
    let at_line = line.starts_with("at ")
        && line
            .trim_end_matches(')')
            .rsplit(':')
            .next()
            .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
    at_line || (line.starts_with("... ") && line.ends_with(" more"))
}

#[must_use]
pub fn nonzero_error(name: &str, out: &Output) -> ProcessError {
    nonzero_error_with(name, out, None)
}

#[must_use]
pub fn nonzero_error_with(name: &str, out: &Output, command: Option<&str>) -> ProcessError {
    let code = out
        .code
        .map_or_else(|| "a signal".to_string(), |c| c.to_string());
    let stderr_tail = tail(&out.stderr, 2000);
    let context = if stderr_tail.trim().is_empty() {
        tail(&out.stdout, 2000)
    } else {
        stderr_tail
    };
    let first_line = headline(&String::from_utf8_lossy(
        if out.stderr.iter().all(u8::is_ascii_whitespace) {
            &out.stdout
        } else {
            &out.stderr
        },
    ));

    let msg = if first_line.is_empty() {
        format!("{name} stopped with exit code {code}.")
    } else {
        format!("{name} stopped with exit code {code}: {first_line}")
    };

    let excerpt = output_excerpt(&context);
    let mut said = if excerpt.is_empty() {
        format!("{name} produced no diagnostic output.")
    } else {
        format!("Last output from {name}:\n{excerpt}")
    };
    if let Some(cmd) = command {
        let _ = FmtWrite::write_fmt(
            &mut said,
            format_args!("\n\nTo reproduce manually, run:\n{cmd}"),
        );
    }

    ProcessError::new(ErrorCode::ProgramFailed, msg)
        .with_remediation(said)
        .with_details(serde_json::json!({
            "exit_code": out.code,
            "output_tail": context,
            "command": command,
        }))
}

/// A running process being supervised in the background. Dropping it terminates the process group/Job Object.
pub struct RunningProcess {
    pid: u32,
    name: String,
    stdin: Option<ChildStdin>,
    kill: Arc<AtomicBool>,
    rx: Receiver<Result<Output, ProcessError>>,
    result: Option<Result<Output, ProcessError>>,
    hands_off: bool,
}

impl std::fmt::Debug for RunningProcess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunningProcess")
            .field("pid", &self.pid)
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl RunningProcess {
    #[must_use]
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Access the stdin pipe if spawned with [`StdinMode::Piped`].
    pub fn take_stdin(&mut self) -> Option<ChildStdin> {
        self.stdin.take()
    }

    /// Request process termination.
    pub fn kill(&self) {
        self.kill.store(true, Ordering::SeqCst);
    }

    /// Terminate and wait up to `d` for confirmation.
    pub fn kill_and_wait(&mut self, d: Duration) -> bool {
        self.kill();
        self.pull(Some(d));
        self.result.is_some()
    }

    fn pull(&mut self, block: Option<Duration>) {
        if self.result.is_some() {
            return;
        }
        let got = match block {
            None => match self.rx.try_recv() {
                Ok(r) => Some(r),
                Err(TryRecvError::Empty) => None,
                Err(TryRecvError::Disconnected) => Some(Err(ProcessError::internal(format!(
                    "Lost track of {}",
                    self.name
                )))),
            },
            Some(d) => match self.rx.recv_timeout(d) {
                Ok(r) => Some(r),
                Err(RecvTimeoutError::Timeout) => None,
                Err(RecvTimeoutError::Disconnected) => Some(Err(ProcessError::internal(format!(
                    "Lost track of {}",
                    self.name
                )))),
            },
        };
        self.result = got;
    }

    /// Non-blocking check for process completion.
    pub fn try_result(&mut self) -> Option<&Result<Output, ProcessError>> {
        self.pull(None);
        self.result.as_ref()
    }

    pub fn is_finished(&mut self) -> bool {
        self.try_result().is_some()
    }

    /// Block until completion (deadlines still apply).
    ///
    /// # Errors
    ///
    /// Returns [`ProcessError`] if the deadline expires, the run is cancelled, or the process fails.
    pub fn wait(mut self) -> Result<Output, ProcessError> {
        self.stdin = None;
        loop {
            self.pull(Some(Duration::from_millis(100)));
            if let Some(r) = self.result.take() {
                return r;
            }
        }
    }

    /// Block for at most `d`.
    pub fn wait_timeout(&mut self, d: Duration) -> Option<&Result<Output, ProcessError>> {
        self.pull(Some(d));
        self.result.as_ref()
    }
}

impl Drop for RunningProcess {
    fn drop(&mut self) {
        self.kill.store(true, Ordering::SeqCst);
        if self.hands_off {
            self.pull(Some(Duration::from_secs(5)));
        }
    }
}

struct Capped {
    data: Vec<u8>,
    cap: usize,
    truncated: bool,
}

impl Capped {
    fn new(cap: usize) -> Self {
        Self {
            data: Vec::new(),
            cap,
            truncated: false,
        }
    }

    fn push(&mut self, bytes: &[u8]) {
        let room = self.cap.saturating_sub(self.data.len());
        if bytes.len() > room {
            self.truncated = true;
        }
        if let Some(part) = bytes.get(..room.min(bytes.len())) {
            self.data.extend_from_slice(part);
        }
    }
}

fn millis_since(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn spawn_reader<R: Read + Send + 'static>(
    mut r: R,
    buf: Arc<Mutex<Capped>>,
    sink: Option<LineSink>,
    byte_sink: Option<ByteSink>,
    activity: Arc<AtomicU64>,
    start: Instant,
) -> Option<JoinHandle<()>> {
    std::thread::Builder::new()
        .name("proc-reader".into())
        .spawn(move || {
            let mut chunk = vec![0u8; 64 * 1024];
            let mut line: Vec<u8> = Vec::new();
            loop {
                let n = match r.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                };
                activity.store(millis_since(start), Ordering::Relaxed);
                let data = chunk.get(..n).unwrap_or_default();
                buf.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(data);
                if let Some(bs) = &byte_sink {
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| bs(data)));
                }
                if let Some(sink) = &sink {
                    for &b in data {
                        if b == b'\n' {
                            emit_line(sink, &mut line);
                        } else {
                            line.push(b);
                            if line.len() >= MAX_LINE {
                                emit_line(sink, &mut line);
                            }
                        }
                    }
                }
            }
            if let Some(sink) = &sink {
                if !line.is_empty() {
                    emit_line(sink, &mut line);
                }
            }
        })
        .ok()
}

fn emit_line(sink: &LineSink, line: &mut Vec<u8>) {
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    let text = String::from_utf8_lossy(line);
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| sink(&text)));
    line.clear();
}

struct Supervisor {
    child: Box<dyn ChildWrapper>,
    name: String,
    start: Instant,
    wall: Duration,
    idle: Option<Duration>,
    hands_off: bool,
    cancel: Option<Cancel>,
    kill: Arc<AtomicBool>,
    activity: Arc<AtomicU64>,
    readers: Vec<Option<JoinHandle<()>>>,
    out_buf: Arc<Mutex<Capped>>,
    err_buf: Arc<Mutex<Capped>>,
}

enum Stop {
    Exited(std::process::ExitStatus),
    Wall,
    Idle,
    Cancelled,
    WaitFailed(std::io::Error),
}

impl Supervisor {
    fn run(mut self) -> Result<Output, ProcessError> {
        let stop = self.watch();
        if matches!(stop, Stop::Exited(_)) {
            let _ = self.child.kill();
        } else {
            let _ = self.child.start_kill();
            let _ = self.child.kill();
        }
        self.drain();
        let duration = self.start.elapsed();
        let (stdout, stdout_truncated) = take(&self.out_buf);
        let (stderr, stderr_truncated) = take(&self.err_buf);

        let partial = || {
            serde_json::json!({
                "stdout_tail": tail(&stdout, 2000),
                "stderr_tail": tail(&stderr, 2000),
            })
        };

        match stop {
            Stop::Exited(status) => Ok(Output {
                code: status.code(),
                success: status.success(),
                stdout,
                stderr,
                stdout_truncated,
                stderr_truncated,
                duration,
            }),
            Stop::Wall => Err(ProcessError::timed_out(&self.name, self.wall).with_details(
                serde_json::json!({
                    "deadline": "wall",
                    "timeout_ms": u64::try_from(self.wall.as_millis()).unwrap_or(u64::MAX),
                    "partial": partial(),
                }),
            )),
            Stop::Idle => {
                let idle_dur = self.idle.unwrap_or_default();
                Err(ProcessError::idle_timed_out(&self.name, idle_dur).with_details(
                    serde_json::json!({
                        "deadline": "idle",
                        "idle_timeout_ms": u64::try_from(idle_dur.as_millis()).unwrap_or(u64::MAX),
                        "partial": partial(),
                    }),
                ))
            }
            Stop::Cancelled => {
                Err(ProcessError::cancelled()
                    .with_details(serde_json::json!({"partial": partial()})))
            }
            Stop::WaitFailed(e) => Err(ProcessError::new(
                ErrorCode::ProgramFailed,
                format!("Lost track of {}: {e}", self.name),
            )),
        }
    }

    fn watch(&mut self) -> Stop {
        let mut tick = Duration::from_millis(2);
        let mut handed_off = None;
        loop {
            if handed_off.is_none() {
                match self.child.try_wait() {
                    Ok(Some(status)) if self.hands_off && status.success() => {
                        handed_off = Some(status);
                    }
                    Ok(Some(status)) => return Stop::Exited(status),
                    Ok(None) => {}
                    Err(e) => return Stop::WaitFailed(e),
                }
            }
            if self.kill.load(Ordering::SeqCst) || self.cancel.as_ref().is_some_and(|c| c()) {
                return handed_off.map_or(Stop::Cancelled, Stop::Exited);
            }
            let elapsed = self.start.elapsed();
            if elapsed >= self.wall {
                return Stop::Wall;
            }
            if let Some(idle) = self.idle {
                let last = Duration::from_millis(self.activity.load(Ordering::Relaxed));
                if elapsed.saturating_sub(last) >= idle {
                    return Stop::Idle;
                }
            }
            std::thread::sleep(tick);
            tick = (tick * 2).min(Duration::from_millis(25));
        }
    }

    fn drain(&mut self) {
        let deadline = Instant::now() + DRAIN_GRACE;
        for h in self.readers.drain(..).flatten() {
            while !h.is_finished() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
            if h.is_finished() {
                let _ = h.join();
            } else {
                tracing::warn!(
                    "{}: output pipe still held open after exit; continuing without waiting",
                    self.name
                );
            }
        }
    }
}

fn take(buf: &Arc<Mutex<Capped>>) -> (Vec<u8>, bool) {
    let mut g = buf.lock().unwrap_or_else(PoisonError::into_inner);
    (std::mem::take(&mut g.data), g.truncated)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runs_echo_command_and_captures_stdout() {
        let mut proc = if cfg!(windows) {
            Process::new("cmd").args(["/C", "echo hello sandbox"])
        } else {
            Process::new("echo").arg("hello sandbox")
        };
        proc = proc.timeout(Duration::from_secs(10));
        let out = proc.run().expect("run echo");
        assert!(out.success);
        assert_eq!(out.code, Some(0));
        assert!(out.stdout_text().trim().contains("hello sandbox"));
    }

    #[test]
    fn run_checked_returns_error_on_nonzero_exit() {
        let mut proc = if cfg!(windows) {
            Process::new("cmd").args(["/C", "exit 42"])
        } else {
            Process::new("sh").args(["-c", "exit 42"])
        };
        proc = proc.timeout(Duration::from_secs(10));
        let err = proc.run_checked().expect_err("should fail with code 42");
        assert_eq!(err.code, ErrorCode::ProgramFailed);
        assert!(err.message.contains("42"));
    }

    #[test]
    fn wall_timeout_stops_long_running_process() {
        let mut proc = if cfg!(windows) {
            Process::new("ping").args(["-n", "10", "127.0.0.1"])
        } else {
            Process::new("sleep").arg("10")
        };
        proc = proc.timeout(Duration::from_millis(200));
        let err = proc.run().expect_err("should time out");
        assert_eq!(err.code, ErrorCode::TimedOut);
        assert!(err.message.contains("took longer than"));
    }

    #[test]
    fn cooperative_cancel_stops_process() {
        let cancel = CancelToken::new();
        let cancel_clone = cancel.clone();

        let mut proc = if cfg!(windows) {
            Process::new("ping").args(["-n", "10", "127.0.0.1"])
        } else {
            Process::new("sleep").arg("10")
        };
        proc = proc.timeout(Duration::from_secs(10)).cancel(cancel_clone);

        let running = proc.spawn().expect("spawn");
        std::thread::sleep(Duration::from_millis(50));
        cancel.cancel();
        let err = running.wait().expect_err("should be cancelled");
        assert_eq!(err.code, ErrorCode::Cancelled);
    }

    #[test]
    fn output_capping_truncates_large_output() {
        let mut proc = if cfg!(windows) {
            Process::new("cmd").args(["/C", "echo 12345678901234567890"])
        } else {
            Process::new("echo").arg("12345678901234567890")
        };
        proc = proc.stdout_cap(10).timeout(Duration::from_secs(5));
        let out = proc.run().expect("run capped");
        assert!(out.stdout_truncated);
        assert_eq!(out.stdout.len(), 10);
    }

    #[test]
    fn missing_executable_returns_not_found_error() {
        let proc = Process::new("non_existent_executable_binary_12345");
        let err = proc.run().expect_err("should not find executable");
        assert_eq!(err.code, ErrorCode::NotFound);
        assert!(err.remediation.is_some());
    }
}
