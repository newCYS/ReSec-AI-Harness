//! Sandboxed process execution and runtime security for ReSec AI.
//!
//! Adapted from Craft Anything (`crates/platform`), MIT OR Apache-2.0.
//!
//! Provides process lifecycle management with mandatory resource limits:
//! - Closed stdin by default to eliminate hangs at interactive prompts
//! - Wall-clock and idle deadlines
//! - Background stream readers with bounded output caps
//! - Process-group (Unix) and Job Object (Windows) teardown on drop/timeout/cancel
//! - Executable resolution on `PATH` with Windows shim awareness

#![forbid(unsafe_code)]

pub mod cancel;
pub mod error;
pub mod policy;
pub mod process;
pub mod which;

pub use cancel::CancelToken;
pub use error::{ErrorCategory, ErrorCode, ProcessError};
pub use policy::{
    build_sandboxed_process, compile_sandbox_descriptor, detect_host_capabilities,
    is_sensitive_env_key, validate_sandbox_profile, SandboxPolicyError, SAFE_BASELINE_ENV_KEYS,
    SENSITIVE_ENV_PATTERNS,
};
pub use process::{
    ByteSink, Cancel, LineSink, Output, Process, RunningProcess, StdinMode, DEFAULT_STDERR_CAP,
    DEFAULT_STDOUT_CAP, DEFAULT_TIMEOUT,
};
pub use which::{search_path, which, which_all, which_in};
