//! Structured tool error model with plain-English remediation.
//!
//! Adapted from Craft Anything (`craft-anything-evidence/src/error.rs`), MIT OR Apache-2.0.

use serde::{Deserialize, Serialize};

/// High-level failure category for classification and reporting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCategory {
    Input,
    Target,
    Stopped,
    Slow,
    Limit,
    Missing,
    Failed,
    Partial,
}

/// Stable error codes for tool execution failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// The input is wrong: a missing or malformed field, or a value out of range.
    BadInput,
    /// The operating system or security policy refused permission.
    NoPermission,
    /// A file changed on disk since it was opened or read.
    FileChanged,
    /// The requested file, tool, or target was not found.
    NotFound,
    /// Execution exceeded a wall-clock or idle deadline.
    TimedOut,
    /// Execution was cancelled cooperatively.
    Cancelled,
    /// A size, count, or buffer limit was exceeded.
    OverLimit,
    /// Output was truncated to fit constraints.
    Truncated,
    /// Reading, writing, or accessing a file failed.
    FileError,
    /// An external process or subprogram exited with a failure code.
    ProgramFailed,
    /// This target or operation is not supported.
    NotSupported,
    /// A required feature, engine, or program is missing.
    FeatureMissing,
    /// An unexpected internal failure in the tool runtime.
    Internal,
}

impl ErrorCode {
    #[must_use]
    pub fn category(self) -> ErrorCategory {
        match self {
            Self::BadInput => ErrorCategory::Input,
            Self::NotSupported => ErrorCategory::Target,
            Self::Cancelled => ErrorCategory::Stopped,
            Self::TimedOut => ErrorCategory::Slow,
            Self::OverLimit => ErrorCategory::Limit,
            Self::Truncated => ErrorCategory::Partial,
            Self::NotFound | Self::NoPermission | Self::FeatureMissing => ErrorCategory::Missing,
            Self::FileChanged | Self::FileError | Self::ProgramFailed | Self::Internal => {
                ErrorCategory::Failed
            }
        }
    }

    #[must_use]
    pub fn retryable(self) -> bool {
        matches!(self, Self::TimedOut | Self::Cancelled | Self::OverLimit)
    }
}

/// Internal representation of a tool error.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolErrorInner {
    pub code: ErrorCode,
    pub category: ErrorCategory,
    pub message: String,
    pub retryable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
}

impl std::fmt::Display for ToolErrorInner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

/// A structured tool failure the model or human operator can act on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[error("{inner}")]
pub struct ToolError {
    #[serde(flatten)]
    inner: Box<ToolErrorInner>,
}

impl std::ops::Deref for ToolError {
    type Target = ToolErrorInner;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl ToolError {
    #[must_use]
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            inner: Box::new(ToolErrorInner {
                code,
                category: code.category(),
                message: message.into(),
                retryable: code.retryable(),
                remediation: None,
                details: None,
            }),
        }
    }

    #[must_use]
    pub fn invalid(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::BadInput, message)
    }

    #[must_use]
    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::NotFound, message)
    }

    #[must_use]
    pub fn no_permission(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::NoPermission, message)
    }

    #[must_use]
    pub fn unsupported(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::NotSupported, message)
    }

    #[must_use]
    pub fn feature_missing(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::FeatureMissing, message)
    }

    #[must_use]
    pub fn timed_out(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::TimedOut, message)
    }

    #[must_use]
    pub fn cancelled() -> Self {
        Self::new(ErrorCode::Cancelled, "The tool execution was cancelled.")
    }

    #[must_use]
    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Internal, message)
    }

    #[must_use]
    pub fn io(context: impl std::fmt::Display, e: &std::io::Error) -> Self {
        let code = match e.kind() {
            std::io::ErrorKind::NotFound => ErrorCode::NotFound,
            std::io::ErrorKind::PermissionDenied => ErrorCode::NoPermission,
            _ => ErrorCode::FileError,
        };
        Self::new(code, format!("{context}: {e}"))
    }

    #[must_use]
    pub fn from_process_error(e: &resec_sandbox::ProcessError) -> Self {
        let code = match e.code {
            resec_sandbox::ErrorCode::NotFound => ErrorCode::NotFound,
            resec_sandbox::ErrorCode::NoPermission => ErrorCode::NoPermission,
            resec_sandbox::ErrorCode::TimedOut => ErrorCode::TimedOut,
            resec_sandbox::ErrorCode::Cancelled => ErrorCode::Cancelled,
            resec_sandbox::ErrorCode::Truncated => ErrorCode::Truncated,
            resec_sandbox::ErrorCode::ProgramFailed => ErrorCode::ProgramFailed,
            resec_sandbox::ErrorCode::Internal => ErrorCode::Internal,
        };
        let mut err = Self::new(code, e.message.clone());
        if let Some(r) = e.remediation.as_deref() {
            err = err.with_remediation(r);
        }
        if let Some(d) = e.details.as_ref() {
            err = err.with_details(d.clone());
        }
        err
    }

    #[must_use]
    pub fn with_remediation(mut self, remediation: impl Into<String>) -> Self {
        self.inner.remediation = Some(remediation.into());
        self
    }

    #[must_use]
    pub fn with_details(mut self, details: serde_json::Value) -> Self {
        self.inner.details = Some(details);
        self
    }

    /// Format for model response, including error message and remediation if present.
    #[must_use]
    pub fn for_model(&self) -> String {
        let msg = self.inner.message.trim();
        if let Some(remediation) = self.inner.remediation.as_deref() {
            let r = remediation.trim();
            if !r.is_empty() {
                let sep = if msg.ends_with(['.', '!', '?', ':']) {
                    " "
                } else {
                    ". "
                };
                return format!("{msg}{sep}{r}");
            }
        }
        msg.to_string()
    }

    /// Format for human display in TUI or logs.
    #[must_use]
    pub fn for_people(&self) -> String {
        self.for_model()
    }
}

impl From<resec_sandbox::ProcessError> for ToolError {
    fn from(e: resec_sandbox::ProcessError) -> Self {
        Self::from_process_error(&e)
    }
}
