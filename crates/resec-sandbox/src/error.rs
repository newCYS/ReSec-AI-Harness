//! Process and sandbox error model.
//!
//! Adapted from Craft Anything (`craft-anything-evidence/src/error.rs`), MIT OR Apache-2.0.

use serde::{Deserialize, Serialize};

/// High-level failure category for classification and reporting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCategory {
    Missing,
    NoPermission,
    Slow,
    Stopped,
    Failed,
    Partial,
}

/// Structured error codes for sandbox and process failures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    NotFound,
    NoPermission,
    TimedOut,
    Cancelled,
    ProgramFailed,
    Internal,
    Truncated,
}

impl ErrorCode {
    #[must_use]
    pub fn category(self) -> ErrorCategory {
        match self {
            Self::NotFound => ErrorCategory::Missing,
            Self::NoPermission => ErrorCategory::NoPermission,
            Self::TimedOut => ErrorCategory::Slow,
            Self::Cancelled => ErrorCategory::Stopped,
            Self::ProgramFailed | Self::Internal => ErrorCategory::Failed,
            Self::Truncated => ErrorCategory::Partial,
        }
    }

    #[must_use]
    pub fn retryable(self) -> bool {
        matches!(self, Self::TimedOut | Self::Cancelled)
    }
}

/// Internal data for a structured process error.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessErrorInner {
    pub code: ErrorCode,
    pub category: ErrorCategory,
    pub message: String,
    pub retryable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
}

impl std::fmt::Display for ProcessErrorInner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

/// A structured error returned from a sandboxed process execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[error("{inner}")]
pub struct ProcessError {
    #[serde(flatten)]
    inner: Box<ProcessErrorInner>,
}

impl std::ops::Deref for ProcessError {
    type Target = ProcessErrorInner;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl ProcessError {
    #[must_use]
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            inner: Box::new(ProcessErrorInner {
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
    pub fn with_remediation(mut self, remediation: impl Into<String>) -> Self {
        self.inner.remediation = Some(remediation.into());
        self
    }

    #[must_use]
    pub fn with_details(mut self, details: serde_json::Value) -> Self {
        self.inner.details = Some(details);
        self
    }

    #[must_use]
    pub fn cancelled() -> Self {
        Self::new(ErrorCode::Cancelled, "The process was cancelled.")
    }

    #[must_use]
    pub fn timed_out(name: &str, wall: std::time::Duration) -> Self {
        Self::new(
            ErrorCode::TimedOut,
            format!(
                "{name} took longer than {} s and was stopped.",
                wall.as_secs()
            ),
        )
        .with_remediation("Try a smaller job, or raise the timeout deadline.")
        .with_details(serde_json::json!({
            "deadline": "wall",
            "timeout_ms": u64::try_from(wall.as_millis()).unwrap_or(u64::MAX),
        }))
    }

    #[must_use]
    pub fn idle_timed_out(name: &str, idle: std::time::Duration) -> Self {
        Self::new(
            ErrorCode::TimedOut,
            format!(
                "{name} printed nothing for {} s and was stopped.",
                idle.as_secs()
            ),
        )
        .with_remediation(
            "The program may be waiting for input or stuck; inspect command or test manually.",
        )
        .with_details(serde_json::json!({
            "deadline": "idle",
            "idle_timeout_ms": u64::try_from(idle.as_millis()).unwrap_or(u64::MAX),
        }))
    }

    #[must_use]
    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::Internal, message)
    }
}
