//! Cooperative cancellation for sandboxed processes and runtime tasks.
//!
//! Adapted from Craft Anything (`craft-anything-platform/src/cancel.rs`), MIT OR Apache-2.0.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use crate::error::ProcessError;

/// Cooperative cancellation token shared across execution contexts.
#[derive(Debug, Clone, Default)]
pub struct CancelToken(Arc<AtomicBool>);

impl CancelToken {
    /// Create a new, uncancelled token.
    #[must_use]
    pub fn new() -> Self {
        Self(Arc::new(AtomicBool::new(false)))
    }

    /// Mark the token cancelled.
    pub fn cancel(&self) {
        self.0.store(true, Ordering::Relaxed);
    }

    /// Check if cancellation was requested.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }

    /// Return `Err(ProcessError::cancelled())` if cancellation was requested.
    ///
    /// # Errors
    ///
    /// Returns [`ProcessError`] if this cancellation token has been cancelled.
    pub fn check(&self) -> Result<(), ProcessError> {
        if self.is_cancelled() {
            Err(ProcessError::cancelled())
        } else {
            Ok(())
        }
    }
}
