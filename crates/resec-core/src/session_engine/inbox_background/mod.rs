//! Session prompt inbox, single-flight run coordination, detached background
//! execution, and interrupted-run recovery.
//!
//! Coordinates concurrent client submissions over authoritative [`JsonlSession`]
//! storage, durable extension-entry journals for queued prompts and execution
//! lifecycles, and cooperative cancellation + restart across crashes.

#![forbid(unsafe_code)]

mod coordinator;
mod execution;
mod inbox;
#[cfg(test)]
mod tests;

use std::path::PathBuf;

use thiserror::Error;

use resec_store::index::IndexError;
use resec_store::jsonl::JsonlStoreError;

use super::turn::TurnError;

pub use coordinator::*;
pub use execution::*;
pub use inbox::*;

/// Errors returned by [`RunCoordinator`], [`BackgroundRunManager`], and durable inbox operations.
#[derive(Debug, Error)]
pub enum CoordinationError {
    /// Another client already holds the single-flight run lease for `session_id`.
    #[error("session `{session_id}` already has active run `{active_run_id}` owned by `{owner_client_id}`")]
    SessionBusy {
        /// Target session id.
        session_id: String,
        /// Run id holding the active lease.
        active_run_id: String,
        /// Client id holding the active lease.
        owner_client_id: String,
    },
    /// Expected run lease was not found or already released.
    #[error("run lease `{run_id}` for session `{session_id}` not found")]
    LeaseNotFound {
        /// Session id.
        session_id: String,
        /// Run id.
        run_id: String,
    },
    /// Operation attempted by a client that does not own the active run lease.
    #[error("lease `{run_id}` on session `{session_id}` belongs to `{expected_client_id}`, not `{actual_client_id}`")]
    LeaseOwnerMismatch {
        /// Session id.
        session_id: String,
        /// Run id.
        run_id: String,
        /// Actual owner client id.
        expected_client_id: String,
        /// Caller client id.
        actual_client_id: String,
    },
    /// Background run handle or record does not exist.
    #[error("background run `{run_id}` not found")]
    RunNotFound {
        /// Missing run id.
        run_id: String,
    },
    /// Queued inbox item does not exist or is no longer mutable.
    #[error("inbox item `{item_id}` for session `{session_id}` not found or already finalized")]
    InboxItemNotFound {
        /// Session id.
        session_id: String,
        /// Missing or finalized inbox item id.
        item_id: String,
    },
    /// Underlying durable `JSONL` store failure.
    #[error("session JSONL error: {0}")]
    Jsonl(#[from] JsonlStoreError),
    /// Journal or lock metadata serialization failure.
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    /// Rebuildable `SQLite` index synchronization failure.
    #[error("session index error: {0}")]
    Index(#[from] IndexError),
    /// Turn execution failure.
    #[error("turn runner error: {0}")]
    Turn(#[from] TurnError),
    /// Filesystem lock-file failure in [`RunCoordinator`].
    #[error("coordinator lock error at {}: {reason}", path.display())]
    LockIo {
        /// Lock file path.
        path: PathBuf,
        /// Underlying failure detail.
        reason: String,
    },
}
