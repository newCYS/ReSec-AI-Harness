//! Full pre-compaction history recovery from append-only session `JSONL` trees.
//!
//! Compaction entries summarize older turns for the model's active prompt window
//! while leaving all original entries untouched in the session tree. These helpers
//! reconstruct the complete chronological message stream (including original
//! unpruned `ToolResult` payloads) for RLM inspection and checkpoint auditing.

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use resec_store::jsonl::JsonlSession;
use resec_types::session::{AgentMessage, BranchSummaryMessage, FileEntry};

use crate::session::{create_custom_message, timestamp_to_millis};

use super::super::compaction_exec::CompactionDetails;
use super::runner::CompactionError;

/// Metadata for one recorded compaction boundary along an active branch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CompactionCheckpoint {
    /// Session `JSONL` entry id of the compaction record.
    pub entry_id: String,
    /// Parent `JSONL` entry id, if present.
    pub parent_id: Option<String>,
    /// Entry ISO-8601 timestamp string.
    pub timestamp: String,
    /// Entry id where the active kept tail begins.
    pub first_kept_entry_id: String,
    /// Pre-compaction context token estimate recorded on the entry.
    pub tokens_before: u64,
    /// Generated compaction summary text.
    pub summary: String,
    /// Optional `/compact <instructions>` guidance stored with the compaction.
    pub custom_instructions: Option<String>,
    /// Files read prior to this checkpoint (extracted from structured `details`).
    pub read_files: Vec<String>,
    /// Files modified prior to this checkpoint (extracted from structured `details`).
    pub modified_files: Vec<String>,
}

/// Full chronological session history reconstructed without dropping pre-compaction turns.
#[derive(Debug, Clone, PartialEq)]
pub struct RecoveredHistory {
    /// Resolved leaf entry id from which history was walked.
    pub leaf_id: Option<String>,
    /// Raw entries along the root-to-leaf active branch in chronological order.
    pub active_branch_entries: Vec<FileEntry>,
    /// Every conversation message from root to leaf (pre-compaction and post-compaction),
    /// preserving original unpruned `ToolResult` payloads and omitting synthetic
    /// `CompactionSummary` entries.
    pub all_messages: Vec<AgentMessage>,
    /// Messages occurring before the latest checkpoint's `first_kept_entry_id`.
    pub compacted_prefix_messages: Vec<AgentMessage>,
    /// Messages from the latest checkpoint's kept boundary through the active leaf
    /// (equals `all_messages` when no checkpoints exist).
    pub retained_tail_messages: Vec<AgentMessage>,
    /// All compaction checkpoints encountered along the branch in chronological order.
    pub checkpoints: Vec<CompactionCheckpoint>,
}

/// Recovers the complete root-to-leaf message history from raw `entries` starting at `leaf_id`
/// (or the final entry in `entries` when `leaf_id` is `None` or empty).
#[must_use]
pub fn recover_full_history(entries: &[FileEntry], leaf_id: Option<&str>) -> RecoveredHistory {
    let requested_leaf = leaf_id
        .map(str::trim)
        .filter(|id| !id.is_empty())
        .map(str::to_string);

    let by_id: HashMap<&str, usize> = entries
        .iter()
        .enumerate()
        .filter_map(|(idx, entry)| entry.id().map(|id| (id, idx)))
        .collect();

    let leaf_index = match requested_leaf.as_deref() {
        None => entries.len().checked_sub(1),
        Some(id) => by_id.get(id).copied(),
    };
    let Some(leaf_index) = leaf_index else {
        return RecoveredHistory {
            leaf_id: requested_leaf,
            active_branch_entries: Vec::new(),
            all_messages: Vec::new(),
            compacted_prefix_messages: Vec::new(),
            retained_tail_messages: Vec::new(),
            checkpoints: Vec::new(),
        };
    };

    let mut path = Vec::new();
    let mut visited = HashSet::new();
    let mut cursor = Some(leaf_index);
    while let Some(idx) = cursor {
        if !visited.insert(idx) {
            break;
        }
        path.push(idx);
        cursor = entries[idx]
            .parent_id()
            .and_then(|parent_id| by_id.get(parent_id).copied());
    }
    path.reverse();

    let resolved_leaf_id = entries[leaf_index]
        .id()
        .map(str::to_string)
        .or(requested_leaf);

    let mut active_branch_entries = Vec::with_capacity(path.len());
    let mut indexed_messages: Vec<(usize, AgentMessage)> = Vec::new();
    let mut checkpoints = Vec::new();
    let mut latest_compaction: Option<(usize, String)> = None;

    for (path_idx, &entry_idx) in path.iter().enumerate() {
        let entry = &entries[entry_idx];
        active_branch_entries.push(entry.clone());

        match entry {
            FileEntry::Message { message, .. } => {
                if !matches!(message, AgentMessage::CompactionSummary(_)) {
                    indexed_messages.push((path_idx, message.clone()));
                }
            }
            FileEntry::CustomMessage { payload, .. } => {
                indexed_messages.push((
                    path_idx,
                    AgentMessage::Custom(create_custom_message(payload, entry)),
                ));
            }
            FileEntry::BranchSummary { payload, .. } if !payload.summary.is_empty() => {
                indexed_messages.push((
                    path_idx,
                    AgentMessage::BranchSummary(BranchSummaryMessage {
                        summary: payload.summary.clone(),
                        from_id: payload.from_id.clone(),
                        timestamp: timestamp_to_millis(entry.timestamp()),
                    }),
                ));
            }
            FileEntry::Compaction { payload, base } => {
                let details = payload
                    .details
                    .as_ref()
                    .and_then(|val| serde_json::from_value::<CompactionDetails>(val.clone()).ok())
                    .unwrap_or_default();
                checkpoints.push(CompactionCheckpoint {
                    entry_id: base.id.clone().unwrap_or_default(),
                    parent_id: base.parent_id.clone(),
                    timestamp: base.timestamp.clone().unwrap_or_default(),
                    first_kept_entry_id: payload.first_kept_entry_id.clone(),
                    tokens_before: payload.tokens_before,
                    summary: payload.summary.clone(),
                    custom_instructions: payload.custom_instructions.clone(),
                    read_files: details.read_files,
                    modified_files: details.modified_files,
                });
                latest_compaction = Some((path_idx, payload.first_kept_entry_id.clone()));
            }
            _ => {}
        }
    }

    let boundary_path_idx = latest_compaction.map(|(compaction_path_idx, first_kept_id)| {
        if first_kept_id.is_empty() {
            return compaction_path_idx;
        }
        path[..compaction_path_idx]
            .iter()
            .position(|&entry_idx| entries[entry_idx].id() == Some(first_kept_id.as_str()))
            .unwrap_or(compaction_path_idx)
    });

    let all_messages: Vec<AgentMessage> = indexed_messages
        .iter()
        .map(|(_, msg)| msg.clone())
        .collect();
    let (compacted_prefix_messages, retained_tail_messages) =
        if let Some(boundary) = boundary_path_idx {
            let mut prefix = Vec::new();
            let mut tail = Vec::new();
            for (path_idx, msg) in indexed_messages {
                if path_idx < boundary {
                    prefix.push(msg);
                } else {
                    tail.push(msg);
                }
            }
            (prefix, tail)
        } else {
            (Vec::new(), all_messages.clone())
        };

    RecoveredHistory {
        leaf_id: resolved_leaf_id,
        active_branch_entries,
        all_messages,
        compacted_prefix_messages,
        retained_tail_messages,
        checkpoints,
    }
}

/// Recovers full chronological history for the active branch of `session`.
///
/// # Errors
///
/// Returns [`CompactionError::Jsonl`] if `session`'s active branch contains a missing leaf id
/// or parent cycle.
pub fn recover_session_history(
    session: &JsonlSession,
) -> Result<RecoveredHistory, CompactionError> {
    let _ = session.active_branch()?;
    Ok(recover_full_history(session.entries(), session.leaf_id()))
}

/// Recovers chronological history up through the compaction checkpoint identified by
/// `compaction_entry_id`.
///
/// # Errors
///
/// Returns [`CompactionError::CheckpointNotFound`] if no [`FileEntry::Compaction`] with id
/// `compaction_entry_id` exists in `entries`.
pub fn recover_history_before_compaction(
    entries: &[FileEntry],
    compaction_entry_id: &str,
) -> Result<RecoveredHistory, CompactionError> {
    let found = entries.iter().any(|entry| {
        matches!(entry, FileEntry::Compaction { .. }) && entry.id() == Some(compaction_entry_id)
    });
    if !found {
        return Err(CompactionError::CheckpointNotFound {
            entry_id: compaction_entry_id.to_string(),
        });
    }
    Ok(recover_full_history(entries, Some(compaction_entry_id)))
}
