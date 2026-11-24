//! Durable FIFO prompt inbox persisted as `type: "custom"` journal entries
//! inside [`JsonlSession`].

#![forbid(unsafe_code)]

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use resec_agent::types::ImageContent;
use resec_store::jsonl::{ExtensionEntryInput, JsonlSession};
use resec_types::session::FileEntry;
use resec_types::JsonMap;

use super::super::now_millis;
use super::super::turn::{PromptQueueLane, TurnPrompt};
use super::CoordinationError;

/// `JSONL` extension `customType` storing durable prompt inbox transitions.
pub const INBOX_EVENT_CUSTOM_TYPE: &str = "resec.inbox.event";

/// Scheduling lane for an inbox prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InboxLane {
    /// Interrupt current tool loop at the next turn boundary.
    Steer,
    /// Queue behind active work and run after completion.
    #[default]
    FollowUp,
}

impl InboxLane {
    /// Converts into [`PromptQueueLane`] for [`super::super::turn::TurnControl`].
    #[must_use]
    pub const fn into_prompt_lane(self) -> PromptQueueLane {
        match self {
            Self::Steer => PromptQueueLane::Steer,
            Self::FollowUp => PromptQueueLane::FollowUp,
        }
    }
}

/// Lifecycle status of a durable [`InboxItem`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InboxItemStatus {
    /// Waiting to be admitted into a turn.
    Queued,
    /// Claimed by an active execution run (`run_id` set).
    Dispatched,
    /// Prompt execution finished.
    Completed,
    /// Prompt cancelled before completion.
    Cancelled,
}

/// Reconstructed state of one durable queued prompt.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InboxItem {
    /// Unique inbox item identifier.
    pub item_id: String,
    /// User prompt text.
    pub text: String,
    /// Optional image attachments.
    pub images: Vec<ImageContent>,
    /// Target scheduling lane (`Steer` or `FollowUp`).
    pub lane: InboxLane,
    /// Optional originating client identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// Creation timestamp (Unix ms).
    pub created_at_ms: u64,
    /// Current lifecycle state.
    pub status: InboxItemStatus,
    /// Associated execution run id once dispatched/completed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
enum InboxEventRecord {
    Enqueued {
        item_id: String,
        text: String,
        #[serde(default)]
        images: Vec<ImageContent>,
        lane: InboxLane,
        #[serde(default)]
        client_id: Option<String>,
        created_at_ms: u64,
    },
    Dispatched {
        item_id: String,
        run_id: String,
        dispatched_at_ms: u64,
    },
    Requeued {
        item_id: String,
        requeued_at_ms: u64,
    },
    Completed {
        item_id: String,
        run_id: String,
        completed_at_ms: u64,
    },
    Cancelled {
        item_id: String,
        #[serde(default)]
        reason: Option<String>,
        cancelled_at_ms: u64,
    },
}

/// Projects all durable [`InboxItem`] entries in FIFO order from `entries`.
#[must_use]
pub fn project_inbox(entries: &[FileEntry]) -> Vec<InboxItem> {
    let mut order: Vec<String> = Vec::new();
    let mut items: HashMap<String, InboxItem> = HashMap::new();

    for entry in entries {
        let FileEntry::Custom { payload, .. } = entry else {
            continue;
        };
        if payload.custom_type != INBOX_EVENT_CUSTOM_TYPE {
            continue;
        }
        let Some(data) = payload.data.as_ref() else {
            continue;
        };
        let Ok(record) = serde_json::from_value::<InboxEventRecord>(data.clone()) else {
            continue;
        };

        match record {
            InboxEventRecord::Enqueued {
                item_id,
                text,
                images,
                lane,
                client_id,
                created_at_ms,
            } => {
                if !items.contains_key(&item_id) {
                    order.push(item_id.clone());
                }
                items.insert(
                    item_id.clone(),
                    InboxItem {
                        item_id,
                        text,
                        images,
                        lane,
                        client_id,
                        created_at_ms,
                        status: InboxItemStatus::Queued,
                        run_id: None,
                    },
                );
            }
            InboxEventRecord::Dispatched {
                item_id, run_id, ..
            } => {
                if let Some(item) = items.get_mut(&item_id) {
                    if matches!(
                        item.status,
                        InboxItemStatus::Queued | InboxItemStatus::Dispatched
                    ) {
                        item.status = InboxItemStatus::Dispatched;
                        item.run_id = Some(run_id);
                    }
                }
            }
            InboxEventRecord::Requeued { item_id, .. } => {
                if let Some(item) = items
                    .get_mut(&item_id)
                    .filter(|item| item.status == InboxItemStatus::Dispatched)
                {
                    item.status = InboxItemStatus::Queued;
                    item.run_id = None;
                }
            }
            InboxEventRecord::Completed {
                item_id, run_id, ..
            } => {
                if let Some(item) = items.get_mut(&item_id) {
                    if !matches!(item.status, InboxItemStatus::Cancelled) {
                        item.status = InboxItemStatus::Completed;
                        item.run_id = Some(run_id);
                    }
                }
            }
            InboxEventRecord::Cancelled { item_id, .. } => {
                if let Some(item) = items.get_mut(&item_id) {
                    if !matches!(item.status, InboxItemStatus::Completed) {
                        item.status = InboxItemStatus::Cancelled;
                    }
                }
            }
        }
    }

    order
        .into_iter()
        .filter_map(|id| items.remove(&id))
        .collect()
}

/// Returns queued [`InboxItem`]s on `session`'s active branch in FIFO order.
///
/// # Errors
///
/// Returns [`CoordinationError::Jsonl`] if `session`'s active branch cannot be traversed.
pub fn pending_inbox_items(session: &JsonlSession) -> Result<Vec<InboxItem>, CoordinationError> {
    let items = projected_active_inbox(session)?;
    Ok(items
        .into_iter()
        .filter(|item| item.status == InboxItemStatus::Queued)
        .collect())
}

/// Returns dispatched (in-flight) [`InboxItem`]s on `session`'s active branch in FIFO order.
///
/// # Errors
///
/// Returns [`CoordinationError::Jsonl`] if `session`'s active branch cannot be traversed.
pub fn in_flight_inbox_items(session: &JsonlSession) -> Result<Vec<InboxItem>, CoordinationError> {
    let items = projected_active_inbox(session)?;
    Ok(items
        .into_iter()
        .filter(|item| item.status == InboxItemStatus::Dispatched)
        .collect())
}

/// Appends a prompt into `session`'s durable FIFO inbox.
///
/// # Errors
///
/// Returns [`CoordinationError::Jsonl`] if persistence fails.
pub fn enqueue_inbox_prompt(
    session: &mut JsonlSession,
    prompt: TurnPrompt,
    lane: InboxLane,
    client_id: Option<String>,
) -> Result<InboxItem, CoordinationError> {
    let raw_id = uuid::Uuid::new_v4().simple().to_string();
    let item_id = format!("ibx-{}", &raw_id[..12]);
    let created_at_ms = now_millis();

    let record = InboxEventRecord::Enqueued {
        item_id: item_id.clone(),
        text: prompt.text.clone(),
        images: prompt.images.clone(),
        lane,
        client_id: client_id.clone(),
        created_at_ms,
    };
    append_inbox_event(session, &record)?;

    Ok(InboxItem {
        item_id,
        text: prompt.text,
        images: prompt.images,
        lane,
        client_id,
        created_at_ms,
        status: InboxItemStatus::Queued,
        run_id: None,
    })
}

/// Marks a queued inbox item `Dispatched` under `run_id`.
///
/// # Errors
///
/// Returns [`CoordinationError::InboxItemNotFound`] if `item_id` does not exist or is not
/// `Queued`, or [`CoordinationError::Jsonl`] on branch/persistence failure.
pub fn mark_inbox_dispatched(
    session: &mut JsonlSession,
    item_id: &str,
    run_id: &str,
) -> Result<(), CoordinationError> {
    transition_inbox_dispatched(session, item_id, run_id, &[InboxItemStatus::Queued])
}

pub(super) fn reassign_inbox_dispatched(
    session: &mut JsonlSession,
    item_id: &str,
    run_id: &str,
) -> Result<(), CoordinationError> {
    transition_inbox_dispatched(
        session,
        item_id,
        run_id,
        &[InboxItemStatus::Queued, InboxItemStatus::Dispatched],
    )
}

fn transition_inbox_dispatched(
    session: &mut JsonlSession,
    item_id: &str,
    run_id: &str,
    allowed_statuses: &[InboxItemStatus],
) -> Result<(), CoordinationError> {
    let existing = projected_active_inbox(session)?;
    let valid = existing
        .iter()
        .any(|item| item.item_id == item_id && allowed_statuses.contains(&item.status));
    if !valid {
        return Err(CoordinationError::InboxItemNotFound {
            session_id: session.header().id.clone(),
            item_id: item_id.to_string(),
        });
    }
    append_inbox_event(
        session,
        &InboxEventRecord::Dispatched {
            item_id: item_id.to_string(),
            run_id: run_id.to_string(),
            dispatched_at_ms: now_millis(),
        },
    )
}

/// Marks a queued or dispatched inbox item `Completed` under `run_id`.
///
/// # Errors
///
/// Returns [`CoordinationError::InboxItemNotFound`] if `item_id` does not exist or is already
/// finalized, or [`CoordinationError::Jsonl`] on branch/persistence failure.
pub fn mark_inbox_completed(
    session: &mut JsonlSession,
    item_id: &str,
    run_id: &str,
) -> Result<(), CoordinationError> {
    let existing = projected_active_inbox(session)?;
    let valid = existing.iter().any(|item| {
        item.item_id == item_id
            && matches!(
                item.status,
                InboxItemStatus::Queued | InboxItemStatus::Dispatched
            )
    });
    if !valid {
        return Err(CoordinationError::InboxItemNotFound {
            session_id: session.header().id.clone(),
            item_id: item_id.to_string(),
        });
    }
    append_inbox_event(
        session,
        &InboxEventRecord::Completed {
            item_id: item_id.to_string(),
            run_id: run_id.to_string(),
            completed_at_ms: now_millis(),
        },
    )
}

/// Cancels a queued or dispatched inbox item.
///
/// # Errors
///
/// Returns [`CoordinationError::InboxItemNotFound`] if `item_id` is absent or already
/// `Completed`/`Cancelled`, or [`CoordinationError::Jsonl`] on branch/persistence failure.
pub fn cancel_inbox_item(
    session: &mut JsonlSession,
    item_id: &str,
    reason: Option<String>,
) -> Result<(), CoordinationError> {
    let existing = projected_active_inbox(session)?;
    let valid = existing.iter().any(|item| {
        item.item_id == item_id
            && matches!(
                item.status,
                InboxItemStatus::Queued | InboxItemStatus::Dispatched
            )
    });
    if !valid {
        return Err(CoordinationError::InboxItemNotFound {
            session_id: session.header().id.clone(),
            item_id: item_id.to_string(),
        });
    }
    append_inbox_event(
        session,
        &InboxEventRecord::Cancelled {
            item_id: item_id.to_string(),
            reason,
            cancelled_at_ms: now_millis(),
        },
    )
}

pub(super) fn requeue_inbox_item(
    session: &mut JsonlSession,
    item_id: &str,
) -> Result<(), CoordinationError> {
    let existing = projected_active_inbox(session)?;
    let is_dispatched = existing
        .iter()
        .any(|item| item.item_id == item_id && item.status == InboxItemStatus::Dispatched);
    if !is_dispatched {
        return Ok(());
    }
    append_inbox_event(
        session,
        &InboxEventRecord::Requeued {
            item_id: item_id.to_string(),
            requeued_at_ms: now_millis(),
        },
    )
}

fn projected_active_inbox(session: &JsonlSession) -> Result<Vec<InboxItem>, CoordinationError> {
    let branch: Vec<FileEntry> = session.active_branch()?.into_iter().cloned().collect();
    Ok(project_inbox(&branch))
}

fn append_inbox_event(
    session: &mut JsonlSession,
    record: &InboxEventRecord,
) -> Result<(), CoordinationError> {
    let value = serde_json::to_value(record)?;
    session.append_extension(ExtensionEntryInput {
        custom_type: INBOX_EVENT_CUSTOM_TYPE.to_string(),
        data: Some(value),
        rest: JsonMap::new(),
    })?;
    Ok(())
}
