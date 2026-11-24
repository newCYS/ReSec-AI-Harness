//! Detached background run execution, durable execution journal, follow-up/steering
//! inbox routing, and interrupted-execution recovery after crashes or restarts.

#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;

use resec_store::index::SessionIndex;
use resec_store::jsonl::{ExtensionEntryInput, JsonlSession};
use resec_types::session::{FileEntry, SessionStateStatus};
use resec_types::JsonMap;

use super::super::now_millis;
use super::super::turn::{
    QueuedPrompt, TurnConfig, TurnControl, TurnError, TurnOutcome, TurnPrompt, TurnRunner,
    TurnStopReason,
};
use super::inbox::{reassign_inbox_dispatched, requeue_inbox_item};
use super::{
    cancel_inbox_item, enqueue_inbox_prompt, in_flight_inbox_items, mark_inbox_completed,
    mark_inbox_dispatched, pending_inbox_items, CoordinationError, InboxItem, InboxItemStatus,
    InboxLane, RunCoordinator, RunLeaseGuard, RunLeaseMetadata,
};

/// `JSONL` extension `customType` storing durable background execution lifecycle entries.
pub const EXECUTION_RECORD_CUSTOM_TYPE: &str = "resec.execution.record";
/// Default automatic restart attempts permitted per interrupted task chain.
pub const DEFAULT_MAX_AUTO_RESTARTS: u32 = 2;
/// Default instruction prefix prepended when resuming an interrupted execution.
pub const DEFAULT_RECOVERY_PREAMBLE: &str =
    "The previous execution for this session was interrupted before completing. \
     Continue cleanly from the last persisted state without repeating already completed steps.";

/// Lifecycle status of a tracked background execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionStatus {
    /// Execution started and has not yet settled.
    Running,
    /// Execution settled normally (`Completed`, `MaxStepsReached`, or `OutputLimitExhausted`).
    Completed,
    /// Execution cancelled cooperatively via [`TurnControl::abort`].
    Aborted,
    /// Execution failed with a provider, runner, or storage error.
    Failed,
    /// Previously running execution marked interrupted during recovery handoff.
    Interrupted,
}

/// Durable execution state projected from [`EXECUTION_RECORD_CUSTOM_TYPE`] entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ExecutionRecord {
    /// Unique execution run identifier.
    pub run_id: String,
    /// Owning session identifier.
    pub session_id: String,
    /// Originating client identifier.
    pub client_id: String,
    /// Initial prompt text executed by this run.
    pub prompt_text: String,
    /// Optional durable inbox item id that launched this run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inbox_item_id: Option<String>,
    /// Current projected status.
    pub status: ExecutionStatus,
    /// Execution start timestamp (Unix ms).
    pub started_at_ms: u64,
    /// Latest state-update timestamp (Unix ms).
    pub updated_at_ms: u64,
    /// Terminal completion timestamp, if settled (Unix ms).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completed_at_ms: Option<u64>,
    /// Number of prior interrupted restarts in this chain (`0` for original run).
    pub resume_count: u32,
    /// Failure description if `status` is `Failed` or `Aborted`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
    /// Classified stop reason string when settled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stop_reason: Option<String>,
}

/// Policy controlling automatic recovery prompts for interrupted executions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RestartPromptOptions {
    /// Maximum automatic restarts allowed before marking the chain permanently failed.
    pub max_auto_restarts: u32,
    /// Recovery preamble prepended ahead of the original prompt text.
    pub recovery_preamble: String,
}

impl Default for RestartPromptOptions {
    fn default() -> Self {
        Self {
            max_auto_restarts: DEFAULT_MAX_AUTO_RESTARTS,
            recovery_preamble: DEFAULT_RECOVERY_PREAMBLE.to_string(),
        }
    }
}

/// Specification for launching or queueing a background turn run.
#[derive(Clone)]
pub struct BackgroundRunSpec {
    /// Client identifier acquiring the coordinator lease.
    pub client_id: String,
    /// User prompt to execute (or enqueue if busy).
    pub prompt: TurnPrompt,
    /// Turn configuration forwarded to [`TurnRunner::run_turn`].
    pub turn_config: TurnConfig,
    /// Optional pre-existing durable inbox item id associated with this submission.
    pub inbox_item_id: Option<String>,
    /// Recovery generation counter (`0` for initial run).
    pub resume_count: u32,
    /// Optional `SQLite` index path kept synchronized as turns settle.
    pub index_path: Option<PathBuf>,
}

/// Live or terminal status snapshot of a background run managed by [`BackgroundRunManager`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackgroundRunSnapshot {
    /// Execution run identifier.
    pub run_id: String,
    /// Target session identifier.
    pub session_id: String,
    /// Owning client identifier.
    pub client_id: String,
    /// Current lifecycle state.
    pub status: ExecutionStatus,
    /// Start timestamp (Unix ms).
    pub started_at_ms: u64,
    /// Completion timestamp (Unix ms), if settled.
    pub completed_at_ms: Option<u64>,
    /// Primary or final drained turn outcome once finished.
    pub outcome: Option<TurnOutcome>,
    /// Failure description if `status` is `Failed`.
    pub error_message: Option<String>,
}

/// Result returned by [`BackgroundRunManager::submit_or_queue`].
pub enum SubmitOutcome {
    /// Session was idle: run lease acquired and background execution started.
    Started(BackgroundRunHandle),
    /// Session was busy under `active_run_id`: prompt durably queued in inbox (and steered if live).
    Queued {
        /// Newly persisted inbox item.
        item: InboxItem,
        /// Active run identifier occupying the session.
        active_run_id: String,
    },
}

/// Handle to a detached background run launched by [`BackgroundRunManager`].
pub struct BackgroundRunHandle {
    run_id: String,
    session_id: String,
    control: TurnControl,
    shared: Arc<StdMutex<ManagerInner>>,
    completion_rx: oneshot::Receiver<Result<BackgroundRunSnapshot, CoordinationError>>,
}

impl BackgroundRunHandle {
    /// Returns the execution run id.
    #[must_use]
    pub fn run_id(&self) -> &str {
        &self.run_id
    }

    /// Returns the session id owned by this run.
    #[must_use]
    pub fn session_id(&self) -> &str {
        &self.session_id
    }

    /// Returns the live [`TurnControl`] handle for steering, follow-ups, or cancellation.
    #[must_use]
    pub const fn control(&self) -> &TurnControl {
        &self.control
    }

    /// Requests cooperative cancellation of the background execution.
    pub fn abort(&self) {
        self.control.abort();
    }

    /// Returns the latest known [`BackgroundRunSnapshot`] for this run.
    #[must_use]
    pub fn snapshot(&self) -> BackgroundRunSnapshot {
        let guard = self
            .shared
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .snapshots_by_run
            .get(&self.run_id)
            .cloned()
            .unwrap_or_else(|| BackgroundRunSnapshot {
                run_id: self.run_id.clone(),
                session_id: self.session_id.clone(),
                client_id: String::new(),
                status: ExecutionStatus::Failed,
                started_at_ms: 0,
                completed_at_ms: None,
                outcome: None,
                error_message: Some("background run snapshot unavailable".to_string()),
            })
    }

    /// Awaits completion of the detached background execution (after coordinator lease release).
    ///
    /// # Errors
    ///
    /// Returns [`CoordinationError`] if the background runner fails or exits abnormally.
    pub async fn wait(self) -> Result<BackgroundRunSnapshot, CoordinationError> {
        match self.completion_rx.await {
            Ok(res) => res,
            Err(_) => Err(CoordinationError::RunNotFound {
                run_id: self.run_id,
            }),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub(super) enum ExecutionJournalEvent {
    Started {
        run_id: String,
        session_id: String,
        client_id: String,
        prompt_text: String,
        #[serde(default)]
        inbox_item_id: Option<String>,
        started_at_ms: u64,
        resume_count: u32,
        #[serde(default)]
        supersedes_run_id: Option<String>,
    },
    Updated {
        run_id: String,
        updated_at_ms: u64,
        status: ExecutionStatus,
        #[serde(default)]
        stop_reason: Option<String>,
        #[serde(default)]
        error_message: Option<String>,
    },
    Settled {
        run_id: String,
        status: ExecutionStatus,
        completed_at_ms: u64,
        #[serde(default)]
        stop_reason: Option<String>,
        #[serde(default)]
        error_message: Option<String>,
    },
}

struct ActiveRunEntry {
    run_id: String,
    control: TurnControl,
    accepting_steer: bool,
}

#[derive(Clone, Copy)]
enum RetryPolicy {
    AllowRetry,
    FinalAttempt,
}

enum BusyDisposition {
    Enqueued(SubmitOutcome),
    RetryStart,
}

#[derive(Default)]
struct ManagerInner {
    active_by_session: HashMap<String, ActiveRunEntry>,
    controls_by_run: HashMap<String, TurnControl>,
    snapshots_by_run: HashMap<String, BackgroundRunSnapshot>,
}

/// Manages detached background turn runs, inbox queueing/draining, and interrupted-run recovery.
#[derive(Clone)]
pub struct BackgroundRunManager {
    coordinator: RunCoordinator,
    shared: Arc<StdMutex<ManagerInner>>,
}

impl Default for BackgroundRunManager {
    fn default() -> Self {
        Self::new(RunCoordinator::in_memory())
    }
}

impl BackgroundRunManager {
    /// Creates a [`BackgroundRunManager`] backed by `coordinator`.
    #[must_use]
    pub fn new(coordinator: RunCoordinator) -> Self {
        Self {
            coordinator,
            shared: Arc::new(StdMutex::new(ManagerInner::default())),
        }
    }

    /// Returns a reference to the underlying [`RunCoordinator`].
    #[must_use]
    pub const fn coordinator(&self) -> &RunCoordinator {
        &self.coordinator
    }

    /// Acquires the single-flight coordinator lease for `runner`'s session and launches `spec`
    /// asynchronously on a background Tokio task.
    ///
    /// # Errors
    ///
    /// Returns [`CoordinationError::SessionBusy`] if another run holds the session lease, or
    /// persistence/branch errors if the initial execution journal entry cannot be written.
    pub async fn start_background_run(
        &self,
        runner: TurnRunner,
        spec: BackgroundRunSpec,
    ) -> Result<BackgroundRunHandle, CoordinationError> {
        self.launch_background_run(runner, spec, None).await
    }

    async fn launch_background_run(
        &self,
        runner: TurnRunner,
        spec: BackgroundRunSpec,
        supersedes: Option<ExecutionRecord>,
    ) -> Result<BackgroundRunHandle, CoordinationError> {
        let session_id = {
            let guard = runner.session().lock().await;
            let _ = guard.active_branch()?;
            guard.header().id.clone()
        };

        let lease = self
            .coordinator
            .try_acquire(&session_id, &spec.client_id, None)?;
        let run_id = lease.metadata().run_id.clone();
        let started_at_ms = lease.metadata().acquired_at_ms;
        let supersedes_run_id = supersedes.as_ref().map(|rec| rec.run_id.clone());

        let control = TurnControl::new();
        let initial_snapshot = BackgroundRunSnapshot {
            run_id: run_id.clone(),
            session_id: session_id.clone(),
            client_id: spec.client_id.clone(),
            status: ExecutionStatus::Running,
            started_at_ms,
            completed_at_ms: None,
            outcome: None,
            error_message: None,
        };

        {
            let mut guard = runner.session().lock().await;
            if let Some(prev) = supersedes.as_ref() {
                append_execution_event(
                    &mut guard,
                    &ExecutionJournalEvent::Updated {
                        run_id: prev.run_id.clone(),
                        updated_at_ms: now_millis(),
                        status: ExecutionStatus::Interrupted,
                        stop_reason: Some("interrupted_recovery".to_string()),
                        error_message: Some("superseded by crash recovery run".to_string()),
                    },
                )?;
                guard.append_session_state(SessionStateStatus::Crash)?;
            }
            if let Some(item_id) = spec.inbox_item_id.as_deref() {
                if supersedes.is_some() {
                    reassign_inbox_dispatched(&mut guard, item_id, &run_id)?;
                } else {
                    mark_inbox_dispatched(&mut guard, item_id, &run_id)?;
                }
            }
            append_execution_event(
                &mut guard,
                &ExecutionJournalEvent::Started {
                    run_id: run_id.clone(),
                    session_id: session_id.clone(),
                    client_id: spec.client_id.clone(),
                    prompt_text: spec.prompt.text.clone(),
                    inbox_item_id: spec.inbox_item_id.clone(),
                    started_at_ms,
                    resume_count: spec.resume_count,
                    supersedes_run_id,
                },
            )?;
            guard.append_session_state(SessionStateStatus::Active)?;

            let mut mgr = self
                .shared
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            mgr.active_by_session.insert(
                session_id.clone(),
                ActiveRunEntry {
                    run_id: run_id.clone(),
                    control: control.clone(),
                    accepting_steer: true,
                },
            );
            mgr.controls_by_run.insert(run_id.clone(), control.clone());
            mgr.snapshots_by_run
                .insert(run_id.clone(), initial_snapshot);
        }

        let (completion_tx, completion_rx) = oneshot::channel();
        let ctx = BackgroundTaskContext {
            runner,
            spec,
            coordinator: self.coordinator.clone(),
            lease,
            shared: Arc::clone(&self.shared),
            run_id: run_id.clone(),
            session_id: session_id.clone(),
            started_at_ms,
            control: control.clone(),
            completion_tx,
        };

        tokio::spawn(run_background_task(ctx));

        Ok(BackgroundRunHandle {
            run_id,
            session_id,
            control,
            shared: Arc::clone(&self.shared),
            completion_rx,
        })
    }

    /// Starts `spec` immediately if `runner`'s session is idle; otherwise appends `spec.prompt`
    /// to the session's durable inbox (`Steer` also injects into the active [`TurnControl`] when
    /// running inside this manager).
    ///
    /// # Errors
    ///
    /// Returns [`CoordinationError`] on store persistence, lease I/O, or queue errors.
    pub async fn submit_or_queue(
        &self,
        runner: TurnRunner,
        spec: BackgroundRunSpec,
        lane: InboxLane,
    ) -> Result<SubmitOutcome, CoordinationError> {
        match self
            .start_background_run(runner.clone(), spec.clone())
            .await
        {
            Ok(handle) => return Ok(SubmitOutcome::Started(handle)),
            Err(CoordinationError::SessionBusy {
                session_id,
                active_run_id,
                ..
            }) => match self
                .handle_busy_submission(
                    &runner,
                    &session_id,
                    &active_run_id,
                    &spec,
                    lane,
                    RetryPolicy::AllowRetry,
                )
                .await?
            {
                BusyDisposition::Enqueued(outcome) => return Ok(outcome),
                BusyDisposition::RetryStart => {}
            },
            Err(err) => return Err(err),
        }

        match self
            .start_background_run(runner.clone(), spec.clone())
            .await
        {
            Ok(handle) => Ok(SubmitOutcome::Started(handle)),
            Err(CoordinationError::SessionBusy {
                session_id,
                active_run_id,
                ..
            }) => match self
                .handle_busy_submission(
                    &runner,
                    &session_id,
                    &active_run_id,
                    &spec,
                    lane,
                    RetryPolicy::FinalAttempt,
                )
                .await?
            {
                BusyDisposition::Enqueued(outcome) => Ok(outcome),
                BusyDisposition::RetryStart => Err(CoordinationError::SessionBusy {
                    session_id,
                    active_run_id,
                    owner_client_id: spec.client_id,
                }),
            },
            Err(err) => Err(err),
        }
    }

    async fn handle_busy_submission(
        &self,
        runner: &TurnRunner,
        session_id: &str,
        active_run_id: &str,
        spec: &BackgroundRunSpec,
        lane: InboxLane,
        retry_policy: RetryPolicy,
    ) -> Result<BusyDisposition, CoordinationError> {
        let mut session_guard = runner.session().lock().await;
        let live_target = {
            let mgr = self
                .shared
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            mgr.active_by_session
                .get(session_id)
                .filter(|entry| entry.run_id == active_run_id && entry.accepting_steer)
                .map(|entry| entry.control.clone())
        };

        if let Some(ctrl) = live_target {
            let mut item = enqueue_inbox_prompt(
                &mut session_guard,
                spec.prompt.clone(),
                lane,
                Some(spec.client_id.clone()),
            )?;
            if lane == InboxLane::Steer {
                mark_inbox_dispatched(&mut session_guard, &item.item_id, active_run_id)?;
                item.status = InboxItemStatus::Dispatched;
                item.run_id = Some(active_run_id.to_string());
                ctrl.enqueue_tagged_steer(
                    QueuedPrompt {
                        text: item.text.clone(),
                        images: item.images.clone(),
                        lane: lane.into_prompt_lane(),
                    },
                    item.item_id.clone(),
                );
            }
            return Ok(BusyDisposition::Enqueued(SubmitOutcome::Queued {
                item,
                active_run_id: active_run_id.to_string(),
            }));
        }

        if let Some(active) = self.coordinator.active_lease(session_id) {
            let item = enqueue_inbox_prompt(
                &mut session_guard,
                spec.prompt.clone(),
                lane,
                Some(spec.client_id.clone()),
            )?;
            return Ok(BusyDisposition::Enqueued(SubmitOutcome::Queued {
                item,
                active_run_id: active.run_id,
            }));
        }

        if matches!(retry_policy, RetryPolicy::AllowRetry) {
            return Ok(BusyDisposition::RetryStart);
        }

        let item = enqueue_inbox_prompt(
            &mut session_guard,
            spec.prompt.clone(),
            lane,
            Some(spec.client_id.clone()),
        )?;
        Ok(BusyDisposition::Enqueued(SubmitOutcome::Queued {
            item,
            active_run_id: active_run_id.to_string(),
        }))
    }

    /// Returns the snapshot for the currently running background execution on `session_id`, if any.
    #[must_use]
    pub fn active_run(&self, session_id: &str) -> Option<BackgroundRunSnapshot> {
        let guard = self
            .shared
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let run_id = &guard.active_by_session.get(session_id)?.run_id;
        guard.snapshots_by_run.get(run_id).cloned()
    }

    /// Returns the latest snapshot recorded for `run_id` (active or completed).
    #[must_use]
    pub fn run_snapshot(&self, run_id: &str) -> Option<BackgroundRunSnapshot> {
        let guard = self
            .shared
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.snapshots_by_run.get(run_id).cloned()
    }

    /// Aborts a currently running background execution identified by `run_id`.
    ///
    /// # Errors
    ///
    /// Returns [`CoordinationError::RunNotFound`] if `run_id` is not active in this manager.
    pub fn abort_run(&self, run_id: &str) -> Result<(), CoordinationError> {
        let control = {
            let guard = self
                .shared
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.controls_by_run.get(run_id).cloned()
        };
        let Some(control) = control else {
            return Err(CoordinationError::RunNotFound {
                run_id: run_id.to_string(),
            });
        };
        control.abort();
        Ok(())
    }

    /// Lists all snapshots recorded by this manager.
    #[must_use]
    pub fn list_runs(&self) -> Vec<BackgroundRunSnapshot> {
        let guard = self
            .shared
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.snapshots_by_run.values().cloned().collect()
    }

    /// Checks `runner`'s session for an unsettled interrupted execution and restarts it with a
    /// recovery prompt when `resume_count < options.max_auto_restarts`.
    ///
    /// Returns `Ok(None)` when no interrupted execution exists or when the retry cap is exhausted
    /// (recording `Failed` + [`SessionStateStatus::Crash`] in the exhausted case).
    ///
    /// # Errors
    ///
    /// Returns [`CoordinationError::SessionBusy`] or storage/index errors.
    pub async fn restart_interrupted(
        &self,
        runner: TurnRunner,
        client_id: impl Into<String>,
        turn_config: TurnConfig,
        options: &RestartPromptOptions,
        index_path: Option<PathBuf>,
    ) -> Result<Option<BackgroundRunHandle>, CoordinationError> {
        let client_id = client_id.into();
        let latest = {
            let guard = runner.session().lock().await;
            detect_interrupted_executions(&guard)?.pop()
        };
        let Some(record) = latest else {
            return Ok(None);
        };

        if record.resume_count >= options.max_auto_restarts {
            let cap_lease = self
                .coordinator
                .try_acquire(&record.session_id, &client_id, None)?;
            let reason = format!(
                "interrupted run `{}` exceeded max_auto_restarts ({})",
                record.run_id, options.max_auto_restarts
            );
            {
                let mut guard = runner.session().lock().await;
                if let Some(item_id) = record.inbox_item_id.as_deref() {
                    match cancel_inbox_item(&mut guard, item_id, Some(reason.clone())) {
                        Ok(()) | Err(CoordinationError::InboxItemNotFound { .. }) => {}
                        Err(err) => return Err(err),
                    }
                }
                append_execution_event(
                    &mut guard,
                    &ExecutionJournalEvent::Settled {
                        run_id: record.run_id.clone(),
                        status: ExecutionStatus::Failed,
                        completed_at_ms: now_millis(),
                        stop_reason: Some("max_auto_restarts_exceeded".to_string()),
                        error_message: Some(reason),
                    },
                )?;
                guard.append_session_state(SessionStateStatus::Crash)?;
                sync_optional_index(&guard, index_path.as_deref())?;
            }
            drop(cap_lease);
            return Ok(None);
        }

        let spec = BackgroundRunSpec {
            client_id,
            prompt: build_interrupted_restart_prompt(&record, options),
            turn_config,
            inbox_item_id: record.inbox_item_id.clone(),
            resume_count: record.resume_count.saturating_add(1),
            index_path,
        };
        let handle = self
            .launch_background_run(runner, spec, Some(record))
            .await?;
        Ok(Some(handle))
    }
}

/// Projects all execution journal entries from `entries` in chronological start order.
#[must_use]
pub fn project_executions(entries: &[FileEntry]) -> Vec<ExecutionRecord> {
    let (_, records) = project_executions_with_superseded(entries);
    records
}

/// Detects unsettled executions (`Running` or un-superseded `Interrupted`) on `session`'s active branch.
///
/// # Errors
///
/// Returns [`CoordinationError::Jsonl`] if `session`'s active branch cannot be traversed.
pub fn detect_interrupted_executions(
    session: &JsonlSession,
) -> Result<Vec<ExecutionRecord>, CoordinationError> {
    let branch: Vec<FileEntry> = session.active_branch()?.into_iter().cloned().collect();
    let (superseded, records) = project_executions_with_superseded(&branch);
    Ok(records
        .into_iter()
        .filter(|rec| {
            !superseded.contains(&rec.run_id)
                && matches!(
                    rec.status,
                    ExecutionStatus::Running | ExecutionStatus::Interrupted
                )
        })
        .collect())
}

/// Constructs a continuation [`TurnPrompt`] for an interrupted [`ExecutionRecord`].
#[must_use]
pub fn build_interrupted_restart_prompt(
    record: &ExecutionRecord,
    options: &RestartPromptOptions,
) -> TurnPrompt {
    let body = if record.prompt_text.trim().is_empty() {
        options.recovery_preamble.clone()
    } else {
        format!(
            "{}\n\n<interrupted-task>\n{}\n</interrupted-task>",
            options.recovery_preamble, record.prompt_text
        )
    };
    TurnPrompt::text(body)
}

fn project_executions_with_superseded(
    entries: &[FileEntry],
) -> (HashSet<String>, Vec<ExecutionRecord>) {
    let mut order: Vec<String> = Vec::new();
    let mut records: HashMap<String, ExecutionRecord> = HashMap::new();
    let mut superseded: HashSet<String> = HashSet::new();

    for entry in entries {
        let FileEntry::Custom { payload, .. } = entry else {
            continue;
        };
        if payload.custom_type != EXECUTION_RECORD_CUSTOM_TYPE {
            continue;
        }
        let Some(data) = payload.data.as_ref() else {
            continue;
        };
        let Ok(event) = serde_json::from_value::<ExecutionJournalEvent>(data.clone()) else {
            continue;
        };

        match event {
            ExecutionJournalEvent::Started {
                run_id,
                session_id,
                client_id,
                prompt_text,
                inbox_item_id,
                started_at_ms,
                resume_count,
                supersedes_run_id,
            } => {
                if let Some(prev_id) = supersedes_run_id {
                    superseded.insert(prev_id);
                }
                if !records.contains_key(&run_id) {
                    order.push(run_id.clone());
                }
                records.insert(
                    run_id.clone(),
                    ExecutionRecord {
                        run_id,
                        session_id,
                        client_id,
                        prompt_text,
                        inbox_item_id,
                        status: ExecutionStatus::Running,
                        started_at_ms,
                        updated_at_ms: started_at_ms,
                        completed_at_ms: None,
                        resume_count,
                        error_message: None,
                        stop_reason: None,
                    },
                );
            }
            ExecutionJournalEvent::Updated {
                run_id,
                updated_at_ms,
                status,
                stop_reason,
                error_message,
            } => {
                if let Some(rec) = records.get_mut(&run_id) {
                    rec.status = status;
                    rec.updated_at_ms = updated_at_ms;
                    if stop_reason.is_some() {
                        rec.stop_reason = stop_reason;
                    }
                    if error_message.is_some() {
                        rec.error_message = error_message;
                    }
                }
            }
            ExecutionJournalEvent::Settled {
                run_id,
                status,
                completed_at_ms,
                stop_reason,
                error_message,
            } => {
                if let Some(rec) = records.get_mut(&run_id) {
                    rec.status = status;
                    rec.updated_at_ms = completed_at_ms;
                    rec.completed_at_ms = Some(completed_at_ms);
                    rec.stop_reason = stop_reason;
                    rec.error_message = error_message;
                }
            }
        }
    }

    let ordered = order
        .into_iter()
        .filter_map(|id| records.remove(&id))
        .collect();
    (superseded, ordered)
}

struct BackgroundTaskContext {
    runner: TurnRunner,
    spec: BackgroundRunSpec,
    coordinator: RunCoordinator,
    lease: RunLeaseGuard,
    shared: Arc<StdMutex<ManagerInner>>,
    run_id: String,
    session_id: String,
    started_at_ms: u64,
    control: TurnControl,
    completion_tx: oneshot::Sender<Result<BackgroundRunSnapshot, CoordinationError>>,
}

struct HeartbeatGuard(Option<JoinHandle<()>>);

impl HeartbeatGuard {
    fn stop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

impl Drop for HeartbeatGuard {
    fn drop(&mut self) {
        self.stop();
    }
}

fn spawn_lease_heartbeat(coordinator: RunCoordinator, meta: &RunLeaseMetadata) -> HeartbeatGuard {
    if meta.ttl_ms == 0 {
        return HeartbeatGuard(None);
    }
    let interval_ms = (meta.ttl_ms / 3).max(10);
    let session_id = meta.session_id.clone();
    let run_id = meta.run_id.clone();
    let client_id = meta.client_id.clone();
    let handle = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_millis(interval_ms));
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        ticker.tick().await;
        loop {
            ticker.tick().await;
            if coordinator
                .heartbeat(&session_id, &run_id, &client_id)
                .is_err()
            {
                break;
            }
        }
    });
    HeartbeatGuard(Some(handle))
}

struct ActiveExecution<'a> {
    runner: &'a TurnRunner,
    spec: &'a BackgroundRunSpec,
    shared: &'a StdMutex<ManagerInner>,
    run_id: &'a str,
    session_id: &'a str,
    started_at_ms: u64,
    control: &'a TurnControl,
    heartbeat: &'a mut HeartbeatGuard,
    lease: &'a mut Option<RunLeaseGuard>,
}

async fn run_background_task(ctx: BackgroundTaskContext) {
    let BackgroundTaskContext {
        runner,
        spec,
        coordinator,
        lease,
        shared,
        run_id,
        session_id,
        started_at_ms,
        control,
        completion_tx,
    } = ctx;

    let mut heartbeat = spawn_lease_heartbeat(coordinator, lease.metadata());
    let mut lease_slot = Some(lease);
    let mut active = ActiveExecution {
        runner: &runner,
        spec: &spec,
        shared: &shared,
        run_id: &run_id,
        session_id: &session_id,
        started_at_ms,
        control: &control,
        heartbeat: &mut heartbeat,
        lease: &mut lease_slot,
    };

    let result = match execute_and_settle_run(&mut active).await {
        Ok(snapshot) => Ok(snapshot),
        Err(err) => {
            heartbeat.stop();
            let completed_at_ms = now_millis();
            let snapshot = BackgroundRunSnapshot {
                run_id: run_id.clone(),
                session_id: session_id.clone(),
                client_id: spec.client_id.clone(),
                status: ExecutionStatus::Failed,
                started_at_ms,
                completed_at_ms: Some(completed_at_ms),
                outcome: None,
                error_message: Some(err.to_string()),
            };
            {
                let mut guard = shared
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.snapshots_by_run.insert(run_id.clone(), snapshot);
                remove_active_tracking(&mut guard, &session_id, &run_id);
            }
            drop(lease_slot.take());
            Err(err)
        }
    };

    let _ = completion_tx.send(result);
}

async fn execute_and_settle_run(
    exec: &mut ActiveExecution<'_>,
) -> Result<BackgroundRunSnapshot, CoordinationError> {
    let mut index = match exec.spec.index_path.as_ref() {
        Some(path) => Some(SessionIndex::open(path)?),
        None => None,
    };

    let mut current_prompt = exec.spec.prompt.clone();
    let (mut guard, final_res, aborted, failed_err) = loop {
        let turn_res = exec
            .runner
            .run_turn(
                &exec.spec.turn_config,
                current_prompt,
                exec.control,
                index.as_mut(),
            )
            .await;

        let aborted = is_run_aborted(&turn_res);
        let failed_err = extract_run_failure(&turn_res);
        let mut guard = exec.runner.session().lock().await;

        for item_id in exec.control.take_unconsumed_tagged_steers() {
            requeue_inbox_item(&mut guard, &item_id)?;
        }

        if aborted || failed_err.is_some() {
            break (guard, turn_res, aborted, failed_err);
        }

        finalize_dispatched_items(&mut guard, exec.run_id, None)?;
        let pending = pending_inbox_items(&guard)?;
        let next = pending
            .iter()
            .find(|item| item.lane == InboxLane::Steer)
            .or_else(|| pending.iter().find(|item| item.lane == InboxLane::FollowUp))
            .cloned();
        if let Some(item) = next {
            mark_inbox_dispatched(&mut guard, &item.item_id, exec.run_id)?;
            drop(guard);
            current_prompt = TurnPrompt {
                text: item.text,
                images: item.images,
            };
        } else {
            break (guard, turn_res, aborted, failed_err);
        }
    };

    {
        let mut mgr = exec
            .shared
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = mgr
            .active_by_session
            .get_mut(exec.session_id)
            .filter(|entry| entry.run_id == exec.run_id)
        {
            entry.accepting_steer = false;
        }
    }

    let completed_at_ms = now_millis();
    let (status, state_status, stop_reason, error_message, last_outcome) = if aborted {
        (
            ExecutionStatus::Aborted,
            SessionStateStatus::Active,
            Some("aborted".to_string()),
            failed_err,
            final_res.ok(),
        )
    } else if let Some(err_msg) = failed_err {
        (
            ExecutionStatus::Failed,
            SessionStateStatus::Crash,
            Some("failed".to_string()),
            Some(err_msg),
            final_res.ok(),
        )
    } else {
        let outcome = final_res.ok();
        let stop_str = outcome
            .as_ref()
            .map(|out| turn_stop_reason_str(out.stop_reason).to_string());
        (
            ExecutionStatus::Completed,
            SessionStateStatus::Active,
            stop_str,
            None,
            outcome,
        )
    };

    if status != ExecutionStatus::Completed {
        let reason = error_message.as_deref().or(stop_reason.as_deref());
        finalize_dispatched_items(&mut guard, exec.run_id, reason)?;
    }

    append_execution_event(
        &mut guard,
        &ExecutionJournalEvent::Settled {
            run_id: exec.run_id.to_string(),
            status,
            completed_at_ms,
            stop_reason,
            error_message: error_message.clone(),
        },
    )?;
    if state_status == SessionStateStatus::Crash {
        guard.append_session_state(SessionStateStatus::Crash)?;
    }
    if let (Some(idx), Some(path)) = (index.as_mut(), guard.path()) {
        idx.upsert_from_jsonl(path)?;
    }

    exec.heartbeat.stop();
    let snapshot = BackgroundRunSnapshot {
        run_id: exec.run_id.to_string(),
        session_id: exec.session_id.to_string(),
        client_id: exec.spec.client_id.clone(),
        status,
        started_at_ms: exec.started_at_ms,
        completed_at_ms: Some(completed_at_ms),
        outcome: last_outcome,
        error_message,
    };
    {
        let mut mgr = exec
            .shared
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        mgr.snapshots_by_run
            .insert(exec.run_id.to_string(), snapshot.clone());
        remove_active_tracking(&mut mgr, exec.session_id, exec.run_id);
    }
    drop(exec.lease.take());
    drop(guard);

    Ok(snapshot)
}

fn finalize_dispatched_items(
    session: &mut JsonlSession,
    run_id: &str,
    cancel_reason: Option<&str>,
) -> Result<(), CoordinationError> {
    let dispatched: Vec<InboxItem> = in_flight_inbox_items(session)?
        .into_iter()
        .filter(|item| item.run_id.as_deref() == Some(run_id))
        .collect();
    for item in dispatched {
        if let Some(reason) = cancel_reason {
            cancel_inbox_item(session, &item.item_id, Some(reason.to_string()))?;
        } else {
            mark_inbox_completed(session, &item.item_id, run_id)?;
        }
    }
    Ok(())
}

fn is_run_aborted(res: &Result<TurnOutcome, TurnError>) -> bool {
    match res {
        Ok(outcome) => outcome.stop_reason == TurnStopReason::Aborted,
        Err(TurnError::Aborted) => true,
        Err(_) => false,
    }
}

fn extract_run_failure(res: &Result<TurnOutcome, TurnError>) -> Option<String> {
    match res {
        Ok(outcome) => match outcome.stop_reason {
            TurnStopReason::ProviderError => outcome
                .error_message
                .clone()
                .or_else(|| Some("provider error".to_string())),
            TurnStopReason::Aborted => outcome.error_message.clone(),
            TurnStopReason::Completed
            | TurnStopReason::MaxStepsReached
            | TurnStopReason::OutputLimitExhausted => None,
        },
        Err(TurnError::Aborted) => Some("turn execution aborted".to_string()),
        Err(err) => Some(err.to_string()),
    }
}

const fn turn_stop_reason_str(reason: TurnStopReason) -> &'static str {
    match reason {
        TurnStopReason::Completed => "completed",
        TurnStopReason::MaxStepsReached => "max_steps_reached",
        TurnStopReason::Aborted => "aborted",
        TurnStopReason::ProviderError => "provider_error",
        TurnStopReason::OutputLimitExhausted => "output_limit_exhausted",
    }
}

fn remove_active_tracking(guard: &mut ManagerInner, session_id: &str, run_id: &str) {
    if guard
        .active_by_session
        .get(session_id)
        .is_some_and(|entry| entry.run_id == run_id)
    {
        guard.active_by_session.remove(session_id);
    }
    guard.controls_by_run.remove(run_id);
}

pub(super) fn append_execution_event(
    session: &mut JsonlSession,
    event: &ExecutionJournalEvent,
) -> Result<(), CoordinationError> {
    let value = serde_json::to_value(event)?;
    session.append_extension(ExtensionEntryInput {
        custom_type: EXECUTION_RECORD_CUSTOM_TYPE.to_string(),
        data: Some(value),
        rest: JsonMap::new(),
    })?;
    Ok(())
}

fn sync_optional_index(
    session: &JsonlSession,
    index_path: Option<&Path>,
) -> Result<(), CoordinationError> {
    if let (Some(idx_path), Some(jsonl_path)) = (index_path, session.path()) {
        let mut idx = SessionIndex::open(idx_path)?;
        idx.upsert_from_jsonl(jsonl_path)?;
    }
    Ok(())
}
