//! Async permission ask/reply broker, event stream, cancellation handling, and safety guards.

mod never_unasked;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use tokio::sync::{broadcast, oneshot};
use tokio_util::sync::CancellationToken;

use crate::rules::{
    assert_layered, DenyReason, EvaluationLayers, PermissionDecision, PermissionInvocation,
    PermissionRequest, Ruleset,
};
use crate::saved::{GrantScope, SavedGrant, SavedPermissionError, SavedPermissionStore};
use crate::shell_resources::assert_shell_command;

pub(crate) use never_unasked::{
    advance_working_dir, command_basename, delete_operands, first_non_flag, has_windows_drive,
    is_cd_command, is_delete_command, normalize_git_bash_drive, skip_env_assignments,
    split_shell_segments, strip_flag_value,
};
pub use never_unasked::{check_never_unasked, NeverUnaskedCategory, NeverUnaskedHit};

const EVENT_CHANNEL_CAPACITY: usize = 256;

type PendingResolution = (
    oneshot::Sender<Result<(), ReplyFlowError>>,
    Result<(), ReplyFlowError>,
);

/// User decision submitted to resolve a pending permission prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PermissionReply {
    Once,
    Always,
    Reject,
}

/// Payload delivered to [`PermissionBroker::reply`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplyInput {
    pub request_id: String,
    pub reply: PermissionReply,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<GrantScope>,
}

impl ReplyInput {
    /// Approve a single pending request once without persisting a rule.
    #[must_use]
    pub fn once(request_id: impl Into<String>) -> Self {
        Self {
            request_id: request_id.into(),
            reply: PermissionReply::Once,
            message: None,
            scope: None,
        }
    }

    /// Approve the request and save its patterns to [`SavedPermissionStore`].
    #[must_use]
    pub fn always(request_id: impl Into<String>, scope: Option<GrantScope>) -> Self {
        Self {
            request_id: request_id.into(),
            reply: PermissionReply::Always,
            message: None,
            scope,
        }
    }

    /// Reject the request, optionally attaching corrective feedback for the caller.
    #[must_use]
    pub fn reject(request_id: impl Into<String>, message: Option<String>) -> Self {
        Self {
            request_id: request_id.into(),
            reply: PermissionReply::Reject,
            message,
            scope: None,
        }
    }
}

/// Lifecycle events emitted by [`PermissionBroker`] for UI and runtime subscribers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PermissionEvent {
    Asked {
        request: PermissionRequest,
    },
    Replied {
        session_id: String,
        request_id: String,
        reply: PermissionReply,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        message: Option<String>,
    },
}

/// Errors returned by [`PermissionBroker`] assertions and replies.
#[derive(Debug, Error)]
pub enum ReplyFlowError {
    #[error("{0}")]
    Denied(#[from] Box<DenyReason>),
    #[error("the user rejected permission to use this specific tool call")]
    Declined,
    #[error(
        "the user rejected permission to use this specific tool call with the following feedback: {feedback}"
    )]
    Corrected { feedback: String },
    #[error("permission request `{request_id}` was aborted")]
    Aborted { request_id: String },
    #[error("permission request `{request_id}` was not found")]
    NotFound { request_id: String },
    #[error(transparent)]
    SavedStore(#[from] SavedPermissionError),
}

impl From<DenyReason> for ReplyFlowError {
    fn from(reason: DenyReason) -> Self {
        Self::Denied(Box::new(reason))
    }
}

/// Context required to evaluate and gate a shell command through [`PermissionBroker::assert_shell`].
#[derive(Debug, Clone, Copy)]
pub struct ShellAssertParams<'a> {
    pub session_id: &'a str,
    pub agent: Option<&'a str>,
    pub project_id: Option<&'a str>,
    pub command: &'a str,
    pub shell: &'a str,
    pub cwd: &'a Path,
}

#[derive(Debug)]
struct PendingEntry {
    request: PermissionRequest,
    invocation: PermissionInvocation,
    configured_rules: Ruleset,
    project_id: Option<String>,
    sender: oneshot::Sender<Result<(), ReplyFlowError>>,
}

#[derive(Debug)]
struct BrokerState {
    store: SavedPermissionStore,
    pending: Vec<PendingEntry>,
    auto_mode: bool,
}

/// Stateful async broker coordinating `Ask` prompts, `Once`/`Always`/`Reject` replies,
/// saved permission persistence, session cascades, cancellation, and auto-mode guards.
#[derive(Clone, Debug)]
pub struct PermissionBroker {
    state: Arc<Mutex<BrokerState>>,
    events: broadcast::Sender<PermissionEvent>,
    workspace_root: Option<PathBuf>,
}

impl PermissionBroker {
    /// Create a broker backed by `store`.
    #[must_use]
    pub fn new(store: SavedPermissionStore) -> Self {
        let (events, _) = broadcast::channel(EVENT_CHANNEL_CAPACITY);
        Self {
            state: Arc::new(Mutex::new(BrokerState {
                store,
                pending: Vec::new(),
                auto_mode: false,
            })),
            events,
            workspace_root: None,
        }
    }

    /// Create an in-memory broker without disk backing.
    #[must_use]
    pub fn in_memory() -> Self {
        Self::new(SavedPermissionStore::in_memory())
    }

    /// Anchor project-boundary safety checks (`DeleteOutsideProject`, `ProtectedPath`) at `root`.
    #[must_use]
    pub fn with_workspace_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.workspace_root = Some(root.into());
        self
    }

    /// Enable or disable auto-mode (auto-approves safe `Ask` prompts, sparing `Deny` and `NeverUnasked`).
    pub fn set_auto_mode(&self, enabled: bool) {
        self.lock_state().auto_mode = enabled;
    }

    /// Return whether auto-mode is currently enabled.
    #[must_use]
    pub fn is_auto_mode(&self) -> bool {
        self.lock_state().auto_mode
    }

    /// Subscribe to [`PermissionEvent`] notifications.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<PermissionEvent> {
        self.events.subscribe()
    }

    /// List all currently pending permission requests.
    #[must_use]
    pub fn list_pending(&self) -> Vec<PermissionRequest> {
        self.lock_state()
            .pending
            .iter()
            .map(|entry| entry.request.clone())
            .collect()
    }

    /// List all currently pending permission requests belonging to `session_id`.
    #[must_use]
    pub fn pending_for_session(&self, session_id: &str) -> Vec<PermissionRequest> {
        self.lock_state()
            .pending
            .iter()
            .filter(|entry| entry.request.session_id == session_id)
            .map(|entry| entry.request.clone())
            .collect()
    }

    /// Look up a single pending permission request by identifier.
    #[must_use]
    pub fn get_pending(&self, request_id: &str) -> Option<PermissionRequest> {
        self.lock_state()
            .pending
            .iter()
            .find(|entry| entry.request.id == request_id)
            .map(|entry| entry.request.clone())
    }

    /// List all persisted grants in the underlying store.
    #[must_use]
    pub fn list_saved(&self) -> Vec<SavedGrant> {
        self.lock_state().store.list().to_vec()
    }

    /// List all global and project grants applicable to `project_id`.
    #[must_use]
    pub fn list_saved_for_project(&self, project_id: &str) -> Vec<SavedGrant> {
        self.lock_state()
            .store
            .list_for_project(project_id)
            .into_iter()
            .cloned()
            .collect()
    }

    /// Add a saved permission grant directly to the store.
    ///
    /// # Errors
    /// Propagates [`SavedPermissionError`] from [`SavedPermissionStore::add`].
    pub fn add_saved(
        &self,
        scope: GrantScope,
        action: impl AsRef<str>,
        resource: impl AsRef<str>,
    ) -> Result<SavedGrant, ReplyFlowError> {
        let grant = self.lock_state().store.add(scope, action, resource)?;
        Ok(grant)
    }

    /// Update an existing saved permission grant in the store.
    ///
    /// # Errors
    /// Propagates [`SavedPermissionError`] from [`SavedPermissionStore::update`].
    pub fn update_saved(
        &self,
        id: &str,
        scope: GrantScope,
        action: impl AsRef<str>,
        resource: impl AsRef<str>,
    ) -> Result<SavedGrant, ReplyFlowError> {
        let updated = self
            .lock_state()
            .store
            .update(id, scope, action, resource)?;
        Ok(updated)
    }

    /// Remove a saved permission grant by identifier.
    ///
    /// # Errors
    /// Propagates [`SavedPermissionError`] from [`SavedPermissionStore::remove`].
    pub fn remove_saved(&self, id: &str) -> Result<SavedGrant, ReplyFlowError> {
        let removed = self.lock_state().store.remove(id)?;
        Ok(removed)
    }

    /// Evaluate `invocation` against `layers` and the saved grant store, prompting interactively
    /// if needed until resolved by [`PermissionBroker::reply`], cancelled, or aborted.
    ///
    /// # Errors
    /// Returns [`ReplyFlowError::Denied`], [`ReplyFlowError::Declined`],
    /// [`ReplyFlowError::Corrected`], or [`ReplyFlowError::Aborted`].
    pub async fn assert(
        &self,
        layers: &EvaluationLayers<'_>,
        invocation: PermissionInvocation,
        project_id: Option<&str>,
        cancel: CancellationToken,
    ) -> Result<(), ReplyFlowError> {
        let combined_saved = self.combined_saved_ruleset(layers, project_id);
        let effective_layers = EvaluationLayers {
            base: layers.base,
            agent_overlay: layers.agent_overlay,
            session_overlay: layers.session_overlay,
            saved_allows: Some(&combined_saved),
            unattended: layers.unattended,
            agent_missing: layers.agent_missing,
        };

        match assert_layered(&effective_layers, &invocation) {
            PermissionDecision::Allowed => Ok(()),
            PermissionDecision::Denied(reason) => Err(ReplyFlowError::from(reason)),
            PermissionDecision::Ask(request) => {
                let configured_rules = merge_configured_layers(layers);
                self.settle_ask_request(
                    request,
                    invocation,
                    configured_rules,
                    project_id,
                    self.workspace_root.as_deref(),
                    cancel,
                )
                .await
            }
        }
    }

    /// Evaluate and gate a shell command string through [`assert_shell_command`] plus
    /// never-unasked safety checks and interactive prompt resolution.
    ///
    /// # Errors
    /// Returns [`ReplyFlowError::Denied`] on `OpaqueShell`/rule denials,
    /// [`ReplyFlowError::Declined`]/[`ReplyFlowError::Corrected`] on user rejection, or
    /// [`ReplyFlowError::Aborted`] on cancellation or broker close.
    pub async fn assert_shell(
        &self,
        layers: &EvaluationLayers<'_>,
        params: ShellAssertParams<'_>,
        cancel: CancellationToken,
    ) -> Result<(), ReplyFlowError> {
        let combined_saved = self.combined_saved_ruleset(layers, params.project_id);
        let effective_layers = EvaluationLayers {
            base: layers.base,
            agent_overlay: layers.agent_overlay,
            session_overlay: layers.session_overlay,
            saved_allows: Some(&combined_saved),
            unattended: layers.unattended,
            agent_missing: layers.agent_missing,
        };

        let decision = assert_shell_command(
            &effective_layers,
            params.session_id,
            params.agent.map(str::to_owned),
            params.command,
            params.shell,
            params.cwd,
        );

        match decision {
            PermissionDecision::Allowed => Ok(()),
            PermissionDecision::Denied(reason) => Err(ReplyFlowError::from(reason)),
            PermissionDecision::Ask(request) => {
                let configured_rules = merge_configured_layers(layers);
                let mut invocation = PermissionInvocation::new(
                    request.session_id.clone(),
                    request.action.clone(),
                    request.resources.clone(),
                )
                .with_save_patterns(request.save_patterns.clone())
                .with_metadata(request.metadata.clone());
                if let Some(ref agent_name) = request.agent {
                    invocation = invocation.with_agent(agent_name.clone());
                }
                let effective_root = self.workspace_root.as_deref().or(Some(params.cwd));
                self.settle_ask_request(
                    request,
                    invocation,
                    configured_rules,
                    params.project_id,
                    effective_root,
                    cancel,
                )
                .await
            }
        }
    }

    async fn settle_ask_request(
        &self,
        mut request: PermissionRequest,
        invocation: PermissionInvocation,
        configured_rules: Ruleset,
        project_id: Option<&str>,
        workspace_root: Option<&Path>,
        cancel: CancellationToken,
    ) -> Result<(), ReplyFlowError> {
        let never_hit = check_never_unasked(workspace_root, &invocation);
        if let Some(ref hit) = never_hit {
            attach_never_unasked_metadata(&mut request, hit);
        }

        if cancel.is_cancelled() {
            return Err(ReplyFlowError::Aborted {
                request_id: request.id,
            });
        }

        let is_auto = self.lock_state().auto_mode;
        if is_auto && never_hit.is_none() {
            return Ok(());
        }

        let request_id = request.id.clone();
        let (tx, mut rx) = oneshot::channel();
        {
            let mut state = self.lock_state();
            if cancel.is_cancelled() {
                return Err(ReplyFlowError::Aborted { request_id });
            }
            state.pending.push(PendingEntry {
                request: request.clone(),
                invocation,
                configured_rules,
                project_id: project_id.map(str::to_owned),
                sender: tx,
            });
        }

        let _ = self.events.send(PermissionEvent::Asked { request });

        tokio::select! {
            recv = &mut rx => match recv {
                Ok(outcome) => outcome,
                Err(_) => Err(ReplyFlowError::Aborted { request_id }),
            },
            () = cancel.cancelled() => {
                let removed = {
                    let mut state = self.lock_state();
                    take_pending(&mut state.pending, &request_id)
                };
                if let Some(entry) = removed {
                    let _ = self.events.send(PermissionEvent::Replied {
                        session_id: entry.request.session_id,
                        request_id: entry.request.id,
                        reply: PermissionReply::Reject,
                        message: None,
                    });
                    Err(ReplyFlowError::Aborted { request_id })
                } else {
                    match rx.await {
                        Ok(outcome) => outcome,
                        Err(_) => Err(ReplyFlowError::Aborted { request_id }),
                    }
                }
            }
        }
    }

    /// Resolve a pending permission request with `Once`, `Always`, or `Reject`.
    ///
    /// - `Once` approves only the targeted request.
    /// - `Always` persists the request's save patterns (or fallback resources) into the
    ///   [`SavedPermissionStore`] and auto-resolves newly allowed sibling requests in the same
    ///   session.
    /// - `Reject` denies the targeted request (as [`ReplyFlowError::Corrected`] if feedback is
    ///   non-empty, or [`ReplyFlowError::Declined`] otherwise) and cascades
    ///   [`ReplyFlowError::Declined`] across all other pending requests in the same session.
    ///
    /// # Errors
    /// Returns [`ReplyFlowError::NotFound`] if `input.request_id` is absent or
    /// [`ReplyFlowError::SavedStore`] if persisting an `Always` rule fails.
    pub fn reply(&self, input: ReplyInput) -> Result<(), ReplyFlowError> {
        let mut notifications: Vec<PermissionEvent> = Vec::new();
        let mut resolutions: Vec<PendingResolution> = Vec::new();

        {
            let mut state = self.lock_state();
            let Some(idx) = state
                .pending
                .iter()
                .position(|entry| entry.request.id == input.request_id)
            else {
                return Err(ReplyFlowError::NotFound {
                    request_id: input.request_id,
                });
            };

            match input.reply {
                PermissionReply::Once => {
                    let entry = state.pending.remove(idx);
                    notifications.push(PermissionEvent::Replied {
                        session_id: entry.request.session_id,
                        request_id: entry.request.id,
                        reply: PermissionReply::Once,
                        message: clean_optional_message(input.message.as_deref()),
                    });
                    resolutions.push((entry.sender, Ok(())));
                }
                PermissionReply::Reject => {
                    let entry = state.pending.remove(idx);
                    let target_session = entry.request.session_id.clone();
                    let feedback = clean_optional_message(input.message.as_deref());
                    notifications.push(PermissionEvent::Replied {
                        session_id: target_session.clone(),
                        request_id: entry.request.id,
                        reply: PermissionReply::Reject,
                        message: feedback.clone(),
                    });
                    let primary_err = match feedback {
                        Some(text) => ReplyFlowError::Corrected { feedback: text },
                        None => ReplyFlowError::Declined,
                    };
                    resolutions.push((entry.sender, Err(primary_err)));

                    let siblings = drain_session_siblings(&mut state.pending, &target_session);
                    for sibling in siblings {
                        notifications.push(PermissionEvent::Replied {
                            session_id: sibling.request.session_id,
                            request_id: sibling.request.id,
                            reply: PermissionReply::Reject,
                            message: None,
                        });
                        resolutions.push((sibling.sender, Err(ReplyFlowError::Declined)));
                    }
                }
                PermissionReply::Always => {
                    let scope = input.scope.unwrap_or_else(|| {
                        state.pending[idx]
                            .project_id
                            .clone()
                            .map_or(GrantScope::Global, GrantScope::Project)
                    });
                    let action = state.pending[idx].request.action.clone();
                    let patterns = patterns_to_persist(&state.pending[idx].request);
                    for pattern in patterns {
                        state.store.add(scope.clone(), &action, pattern)?;
                    }

                    let entry = state.pending.remove(idx);
                    let target_session = entry.request.session_id.clone();
                    notifications.push(PermissionEvent::Replied {
                        session_id: target_session.clone(),
                        request_id: entry.request.id,
                        reply: PermissionReply::Always,
                        message: None,
                    });
                    resolutions.push((entry.sender, Ok(())));

                    let siblings = drain_allowed_session_siblings(&mut state, &target_session);
                    for sibling in siblings {
                        notifications.push(PermissionEvent::Replied {
                            session_id: sibling.request.session_id,
                            request_id: sibling.request.id,
                            reply: PermissionReply::Always,
                            message: None,
                        });
                        resolutions.push((sibling.sender, Ok(())));
                    }
                }
            }
        }

        for event in notifications {
            let _ = self.events.send(event);
        }
        for (sender, outcome) in resolutions {
            let _ = sender.send(outcome);
        }
        Ok(())
    }

    /// Abort all pending permission prompts and notify subscribers with reject events.
    pub fn close(&self) {
        let drained = {
            let mut state = self.lock_state();
            std::mem::take(&mut state.pending)
        };
        for entry in drained {
            let request_id = entry.request.id.clone();
            let _ = self.events.send(PermissionEvent::Replied {
                session_id: entry.request.session_id,
                request_id: request_id.clone(),
                reply: PermissionReply::Reject,
                message: None,
            });
            let _ = entry
                .sender
                .send(Err(ReplyFlowError::Aborted { request_id }));
        }
    }

    fn lock_state(&self) -> MutexGuard<'_, BrokerState> {
        match self.state.lock() {
            Ok(guard) => guard,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    fn combined_saved_ruleset(
        &self,
        layers: &EvaluationLayers<'_>,
        project_id: Option<&str>,
    ) -> Ruleset {
        let mut combined = self.lock_state().store.to_ruleset(project_id);
        if let Some(caller_saved) = layers.saved_allows {
            combined.extend(caller_saved.rules().iter().cloned());
        }
        combined
    }
}

pub(crate) fn attach_never_unasked_metadata(
    request: &mut PermissionRequest,
    hit: &NeverUnaskedHit,
) {
    if let Ok(cat_val) = serde_json::to_value(hit.category) {
        request
            .metadata
            .insert(String::from("never_unasked_category"), cat_val);
    }
    request.metadata.insert(
        String::from("never_unasked_reason"),
        Value::String(hit.reason.clone()),
    );
    request.metadata.insert(
        String::from("never_unasked_resource"),
        Value::String(hit.matched_resource.clone()),
    );
    if request.message.is_none() {
        request.message = Some(hit.reason.clone());
    }
}

fn merge_configured_layers(layers: &EvaluationLayers<'_>) -> Ruleset {
    let mut slice: Vec<&Ruleset> = Vec::with_capacity(3);
    if let Some(base) = layers.base {
        slice.push(base);
    }
    if let Some(agent) = layers.agent_overlay {
        slice.push(agent);
    }
    if let Some(session) = layers.session_overlay {
        slice.push(session);
    }
    Ruleset::merge(&slice)
}

fn clean_optional_message(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|text| !text.is_empty())
        .map(str::to_owned)
}

fn patterns_to_persist(request: &PermissionRequest) -> Vec<String> {
    if !request.save_patterns.is_empty() {
        return request.save_patterns.clone();
    }
    if !request.resources.is_empty() {
        return request.resources.clone();
    }
    vec![String::from("*")]
}

fn take_pending(pending: &mut Vec<PendingEntry>, request_id: &str) -> Option<PendingEntry> {
    pending
        .iter()
        .position(|entry| entry.request.id == request_id)
        .map(|idx| pending.remove(idx))
}

fn drain_session_siblings(pending: &mut Vec<PendingEntry>, session_id: &str) -> Vec<PendingEntry> {
    let mut drained = Vec::new();
    let mut idx = 0;
    while idx < pending.len() {
        if pending[idx].request.session_id == session_id {
            drained.push(pending.remove(idx));
        } else {
            idx += 1;
        }
    }
    drained
}

fn drain_allowed_session_siblings(state: &mut BrokerState, session_id: &str) -> Vec<PendingEntry> {
    let mut drained = Vec::new();
    let mut idx = 0;
    while idx < state.pending.len() {
        let same_session = state.pending[idx].request.session_id == session_id;
        if same_session {
            let saved = state
                .store
                .to_ruleset(state.pending[idx].project_id.as_deref());
            let layers = EvaluationLayers {
                base: Some(&state.pending[idx].configured_rules),
                saved_allows: Some(&saved),
                ..EvaluationLayers::default()
            };
            if matches!(
                assert_layered(&layers, &state.pending[idx].invocation),
                PermissionDecision::Allowed
            ) {
                drained.push(state.pending.remove(idx));
                continue;
            }
        }
        idx += 1;
    }
    drained
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;
    use crate::rules::PermissionRule;

    async fn recv_asked(events: &mut broadcast::Receiver<PermissionEvent>) -> PermissionRequest {
        match events.recv().await.unwrap() {
            PermissionEvent::Asked { request } => request,
            other @ PermissionEvent::Replied { .. } => {
                panic!("expected Asked event, got {other:?}")
            }
        }
    }

    #[tokio::test]
    async fn ask_emits_event_and_resumes_on_once_reply() {
        let broker = PermissionBroker::in_memory();
        let mut events = broker.subscribe();
        let inv = PermissionInvocation::new("sess-1", "read", vec!["src/lib.rs".into()]);

        let broker_task = broker.clone();
        let handle = tokio::spawn(async move {
            broker_task
                .assert(
                    &EvaluationLayers::default(),
                    inv,
                    None,
                    CancellationToken::new(),
                )
                .await
        });

        let request = recv_asked(&mut events).await;
        assert_eq!(request.session_id, "sess-1");
        assert_eq!(broker.list_pending().len(), 1);
        assert!(broker.get_pending(&request.id).is_some());

        broker.reply(ReplyInput::once(&request.id)).unwrap();
        assert!(broker.list_pending().is_empty());

        let replied = events.recv().await.unwrap();
        assert!(matches!(
            replied,
            PermissionEvent::Replied {
                reply: PermissionReply::Once,
                ..
            }
        ));

        handle.await.unwrap().unwrap();
        assert!(broker.list_saved().is_empty());
    }

    #[tokio::test]
    async fn always_persists_patterns_and_auto_resolves_session_siblings() {
        let dir = tempdir().unwrap();
        let store = SavedPermissionStore::open(dir.path().join("saved.json")).unwrap();
        let broker = PermissionBroker::new(store);
        let mut events = broker.subscribe();

        let inv1 = PermissionInvocation::new("sess-a", "bash", vec!["cargo test -p core".into()])
            .with_save_patterns(vec!["cargo test *".into()]);
        let inv2 = PermissionInvocation::new("sess-a", "shell", vec!["cargo test -p perm".into()]);
        let inv_other_session =
            PermissionInvocation::new("sess-b", "shell", vec!["cargo test -p cli".into()]);

        let b1 = broker.clone();
        let h1 = tokio::spawn(async move {
            b1.assert(
                &EvaluationLayers::default(),
                inv1,
                Some("proj-1"),
                CancellationToken::new(),
            )
            .await
        });
        let b2 = broker.clone();
        let h2 = tokio::spawn(async move {
            b2.assert(
                &EvaluationLayers::default(),
                inv2,
                Some("proj-1"),
                CancellationToken::new(),
            )
            .await
        });
        let b3 = broker.clone();
        let h3 = tokio::spawn(async move {
            b3.assert(
                &EvaluationLayers::default(),
                inv_other_session,
                Some("proj-1"),
                CancellationToken::new(),
            )
            .await
        });

        let mut asked_for_a = Vec::new();
        let mut asked_for_b = None;
        for _ in 0..3 {
            let request = recv_asked(&mut events).await;
            if request.session_id == "sess-a" {
                asked_for_a.push(request);
            } else {
                asked_for_b = Some(request);
            }
        }
        assert_eq!(asked_for_a.len(), 2);
        let first_req = asked_for_a
            .iter()
            .find(|req| req.resources == vec!["cargo test -p core"])
            .unwrap();

        broker
            .reply(ReplyInput::always(
                &first_req.id,
                Some(GrantScope::project("proj-1")),
            ))
            .unwrap();

        h1.await.unwrap().unwrap();
        h2.await.unwrap().unwrap();

        // Session B still holds its independent pending prompt until replied or resolved.
        let req_b = asked_for_b.unwrap();
        assert_eq!(broker.pending_for_session("sess-a").len(), 0);
        assert_eq!(broker.pending_for_session("sess-b").len(), 1);
        broker.reply(ReplyInput::once(&req_b.id)).unwrap();
        h3.await.unwrap().unwrap();

        // Persisted grant immediately satisfies future calls without prompting.
        assert_eq!(broker.list_saved_for_project("proj-1").len(), 1);
        let followup = PermissionInvocation::new("sess-c", "shell", vec!["cargo test".into()]);
        broker
            .assert(
                &EvaluationLayers::default(),
                followup,
                Some("proj-1"),
                CancellationToken::new(),
            )
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn reject_with_feedback_returns_corrected_and_cascades_session() {
        let broker = PermissionBroker::in_memory();
        let mut events = broker.subscribe();

        let b1 = broker.clone();
        let h1 = tokio::spawn(async move {
            b1.assert(
                &EvaluationLayers::default(),
                PermissionInvocation::new("sess-1", "write", vec!["a.rs".into()]),
                None,
                CancellationToken::new(),
            )
            .await
        });
        let b2 = broker.clone();
        let h2 = tokio::spawn(async move {
            b2.assert(
                &EvaluationLayers::default(),
                PermissionInvocation::new("sess-1", "write", vec!["b.rs".into()]),
                None,
                CancellationToken::new(),
            )
            .await
        });
        let b3 = broker.clone();
        let h3 = tokio::spawn(async move {
            b3.assert(
                &EvaluationLayers::default(),
                PermissionInvocation::new("sess-2", "write", vec!["c.rs".into()]),
                None,
                CancellationToken::new(),
            )
            .await
        });

        let mut reqs = Vec::new();
        for _ in 0..3 {
            reqs.push(recv_asked(&mut events).await);
        }

        let target = reqs.iter().find(|r| r.resources == vec!["a.rs"]).unwrap();
        let sibling = reqs.iter().find(|r| r.resources == vec!["b.rs"]).unwrap();
        let other = reqs.iter().find(|r| r.resources == vec!["c.rs"]).unwrap();

        broker
            .reply(ReplyInput::reject(
                &target.id,
                Some("  use existing helper instead  ".into()),
            ))
            .unwrap();

        let res1 = h1.await.unwrap().unwrap_err();
        assert!(matches!(
            res1,
            ReplyFlowError::Corrected { ref feedback } if feedback == "use existing helper instead"
        ));
        let res2 = h2.await.unwrap().unwrap_err();
        assert!(matches!(res2, ReplyFlowError::Declined));
        assert!(broker.get_pending(&sibling.id).is_none());

        // Different session stays unaffected and can still be approved cleanly.
        assert!(broker.get_pending(&other.id).is_some());
        broker.reply(ReplyInput::once(&other.id)).unwrap();
        h3.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn cancellation_token_auto_rejects_and_removes_pending() {
        let broker = PermissionBroker::in_memory();
        let mut events = broker.subscribe();
        let cancel = CancellationToken::new();

        let b1 = broker.clone();
        let c1 = cancel.clone();
        let handle = tokio::spawn(async move {
            b1.assert(
                &EvaluationLayers::default(),
                PermissionInvocation::new("sess-cancel", "read", vec!["foo.rs".into()]),
                None,
                c1,
            )
            .await
        });

        let asked_id = recv_asked(&mut events).await.id;

        cancel.cancel();
        let err = handle.await.unwrap().unwrap_err();
        assert!(
            matches!(err, ReplyFlowError::Aborted { ref request_id } if request_id == &asked_id)
        );
        assert!(broker.list_pending().is_empty());

        let ev = events.recv().await.unwrap();
        assert!(matches!(
            ev,
            PermissionEvent::Replied {
                ref request_id,
                reply: PermissionReply::Reject,
                ..
            } if request_id == &asked_id
        ));
    }

    #[tokio::test]
    async fn auto_mode_approves_safe_but_spares_deny_opaque_and_publishing() {
        let proj = tempdir().unwrap();
        let broker = PermissionBroker::in_memory().with_workspace_root(proj.path());
        broker.set_auto_mode(true);
        assert!(broker.is_auto_mode());

        let mut base = Ruleset::default();
        base.push(PermissionRule::deny("read", ".env"));
        let layers = EvaluationLayers {
            base: Some(&base),
            ..EvaluationLayers::default()
        };

        // 1. Safe operations auto-approve without queueing.
        broker
            .assert(
                &layers,
                PermissionInvocation::new("s1", "read", vec!["src/main.rs".into()]),
                None,
                CancellationToken::new(),
            )
            .await
            .unwrap();
        broker
            .assert_shell(
                &layers,
                ShellAssertParams {
                    session_id: "s1",
                    agent: None,
                    project_id: None,
                    command: "rm -rf ./target/tmp_inside",
                    shell: "/bin/bash",
                    cwd: proj.path(),
                },
                CancellationToken::new(),
            )
            .await
            .unwrap();

        // 2. Configured Deny and OpaqueShell still fail in auto-mode.
        let deny_err = broker
            .assert(
                &layers,
                PermissionInvocation::new("s1", "read", vec![".env".into()]),
                None,
                CancellationToken::new(),
            )
            .await
            .unwrap_err();
        assert!(matches!(deny_err, ReplyFlowError::Denied(_)));

        let opaque_err = broker
            .assert_shell(
                &layers,
                ShellAssertParams {
                    session_id: "s1",
                    agent: None,
                    project_id: None,
                    command: "$DYNAMIC_CMD --flag",
                    shell: "/bin/bash",
                    cwd: proj.path(),
                },
                CancellationToken::new(),
            )
            .await
            .unwrap_err();
        assert!(matches!(
            opaque_err,
            ReplyFlowError::Denied(ref reason) if matches!(**reason, DenyReason::OpaqueShell { .. })
        ));

        // 3. Never-unasked commands still prompt in auto-mode instead of auto-approving.
        let mut events = broker.subscribe();
        let b_push = broker.clone();
        let cwd_buf = proj.path().to_path_buf();
        let push_task = tokio::spawn(async move {
            b_push
                .assert_shell(
                    &EvaluationLayers::default(),
                    ShellAssertParams {
                        session_id: "s1",
                        agent: None,
                        project_id: None,
                        command: "GIT_TRACE=1 git -C . push origin main",
                        shell: "/bin/bash",
                        cwd: &cwd_buf,
                    },
                    CancellationToken::new(),
                )
                .await
        });

        let push_req = recv_asked(&mut events).await;
        assert_eq!(
            push_req.metadata.get("never_unasked_category"),
            Some(&Value::String(String::from("publishing")))
        );
        broker.reply(ReplyInput::once(&push_req.id)).unwrap();
        push_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn close_aborts_all_pending_requests_and_crud_updates_saved_grants() {
        let dir = tempdir().unwrap();
        let store = SavedPermissionStore::open(dir.path().join("saved.json")).unwrap();
        let broker = PermissionBroker::new(store);
        let mut events = broker.subscribe();

        assert!(matches!(
            broker.reply(ReplyInput::once("missing-request-id")),
            Err(ReplyFlowError::NotFound { ref request_id }) if request_id == "missing-request-id"
        ));

        let grant = broker
            .add_saved(GrantScope::Global, "read", "*.md")
            .unwrap();
        let updated = broker
            .update_saved(&grant.id, GrantScope::project("p1"), "read", "docs/*.md")
            .unwrap();
        assert_eq!(updated.resource, "docs/*.md");
        broker.remove_saved(&grant.id).unwrap();
        assert!(broker.list_saved().is_empty());

        let b1 = broker.clone();
        let h1 = tokio::spawn(async move {
            b1.assert(
                &EvaluationLayers::default(),
                PermissionInvocation::new("s-close", "read", vec!["secret.txt".into()]),
                None,
                CancellationToken::new(),
            )
            .await
        });

        let req_id = recv_asked(&mut events).await.id;
        broker.close();
        assert!(broker.list_pending().is_empty());

        let err = h1.await.unwrap().unwrap_err();
        assert!(matches!(err, ReplyFlowError::Aborted { ref request_id } if request_id == &req_id));
    }
}
