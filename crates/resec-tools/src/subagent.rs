//! `OpenCode`-parity background `subagent` spawning, session continuation,
//! depth/concurrency enforcement, model validation, and completion formatting.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::error::{ErrorCode, ToolError};
use crate::tool_def::{schema_of, Tool, ToolContext, ToolFuture, ToolOutput};

/// Default maximum nesting depth for spawned subagent sessions.
pub const DEFAULT_SUBAGENT_DEPTH_LIMIT: usize = 1;
/// Fallback completion body emitted when a subagent produces no assistant text.
pub const NO_SUBAGENT_TEXT: &str = "Subagent completed without a text response.";

const STILL_RUNNING_HEADER: &str = "\n\nBackground work still running:\n";

const SUBAGENT_DESCRIPTION: &str = "\
Spawns an agent in a child session to work on the specified task.
Subagents always run in the background: the call returns immediately with a sessionID, and you receive a `<subagent>` message each time the child goes idle, including after later work.
Keep working on non-overlapping tasks, or briefly tell the user what you launched and end your response. Do not sleep, poll, or proactively check on the child's progress.
New child sessions start with fresh context, so include all relevant context and instructions when you don't pass a sessionID.
Pass the returned sessionID to continue that specific child conversation. A follow-up to a running child joins its current run.";

/// Parameters accepted by [`SubagentTool`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct SubagentParams {
    /// Specialized agent profile ID to use for this task.
    pub agent: String,
    /// Short 3-5 word label for the task displayed to the user.
    pub description: String,
    /// Task prompt delivered to the child session.
    pub prompt: String,
    /// Optional model override formatted as `"providerID/modelID"` or
    /// `"providerID/modelID#variant"`.
    #[serde(default)]
    pub model: Option<String>,
    /// Optional existing child session ID for follow-up prompts.
    #[serde(default, rename = "sessionID")]
    pub session_id: Option<String>,
}

/// Execution visibility / eligibility mode of an [`AgentProfile`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum AgentMode {
    /// Agent can run only as a subagent.
    Subagent,
    /// Top-level interactive primary agent (disallowed inside `subagent`).
    Primary,
    /// Agent can run both interactively and as a subagent.
    All,
}

/// Registered agent profile resolvable by [`SubagentManager`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentProfile {
    /// Unique agent identifier.
    pub id: String,
    /// Display name.
    pub name: String,
    /// Invocation eligibility mode.
    pub mode: AgentMode,
    /// Default model configured for this agent, if any.
    pub model: Option<String>,
}

/// Model modality kind used to reject non-chat models in `subagent`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ModelKind {
    /// Chat / reasoning language model valid for subagents.
    Chat,
    /// Image generation model (rejected by `subagent`).
    Image,
    /// Decision / routing model (rejected by `subagent`).
    Decision,
}

/// Registered model descriptor used when validating `SubagentParams::model`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelSpec {
    /// Provider identifier (`"anthropic"`, `"google"`, etc.).
    pub provider_id: String,
    /// Provider-scoped model identifier.
    pub model_id: String,
    /// Model modality.
    pub kind: ModelKind,
    /// Available reasoning/variant identifiers supported by this model.
    pub variants: Vec<String>,
}

/// Lifecycle state of a spawned subagent session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SubagentStatus {
    /// Child job is currently running.
    Running,
    /// Child finished its round of work cleanly.
    Completed,
    /// Child failed with an error.
    Error,
    /// Child was cancelled cooperatively.
    Cancelled,
}

impl SubagentStatus {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Error => "error",
            Self::Cancelled => "cancelled",
        }
    }
}

/// State tracked for a spawned child subagent session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubagentSession {
    /// Unique child session identifier.
    pub id: String,
    /// Direct parent session identifier.
    pub parent_id: Option<String>,
    /// Active agent profile ID.
    pub agent: String,
    /// Active effective model reference.
    pub model: Option<String>,
    /// Short task description / title.
    pub title: String,
    /// Current lifecycle status.
    pub status: SubagentStatus,
    /// Ordered prompts delivered to this child session.
    pub prompts: Vec<String>,
}

/// Outstanding background child/job item rendered inside completion notices.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum RunningBackgroundItem {
    /// Background shell command still executing.
    Shell {
        /// Background shell identifier.
        shell_id: String,
        /// Owning session identifier.
        session_id: String,
        /// Command string being executed.
        command: String,
    },
    /// Background image generation job still executing.
    Image {
        /// Image model identifier.
        model: String,
        /// Owning session identifier.
        session_id: String,
        /// Destination output path.
        path: String,
    },
    /// Nested background subagent still executing.
    Subagent {
        /// Agent display/profile name.
        agent: String,
        /// Child subagent session identifier.
        child_session_id: String,
        /// Task description.
        description: String,
    },
}

/// Discriminator passed to [`SubagentLaunchHook`] indicating whether a child
/// session was freshly created or continued with a follow-up prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SubagentLaunchKind {
    /// Brand-new child session was created.
    Spawn,
    /// Existing child session was resumed or joined with a follow-up prompt.
    Resume,
}

/// Callback invoked outside manager locks after a child session is launched or
/// resumed (`(session, delivered_prompt, launch_kind)`).
pub type SubagentLaunchHook = Arc<dyn Fn(&SubagentSession, &str, SubagentLaunchKind) + Send + Sync>;

struct ManagerInner {
    agents: HashMap<String, AgentProfile>,
    models: Vec<ModelSpec>,
    sessions: HashMap<String, SubagentSession>,
    max_depth: usize,
    max_concurrent: Option<usize>,
    next_seq: u64,
    on_launch: Option<SubagentLaunchHook>,
}

impl Default for ManagerInner {
    fn default() -> Self {
        Self {
            agents: HashMap::new(),
            models: Vec::new(),
            sessions: HashMap::new(),
            max_depth: DEFAULT_SUBAGENT_DEPTH_LIMIT,
            max_concurrent: None,
            next_seq: 1,
            on_launch: None,
        }
    }
}

/// Thread-safe coordinator managing agent profiles, model specs, session
/// depth/concurrency limits, and child subagent sessions.
#[derive(Clone, Default)]
pub struct SubagentManager {
    inner: Arc<Mutex<ManagerInner>>,
}

impl fmt::Debug for SubagentManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        f.debug_struct("SubagentManager")
            .field("agent_count", &guard.agents.len())
            .field("session_count", &guard.sessions.len())
            .field("max_depth", &guard.max_depth)
            .field("max_concurrent", &guard.max_concurrent)
            .finish()
    }
}

impl SubagentManager {
    /// Create an empty [`SubagentManager`] with `max_depth = 1`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Seed default `"general"` and `"explore"` subagent profiles.
    #[must_use]
    pub fn with_default_agents(self) -> Self {
        self.register_agent(AgentProfile {
            id: String::from("general"),
            name: String::from("general"),
            mode: AgentMode::Subagent,
            model: None,
        });
        self.register_agent(AgentProfile {
            id: String::from("explore"),
            name: String::from("explore"),
            mode: AgentMode::Subagent,
            model: None,
        });
        self
    }

    /// Set the maximum allowed subagent nesting depth (default `1`).
    #[must_use]
    pub fn with_max_depth(self, limit: usize) -> Self {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .max_depth = limit;
        self
    }

    /// Set an optional limit on simultaneous `Running` child sessions per parent.
    #[must_use]
    pub fn with_max_concurrent(self, limit: Option<usize>) -> Self {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .max_concurrent = limit;
        self
    }

    /// Attach a launch callback invoked after creating or resuming a child session.
    #[must_use]
    pub fn with_launch_hook(self, hook: SubagentLaunchHook) -> Self {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .on_launch = Some(hook);
        self
    }

    /// Register or replace an [`AgentProfile`].
    pub fn register_agent(&self, profile: AgentProfile) {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .agents
            .insert(profile.id.clone(), profile);
    }

    /// Register an available [`ModelSpec`] used for override validation.
    pub fn register_model(&self, spec: ModelSpec) {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .models
            .push(spec);
    }

    /// Register or update a [`SubagentSession`] record directly (e.g., parent session state).
    pub fn register_session(&self, session: SubagentSession) {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .sessions
            .insert(session.id.clone(), session);
    }

    /// Transition an existing child session's status (e.g., from `Running` to `Completed`).
    pub fn complete_session(&self, session_id: &str, status: SubagentStatus) -> bool {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(sess) = guard.sessions.get_mut(session_id) {
            sess.status = status;
            return true;
        }
        false
    }

    /// Retrieve a cloned snapshot of a [`SubagentSession`] by ID.
    #[must_use]
    pub fn get_session(&self, session_id: &str) -> Option<SubagentSession> {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .sessions
            .get(session_id)
            .cloned()
    }

    /// Return IDs of all active (`Running`) direct children of `parent_id`.
    #[must_use]
    pub fn active_children_of(&self, parent_id: &str) -> Vec<String> {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let mut ids: Vec<String> = guard
            .sessions
            .values()
            .filter(|s| {
                s.parent_id.as_deref() == Some(parent_id) && s.status == SubagentStatus::Running
            })
            .map(|s| s.id.clone())
            .collect();
        ids.sort();
        ids
    }
}

/// Format the immediate background acknowledgment message returned by [`SubagentTool`].
#[must_use]
pub fn background_result(session_id: &str) -> String {
    [
        format!(
            "The subagent is working in the background (sessionID: {session_id}). You will receive a <subagent> message when it goes idle, and again after each later round of work."
        ),
        String::from("DO NOT sleep, poll, proactively check on its progress, or duplicate this subagent's work."),
        String::from("Work on non-overlapping tasks, or briefly tell the user what you launched and end your response."),
        String::from("To send it follow-ups or change its instructions while it runs, call subagent again with this sessionID."),
    ]
    .join("\n")
}

/// Format a subagent completion body with any still-running background jobs.
#[must_use]
pub fn format_subagent_completion(
    body: &str,
    child_session_id: &str,
    background: &[RunningBackgroundItem],
) -> String {
    if background.is_empty() {
        return body.to_string();
    }
    let clean = |s: &str| s.split_whitespace().collect::<Vec<_>>().join(" ");
    let lines: Vec<String> = background
        .iter()
        .map(|item| match item {
            RunningBackgroundItem::Shell {
                shell_id,
                session_id,
                command,
            } => {
                let scope = if session_id == child_session_id {
                    String::new()
                } else {
                    format!(", in {session_id}")
                };
                format!("- shell ({shell_id}{scope}): {}", clean(command))
            }
            RunningBackgroundItem::Image {
                model,
                session_id,
                path,
            } => {
                let scope = if session_id == child_session_id {
                    String::new()
                } else {
                    format!(", in {session_id}")
                };
                format!("- image ({model}{scope}): {path}")
            }
            RunningBackgroundItem::Subagent {
                agent,
                child_session_id: nested_id,
                description,
            } => format!(
                "- subagent ({agent}, sessionID: {nested_id}): {}",
                clean(description)
            ),
        })
        .collect();
    format!("{body}{STILL_RUNNING_HEADER}{}", lines.join("\n"))
}

/// Render a full `<subagent ...>` completion notification envelope for delivery
/// to the parent session.
#[must_use]
pub fn format_subagent_envelope(
    child_session_id: &str,
    status: SubagentStatus,
    description: &str,
    body: &str,
    background: &[RunningBackgroundItem],
) -> String {
    let base_body = if body.is_empty() {
        NO_SUBAGENT_TEXT
    } else {
        body
    };
    let rendered = format_subagent_completion(base_body, child_session_id, background);
    let tag_state = if status == SubagentStatus::Completed && !background.is_empty() {
        SubagentStatus::Running
    } else {
        status
    };
    format!(
        "<subagent sessionID=\"{child_session_id}\" state=\"{}\" description=\"{description}\">\n{rendered}\n</subagent>",
        tag_state.as_str()
    )
}

/// Parse `"providerID/modelID"` or `"providerID/modelID#variant"`.
///
/// # Errors
///
/// Returns [`ToolError::invalid`] if `input` is malformed or has empty components.
pub fn parse_model_ref(input: &str) -> Result<(String, String, Option<String>), ToolError> {
    let bad = || {
        ToolError::invalid(format!(
            "Invalid model \"{input}\". Use \"providerID/modelID\" or \"providerID/modelID#variant\"."
        ))
    };
    let (base, variant) = match input.split_once('#') {
        Some((left, v)) => {
            if v.trim().is_empty() {
                return Err(bad());
            }
            (left, Some(v.to_string()))
        }
        None => (input, None),
    };
    let (provider, model) = base.split_once('/').ok_or_else(bad)?;
    if provider.trim().is_empty() || model.trim().is_empty() {
        return Err(bad());
    }
    Ok((provider.to_string(), model.to_string(), variant))
}

/// Background subagent spawning tool (`subagent`).
#[derive(Debug, Clone)]
pub struct SubagentTool {
    manager: SubagentManager,
}

impl Default for SubagentTool {
    fn default() -> Self {
        Self::new()
    }
}

impl SubagentTool {
    /// Create a [`SubagentTool`] seeded with default `"general"` and `"explore"` agents.
    #[must_use]
    pub fn new() -> Self {
        Self {
            manager: SubagentManager::new().with_default_agents(),
        }
    }

    /// Create a [`SubagentTool`] backed by an existing [`SubagentManager`].
    #[must_use]
    pub const fn with_manager(manager: SubagentManager) -> Self {
        Self { manager }
    }

    /// Access the underlying [`SubagentManager`].
    #[must_use]
    pub const fn manager(&self) -> &SubagentManager {
        &self.manager
    }
}

impl Tool for SubagentTool {
    fn id(&self) -> &'static str {
        "subagent"
    }

    fn description(&self) -> &'static str {
        SUBAGENT_DESCRIPTION
    }

    fn parameters_schema(&self) -> serde_json::Value {
        schema_of::<SubagentParams>()
    }

    fn run<'a>(&'a self, ctx: &'a ToolContext, args: serde_json::Value) -> ToolFuture<'a> {
        Box::pin(async move {
            ctx.cancel.check().map_err(ToolError::from)?;

            let mut params: SubagentParams = serde_json::from_value(args)
                .map_err(|err| ToolError::invalid(format!("Invalid subagent arguments: {err}")))?;
            // Empty strings behave as omitted optional fields (`OpenCode` execute.before hook).
            if params.model.as_deref() == Some("") {
                params.model = None;
            }
            if params.session_id.as_deref() == Some("") {
                params.session_id = None;
            }
            if params.description.trim().is_empty() || params.prompt.trim().is_empty() {
                return Err(ToolError::invalid(
                    "subagent description and prompt must not be empty",
                ));
            }

            let parent_id = ctx
                .metadata
                .get("sessionID")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .unwrap_or("root");

            let (child_session, delivered_prompt, launch_kind, launch_hook) =
                spawn_or_resume_child(&self.manager, parent_id, &params)?;

            if let Some(hook) = launch_hook {
                hook(&child_session, &delivered_prompt, launch_kind);
            }

            let output_text = background_result(&child_session.id);
            let output = ToolOutput::text(output_text.clone()).with_details(serde_json::json!({
                "sessionID": child_session.id,
                "status": "running",
                "output": output_text,
            }));

            if let Some(on_update) = &ctx.on_update {
                on_update(output.clone());
            }

            Ok(output)
        })
    }
}

fn spawn_or_resume_child(
    manager: &SubagentManager,
    parent_id: &str,
    params: &SubagentParams,
) -> Result<
    (
        SubagentSession,
        String,
        SubagentLaunchKind,
        Option<SubagentLaunchHook>,
    ),
    ToolError,
> {
    let mut guard = manager.inner.lock().unwrap_or_else(PoisonError::into_inner);

    let depth = compute_ancestor_depth(&guard.sessions, parent_id);
    if depth >= guard.max_depth {
        return Err(ToolError::new(
            ErrorCode::OverLimit,
            format!(
                "Subagent depth limit reached ({}). Increase \"experimental.subagent_depth\" to allow nested subagents.",
                guard.max_depth
            ),
        ));
    }

    let agent = guard
        .agents
        .get(&params.agent)
        .cloned()
        .ok_or_else(|| ToolError::not_found(format!("Unknown agent: {}", params.agent)))?;
    if agent.mode == AgentMode::Primary {
        return Err(ToolError::invalid(format!(
            "Agent {} cannot run as a subagent",
            params.agent
        )));
    }

    let (session, delivered, kind) = if let Some(sid) = params.session_id.as_deref() {
        let existing_meta = guard
            .sessions
            .get(sid)
            .ok_or_else(|| ToolError::not_found(format!("Subagent session not found: {sid}")))?;
        if existing_meta.parent_id.as_deref() != Some(parent_id) {
            return Err(ToolError::no_permission(format!(
                "Session {} is not a child of the current session",
                existing_meta.id
            )));
        }
        let needs_slot = existing_meta.status != SubagentStatus::Running;
        if needs_slot {
            check_concurrency_limit(&guard.sessions, parent_id, guard.max_concurrent)?;
        }
        let override_model = validate_optional_model(&guard.models, params.model.as_deref())?;

        let Some(existing) = guard.sessions.get_mut(sid) else {
            return Err(ToolError::not_found(format!(
                "Subagent session not found: {sid}"
            )));
        };
        let switched = existing.agent != agent.id;
        existing.agent.clone_from(&agent.id);
        if let Some(m) = override_model.or_else(|| switched.then(|| agent.model.clone()).flatten())
        {
            existing.model = Some(m);
        }
        existing.status = SubagentStatus::Running;
        existing.prompts.push(params.prompt.clone());
        (
            existing.clone(),
            params.prompt.clone(),
            SubagentLaunchKind::Resume,
        )
    } else {
        check_concurrency_limit(&guard.sessions, parent_id, guard.max_concurrent)?;
        let override_model = validate_optional_model(&guard.models, params.model.as_deref())?;
        let parent_model = guard.sessions.get(parent_id).and_then(|s| s.model.clone());
        let child_id = allocate_child_id(&mut guard);
        let effective_model = override_model.or(agent.model).or(parent_model);
        let full_prompt = format!(
            "You are a subagent spawned by another session.\n{}",
            params.prompt
        );
        let session = SubagentSession {
            id: child_id.clone(),
            parent_id: Some(parent_id.to_string()),
            agent: agent.id,
            model: effective_model,
            title: params.description.clone(),
            status: SubagentStatus::Running,
            prompts: vec![full_prompt.clone()],
        };
        guard.sessions.insert(child_id, session.clone());
        (session, full_prompt, SubagentLaunchKind::Spawn)
    };

    let hook = guard.on_launch.clone();
    Ok((session, delivered, kind, hook))
}

fn check_concurrency_limit(
    sessions: &HashMap<String, SubagentSession>,
    parent_id: &str,
    max_concurrent: Option<usize>,
) -> Result<(), ToolError> {
    if let Some(limit) = max_concurrent {
        let active_count = sessions
            .values()
            .filter(|s| {
                s.parent_id.as_deref() == Some(parent_id) && s.status == SubagentStatus::Running
            })
            .count();
        if active_count >= limit {
            return Err(ToolError::new(
                ErrorCode::OverLimit,
                format!("Subagent concurrency limit reached ({limit})"),
            ));
        }
    }
    Ok(())
}

fn allocate_child_id(guard: &mut ManagerInner) -> String {
    loop {
        let seq = guard.next_seq;
        guard.next_seq = seq.saturating_add(1);
        let candidate = format!("ses_sub_{seq:06}");
        if !guard.sessions.contains_key(&candidate) {
            return candidate;
        }
    }
}

fn validate_optional_model(
    models: &[ModelSpec],
    raw_model: Option<&str>,
) -> Result<Option<String>, ToolError> {
    match raw_model {
        Some(raw) => validate_model_override(models, raw).map(Some),
        None => Ok(None),
    }
}

fn compute_ancestor_depth(sessions: &HashMap<String, SubagentSession>, start_id: &str) -> usize {
    let mut depth = 0usize;
    let mut visited = HashSet::new();
    let mut current_id = start_id.to_string();

    while visited.insert(current_id.clone()) {
        let Some(sess) = sessions.get(&current_id) else {
            break;
        };
        let Some(pid) = &sess.parent_id else {
            break;
        };
        depth += 1;
        current_id.clone_from(pid);
    }
    depth
}

fn validate_model_override(models: &[ModelSpec], raw: &str) -> Result<String, ToolError> {
    let (provider_id, model_id, variant) = parse_model_ref(raw)?;
    let chat_match = models.iter().find(|m| {
        m.provider_id == provider_id && m.model_id == model_id && m.kind == ModelKind::Chat
    });

    let Some(model) = chat_match else {
        if let Some(other) = models
            .iter()
            .find(|m| m.provider_id == provider_id && m.model_id == model_id)
        {
            let kind_label = match other.kind {
                ModelKind::Image => "an image",
                ModelKind::Decision => "a decision",
                ModelKind::Chat => "a chat",
            };
            return Err(ToolError::invalid(format!(
                "Model \"{provider_id}/{model_id}\" is {kind_label} model; subagents need a chat model. Use the models tool to find one."
            )));
        }
        return Err(ToolError::not_found(format!(
            "Model \"{provider_id}/{model_id}\" is not available. Use the models tool to see what is available."
        )));
    };

    if let Some(var) = &variant {
        if !model.variants.iter().any(|v| v == var) {
            let msg = if model.variants.is_empty() {
                format!("Model \"{provider_id}/{model_id}\" has no variants. Omit the variant.")
            } else {
                format!(
                    "Variant \"{var}\" is not available for \"{provider_id}/{model_id}\". Available: {}.",
                    model.variants.join(", ")
                )
            };
            return Err(ToolError::invalid(msg));
        }
    }

    Ok(raw.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn configured_tool() -> SubagentTool {
        let manager = SubagentManager::new()
            .with_default_agents()
            .with_max_depth(1)
            .with_max_concurrent(Some(2));
        manager.register_agent(AgentProfile {
            id: "build".into(),
            name: "Build".into(),
            mode: AgentMode::Primary,
            model: None,
        });
        manager.register_model(ModelSpec {
            provider_id: "google".into(),
            model_id: "gemini-2.5-pro".into(),
            kind: ModelKind::Chat,
            variants: vec!["high".into()],
        });
        manager.register_model(ModelSpec {
            provider_id: "openai".into(),
            model_id: "gpt-image-1".into(),
            kind: ModelKind::Image,
            variants: Vec::new(),
        });
        manager.register_session(SubagentSession {
            id: "parent-1".into(),
            parent_id: None,
            agent: "build".into(),
            model: Some("anthropic/claude-sonnet".into()),
            title: "Main".into(),
            status: SubagentStatus::Running,
            prompts: Vec::new(),
        });
        SubagentTool::with_manager(manager)
    }

    fn ctx_for(session_id: &str) -> ToolContext {
        ToolContext {
            cwd: std::path::PathBuf::from("."),
            cancel: resec_sandbox::CancelToken::new(),
            on_update: None,
            metadata: serde_json::json!({ "sessionID": session_id }),
        }
    }

    #[tokio::test]
    async fn spawns_resumes_and_enforces_parent_concurrency_and_depth_limits() {
        let tool = configured_tool();
        let parent_ctx = ctx_for("parent-1");

        // Spawn first child (inherits parent model when omitted, normalizes empty strings)
        let first = tool
            .run(
                &parent_ctx,
                serde_json::json!({
                    "agent": "general",
                    "description": "Audit auth routes",
                    "prompt": "Check JWT middleware",
                    "model": "",
                    "sessionID": ""
                }),
            )
            .await
            .unwrap();
        let child1_id = first.details.as_ref().unwrap()["sessionID"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(first.details.as_ref().unwrap()["status"], "running");
        assert!(first
            .first_text()
            .unwrap()
            .contains(&format!("sessionID: {child1_id}")));
        let s1 = tool.manager().get_session(&child1_id).unwrap();
        assert_eq!(s1.model.as_deref(), Some("anthropic/claude-sonnet"));
        assert!(s1.prompts[0].starts_with("You are a subagent spawned by another session.\n"));

        // Resume same child switches agent & appends raw follow-up without preamble
        tool.run(
            &parent_ctx,
            serde_json::json!({
                "agent": "explore",
                "description": "Continue audit",
                "prompt": "Also inspect CSRF",
                "sessionID": child1_id,
                "model": "google/gemini-2.5-pro#high"
            }),
        )
        .await
        .unwrap();
        let s1_after = tool.manager().get_session(&child1_id).unwrap();
        assert_eq!(s1_after.agent, "explore");
        assert_eq!(
            s1_after.model.as_deref(),
            Some("google/gemini-2.5-pro#high")
        );
        assert_eq!(s1_after.prompts[1], "Also inspect CSRF");

        // Wrong-parent continuation rejected
        let wrong_ctx = ctx_for("other-parent");
        let wrong_err = tool
            .run(
                &wrong_ctx,
                serde_json::json!({
                    "agent": "general",
                    "description": "Hijack",
                    "prompt": "Hi",
                    "sessionID": child1_id
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(wrong_err.code, ErrorCode::NoPermission);

        // Nested call from child-1 hits depth limit (max_depth = 1)
        let nested_ctx = ctx_for(&child1_id);
        let depth_err = tool
            .run(
                &nested_ctx,
                serde_json::json!({
                    "agent": "general",
                    "description": "Nested spawn",
                    "prompt": "Subtask"
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(depth_err.code, ErrorCode::OverLimit);
        assert!(depth_err.message.contains("depth limit reached"));

        // Second child allowed; third blocked by max_concurrent = 2
        tool.run(
            &parent_ctx,
            serde_json::json!({
                "agent": "general",
                "description": "Second child",
                "prompt": "Task 2"
            }),
        )
        .await
        .unwrap();
        let conc_err = tool
            .run(
                &parent_ctx,
                serde_json::json!({
                    "agent": "general",
                    "description": "Third child",
                    "prompt": "Task 3"
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(conc_err.code, ErrorCode::OverLimit);
    }

    #[tokio::test]
    async fn validates_agents_models_completion_envelopes_and_cancellation() {
        let tool = configured_tool();
        let ctx = ctx_for("parent-1");

        // Primary agent disallowed
        let primary_err = tool
            .run(
                &ctx,
                serde_json::json!({
                    "agent": "build",
                    "description": "Bad agent",
                    "prompt": "Run"
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(primary_err.code, ErrorCode::BadInput);

        // Unknown agent
        let unknown_err = tool
            .run(
                &ctx,
                serde_json::json!({
                    "agent": "ghost",
                    "description": "Missing agent",
                    "prompt": "Run"
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(unknown_err.code, ErrorCode::NotFound);

        // Image model rejected; invalid variant rejected
        let img_err = tool
            .run(
                &ctx,
                serde_json::json!({
                    "agent": "general",
                    "description": "Img model",
                    "prompt": "Run",
                    "model": "openai/gpt-image-1"
                }),
            )
            .await
            .unwrap_err();
        assert!(img_err.message.contains("an image model"));

        let var_err = tool
            .run(
                &ctx,
                serde_json::json!({
                    "agent": "general",
                    "description": "Bad var",
                    "prompt": "Run",
                    "model": "google/gemini-2.5-pro#low"
                }),
            )
            .await
            .unwrap_err();
        assert!(var_err.message.contains("Variant \"low\""));

        // Completion envelope formats still-running background items and switches state to running
        let env = format_subagent_envelope(
            "ses_sub_1",
            SubagentStatus::Completed,
            "Audit",
            "",
            &[RunningBackgroundItem::Shell {
                shell_id: "sh_1".into(),
                session_id: "ses_sub_1".into(),
                command: "cargo   test\n  --all".into(),
            }],
        );
        assert!(env.contains(
            "<subagent sessionID=\"ses_sub_1\" state=\"running\" description=\"Audit\">"
        ));
        assert!(env.contains(NO_SUBAGENT_TEXT));
        assert!(env.contains("- shell (sh_1): cargo test --all"));

        // Cancellation honored upfront
        ctx.cancel.cancel();
        let cancel_err = tool
            .run(
                &ctx,
                serde_json::json!({
                    "agent": "general",
                    "description": "Cancelled",
                    "prompt": "Stop"
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(cancel_err.code, ErrorCode::Cancelled);
    }

    #[tokio::test]
    async fn enforces_concurrency_when_resuming_completed_child_and_emits_launch_kinds() {
        let events = Arc::new(Mutex::new(Vec::<(String, SubagentLaunchKind)>::new()));
        let events_cb = Arc::clone(&events);

        let manager = SubagentManager::new()
            .with_default_agents()
            .with_max_concurrent(Some(1))
            .with_launch_hook(Arc::new(move |sess, _, kind| {
                events_cb.lock().unwrap().push((sess.id.clone(), kind));
            }));
        manager.register_agent(AgentProfile {
            id: "reviewer".into(),
            name: "Reviewer".into(),
            mode: AgentMode::All,
            model: Some("anthropic/claude-opus".into()),
        });
        // Pre-register a colliding ID to verify allocate_child_id skips existing keys.
        manager.register_session(SubagentSession {
            id: "ses_sub_000001".into(),
            parent_id: None,
            agent: "general".into(),
            model: None,
            title: "Preexisting".into(),
            status: SubagentStatus::Completed,
            prompts: Vec::new(),
        });

        let tool = SubagentTool::with_manager(manager.clone());
        let ctx = ctx_for("p-conc");

        // Spawn child A -> gets ses_sub_000002 (skipping colliding 000001)
        let first = tool
            .run(
                &ctx,
                serde_json::json!({
                    "agent": "reviewer",
                    "description": "Task A",
                    "prompt": "Go A"
                }),
            )
            .await
            .unwrap();
        let child_a = first.details.as_ref().unwrap()["sessionID"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(child_a, "ses_sub_000002");

        // Resuming an already-Running child is permitted without consuming another slot.
        tool.run(
            &ctx,
            serde_json::json!({
                "agent": "reviewer",
                "description": "Followup",
                "prompt": "Join A",
                "sessionID": child_a
            }),
        )
        .await
        .unwrap();

        // Mark child A Completed, then spawn child B (filling max_concurrent = 1).
        assert!(manager.complete_session(&child_a, SubagentStatus::Completed));
        tool.run(
            &ctx,
            serde_json::json!({
                "agent": "general",
                "description": "Task B",
                "prompt": "Go B"
            }),
        )
        .await
        .unwrap();

        // Resuming Completed child A while child B is Running must be rejected by concurrency limit.
        let resume_err = tool
            .run(
                &ctx,
                serde_json::json!({
                    "agent": "reviewer",
                    "description": "Resume A",
                    "prompt": "Restart A",
                    "sessionID": child_a
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(resume_err.code, ErrorCode::OverLimit);

        // Verify LaunchKind enum sequence and Image/Subagent completion formatting.
        let recorded = events.lock().unwrap().clone();
        assert_eq!(recorded[0].1, SubagentLaunchKind::Spawn);
        assert_eq!(recorded[1].1, SubagentLaunchKind::Resume);
        assert_eq!(recorded[2].1, SubagentLaunchKind::Spawn);

        let mixed_bg = format_subagent_completion(
            "Done",
            "child-1",
            &[
                RunningBackgroundItem::Image {
                    model: "gpt-image-1".into(),
                    session_id: "other-s".into(),
                    path: "out.png".into(),
                },
                RunningBackgroundItem::Subagent {
                    agent: "explore".into(),
                    child_session_id: "nested-1".into(),
                    description: "Scan  tree".into(),
                },
            ],
        );
        assert!(mixed_bg.contains("- image (gpt-image-1, in other-s): out.png"));
        assert!(mixed_bg.contains("- subagent (explore, sessionID: nested-1): Scan tree"));
    }
}
