//! System-prompt and runtime context assembly (`static prefix` + `dynamic tail`).
//!
//! Coordinates configuration discovery, agent selection and permission gating,
//! project instruction loading (`AGENTS.md` / `CLAUDE.md` / configured globs /
//! session context entries), skill and MCP inventory filtering, per-session
//! environment tracking, and layered system-prompt construction with breakdown
//! inspection for both live sessions and `resec prompt`.

#![forbid(unsafe_code)]

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex};

use resec_config::{discover_and_load, ConfigLayerKind, DiscoveredConfig, DiscoveryOptions};
use resec_perm::PermissionEffect;
use resec_types::ai::PYTHON_TOOL_NAME;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::agents::{
    default_plan_dir, plan_enter_reminder, AgentInfo, AgentRegistry, DEFAULT_AGENT_ID,
};
use crate::instructions::{
    load_instructions, InstructionDocument, InstructionLoadOptions, InstructionOrigin,
    InstructionSnapshot, InstructionTracker,
};
use crate::mcp::{McpManager, McpServerConfig};
use crate::prompts::model_prompts::load_model_prompts;
use crate::prompts::{
    system_prompt_breakdown, BuildSystemPromptOptions, PromptSegment, SegmentKind,
    SystemPromptBreakdown,
};
use crate::resources::{load_resources, ContextFile, LoadedResources, ResourceLoaderOptions};
use crate::settings::SettingsManager;
use crate::skills::{diagnostics::ResourceDiagnostic, Skill};

use super::decision_api::{decision_api_configured, DECISION_API_SKILL_NAME};

/// In-memory store mapping session ids to caller-supplied environment variables.
///
/// Only variable **names** (never values) are exposed in assembled prompt text.
#[derive(Debug, Clone, Default)]
pub struct SessionEnvironmentStore {
    vars: Arc<StdMutex<HashMap<String, BTreeMap<String, String>>>>,
}

impl SessionEnvironmentStore {
    /// Creates an empty [`SessionEnvironmentStore`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns a cloned map of stored environment variables for `session_id`, if present.
    #[must_use]
    pub fn get(&self, session_id: &str) -> Option<BTreeMap<String, String>> {
        self.vars
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(session_id)
            .cloned()
    }

    /// Replaces the environment variable map bound to `session_id`.
    pub fn set(&self, session_id: impl Into<String>, vars: BTreeMap<String, String>) {
        self.vars
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(session_id.into(), vars);
    }

    /// Inserts or updates a single environment variable for `session_id`.
    pub fn set_var(
        &self,
        session_id: impl Into<String>,
        key: impl Into<String>,
        value: impl Into<String>,
    ) {
        self.vars
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(session_id.into())
            .or_default()
            .insert(key.into(), value.into());
    }

    /// Removes any environment map stored for `session_id`, returning `true` when one existed.
    pub fn clear(&self, session_id: &str) -> bool {
        self.vars
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(session_id)
            .is_some()
    }
}

/// Generates tool-specific prompt guidance bullets matching the active tool subset.
#[must_use]
pub fn tool_guidance_for_tools(tools: &[&str]) -> Vec<String> {
    let mut lines = Vec::new();
    if tools.iter().any(|&tool| tool == "shell" || tool == "bash") {
        lines.push(
            "Prefer specialized file and search tools over shell commands when available; avoid chaining unrelated commands with visual divider echoes."
                .to_string(),
        );
    }
    if tools.contains(&"write") {
        lines.push(
            "Use `write` only to create new files or replace complete file contents; prefer `edit` for targeted edits to existing files."
                .to_string(),
        );
    }
    if tools.contains(&"edit") {
        lines.push(
            "Use `edit` for targeted replacements with distinct `oldString` and `newString` (include surrounding context for uniqueness or set `replaceAll` for every match)."
                .to_string(),
        );
    }
    lines
}

/// Role and RLM execution flags controlling dynamic role instructions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRoleConfig {
    /// Explicit agent id override (`None` selects the configured default primary agent).
    pub agent_id: Option<String>,
    /// Depth inside the recursive RLM call tree (`0` for root sessions).
    pub rlm_depth: u32,
    /// Optional human-readable parent label injected when `rlm_depth > 0`.
    pub parent_agent: Option<String>,
    /// Whether child agent recursion (`rlm.spawn`) is permitted.
    pub allow_recursion: bool,
    /// `true` when running without a background daemon (disables heartbeats and async bash wakes).
    pub daemonless: bool,
    /// `true` when this runtime provides `rlm.spawn`.
    pub can_spawn: bool,
}

impl Default for SessionRoleConfig {
    fn default() -> Self {
        Self {
            agent_id: None,
            rlm_depth: 0,
            parent_agent: None,
            allow_recursion: true,
            daemonless: false,
            can_spawn: false,
        }
    }
}

/// Full input specification for [`assemble_session_context`].
#[derive(Debug, Clone)]
pub struct SessionContextRequest {
    /// Active working directory for project discovery.
    pub cwd: PathBuf,
    /// Agent configuration root (`agent_dir`).
    pub agent_dir: PathBuf,
    /// Optional home directory override (`None` inherits process environment when global config is enabled).
    pub home_dir: Option<PathBuf>,
    /// Optional session identifier used to look up stored entries in [`SessionEnvironmentStore`].
    pub session_id: Option<String>,
    /// Optional model selector (`provider/model[#variant]`) for per-model prompt additions.
    pub model_selector: Option<String>,
    /// Whether the active model accepts image inputs, if known.
    pub vision_capable: Option<bool>,
    /// Optional persisted `JSONL` conversation log path shown in the environment segment.
    pub messages_path: Option<PathBuf>,
    /// Optional static prefix override (takes precedence over resource/agent prompts).
    pub custom_system_prompt: Option<String>,
    /// Additional text appended to the dynamic tail.
    pub append_system_prompt: Vec<String>,
    /// Extra guideline bullets included under `# Additional Guidance`.
    pub prompt_guidelines: Vec<String>,
    /// Candidate tool identifiers (`None` defaults to `[PYTHON_TOOL_NAME]`); gated by agent rules.
    pub selected_tools: Option<Vec<String>>,
    /// Session agent/role parameters.
    pub role: SessionRoleConfig,
    /// Request-local environment variables overlaid onto [`SessionEnvironmentStore`].
    pub env_vars: BTreeMap<String, String>,
    /// Whether to include system/global config and global instructions (`false` for isolated tests).
    pub include_global_config: bool,
    /// Whether HTTP(S) URLs listed in `instructions[]` may be fetched.
    pub allow_remote_instructions: bool,
    /// In-memory session-scoped instruction entries `(key, value)`.
    pub session_instructions: Vec<(String, String)>,
}

impl SessionContextRequest {
    /// Creates a request anchored at `cwd` and `agent_dir` with global config enabled and remote
    /// instruction URL fetching disabled by default.
    #[must_use]
    pub fn new(cwd: impl Into<PathBuf>, agent_dir: impl Into<PathBuf>) -> Self {
        Self {
            cwd: cwd.into(),
            agent_dir: agent_dir.into(),
            home_dir: None,
            session_id: None,
            model_selector: None,
            vision_capable: None,
            messages_path: None,
            custom_system_prompt: None,
            append_system_prompt: Vec::new(),
            prompt_guidelines: Vec::new(),
            selected_tools: None,
            role: SessionRoleConfig::default(),
            env_vars: BTreeMap::new(),
            include_global_config: true,
            allow_remote_instructions: false,
            session_instructions: Vec::new(),
        }
    }
}

/// Errors returned while resolving or assembling session context.
#[derive(Debug, Error)]
pub enum ContextError {
    /// Requested agent identifier does not exist in [`AgentRegistry`].
    #[error("agent `{agent_id}` not found")]
    AgentNotFound {
        /// Requested agent id.
        agent_id: String,
    },
    /// Configuration discovery or schema validation failure.
    #[error("session context config error: {reason}")]
    Config {
        /// Underlying configuration error detail.
        reason: String,
    },
    /// Resource loader (`load_resources`) failure.
    #[error("session context resources error: {reason}")]
    Resources {
        /// Underlying resource error detail.
        reason: String,
    },
    /// Tokio runtime creation failure inside [`assemble_session_context_sync`].
    #[error("session context runtime error: {reason}")]
    Runtime {
        /// Runtime construction error detail.
        reason: String,
    },
}

/// Effective context assembled for a session or `resec prompt` inspection.
#[derive(Debug, Clone)]
pub struct AssembledSessionContext {
    /// Resolved active agent configuration and permissions.
    pub agent: AgentInfo,
    /// Static/dynamic system-prompt breakdown and assembled text.
    pub breakdown: SystemPromptBreakdown,
    /// Deduplicated active instruction documents in ascending precedence order.
    pub instructions: InstructionSnapshot,
    /// Permission-filtered skills visible to the model.
    pub skills: Vec<Skill>,
    /// Tool identifiers allowed after agent permission filtering.
    pub allowed_tools: Vec<String>,
    /// Enabled generic MCP server names allowed for this agent.
    pub generic_mcp_servers: Vec<String>,
    /// Merged session environment variables (held in memory; values never printed into prompt).
    pub session_env: BTreeMap<String, String>,
    /// Non-fatal discovery, model-prompt, instruction, and skill diagnostics.
    pub warnings: Vec<String>,
}

impl AssembledSessionContext {
    /// Returns the assembled effective system prompt text.
    #[must_use]
    pub fn system_prompt(&self) -> &str {
        &self.breakdown.assembled
    }

    /// Formats a human-readable layer breakdown followed by the assembled prompt text.
    #[must_use]
    pub fn format_layer_breakdown_text(&self) -> String {
        let mut out = String::new();
        out.push_str("# resec system prompt breakdown\n");
        let _ = writeln!(out, "agent: {} ({})", self.agent.id, self.agent.name);
        out.push('\n');
        out.push_str("cached prefix (static layers, byte-stable across sessions):\n");
        for segment in &self.breakdown.segments {
            if segment.kind == SegmentKind::Static {
                push_segment_line(&mut out, segment);
            }
        }
        out.push_str("dynamic tail (session-specific, appended after the cached prefix):\n");
        for segment in &self.breakdown.segments {
            if segment.kind == SegmentKind::Dynamic {
                push_segment_line(&mut out, segment);
            }
        }
        out.push('\n');
        let _ = writeln!(
            out,
            "cached prefix: {} of {} total chars; dynamic tail follows",
            self.breakdown.cached_prefix_len,
            self.breakdown.assembled.len()
        );
        out.push('\n');
        out.push_str(&self.breakdown.assembled);
        out
    }

    /// Serializes segments, cache boundary, agent metadata, and assembled prompt as JSON.
    #[must_use]
    pub fn to_breakdown_json(&self) -> Value {
        let segments: Vec<Value> = self
            .breakdown
            .segments
            .iter()
            .map(|segment| {
                json!({
                    "name": segment.name,
                    "kind": match segment.kind {
                        SegmentKind::Static => "static",
                        SegmentKind::Dynamic => "dynamic",
                    },
                    "source": segment.source,
                    "chars": segment.text.chars().count(),
                })
            })
            .collect();
        json!({
            "agent": {
                "id": self.agent.id,
                "name": self.agent.name,
            },
            "segments": segments,
            "cachedPrefixLen": self.breakdown.cached_prefix_len,
            "totalChars": self.breakdown.assembled.len(),
            "allowedTools": self.allowed_tools,
            "warnings": self.warnings,
            "prompt": self.breakdown.assembled,
        })
    }
}

/// Discovers configuration, agents, instructions, skills, MCP gating, and builds a layered
/// system prompt (`static prefix` + `dynamic tail`).
///
/// # Errors
///
/// Returns [`ContextError::Config`] if configuration discovery or agent loading fails,
/// [`ContextError::AgentNotFound`] when an explicit `req.role.agent_id` is unknown, or
/// [`ContextError::Resources`] if session resource resolution fails.
pub async fn assemble_session_context(
    req: &SessionContextRequest,
    env_store: Option<&SessionEnvironmentStore>,
) -> Result<AssembledSessionContext, ContextError> {
    let mut warnings = Vec::new();
    let (disc_opts, effective_home) = build_discovery_options(req);
    let discovered = discover_context_config(req, &disc_opts, &mut warnings)?;
    for warning in &discovered.warnings {
        warnings.push(format!("{}: {}", warning.path, warning.message));
    }

    let registry =
        AgentRegistry::from_discovered(&discovered, effective_home.as_deref()).map_err(|err| {
            ContextError::Config {
                reason: err.to_string(),
            }
        })?;
    let agent = resolve_agent(&registry, req.role.agent_id.as_deref())?;

    let model_prompts = load_model_prompts(req.model_selector.as_deref(), &req.agent_dir);
    warnings.extend(model_prompts.errors);

    let settings = SettingsManager::create(&req.cwd, &req.agent_dir);
    let user_servers = extract_mcp_servers(&settings);
    let mcp_agent_dir = req.agent_dir.clone();
    let (skill_overrides, mut generic_servers) = tokio::task::spawn_blocking(move || {
        let (skill_overrides, generic_servers, _manager) =
            McpManager::prompt_gating(user_servers, &mcp_agent_dir);
        (skill_overrides, generic_servers)
    })
    .await
    .map_err(|err| ContextError::Runtime {
        reason: err.to_string(),
    })?;
    if !agent.is_tool_allowed("mcp") {
        generic_servers.clear();
    }

    let mut resources = load_resources(ResourceLoaderOptions {
        extra_builtin_skill_overrides: skill_overrides,
        system_prompt: None,
        ..ResourceLoaderOptions::new(req.cwd.clone(), req.agent_dir.clone())
    })
    .map_err(|err| ContextError::Resources {
        reason: err.to_string(),
    })?;
    filter_skills(&agent, &settings, &mut resources.skills);
    for diagnostic in &resources.skill_diagnostics {
        if let ResourceDiagnostic::Error { message, .. } = diagnostic {
            warnings.push(message.clone());
        }
    }

    let instructions = load_and_merge_instructions(
        req,
        &discovered,
        effective_home.as_deref(),
        &resources.agents_files,
        &mut warnings,
    )
    .await;

    let allowed_tools = resolve_allowed_tools(&agent, req.selected_tools.as_deref());
    let session_env = merge_session_env(req, env_store);
    let guidelines = build_guidelines(req, &allowed_tools, &session_env);
    let append_prompt = build_append_prompt(req, &agent, effective_home.as_deref());
    let custom_prompt = pick_custom_prompt(req, &resources, &agent);

    let context_files = instructions.to_context_files();
    let messages_path = req
        .messages_path
        .as_ref()
        .map(|path| path.display().to_string());
    let selected_tool_refs: Vec<&str> = allowed_tools.iter().map(String::as_str).collect();

    let breakdown = system_prompt_breakdown(&BuildSystemPromptOptions {
        custom_prompt,
        model_prompt_extras: model_prompts.extras.as_deref(),
        vision_capable: req.vision_capable,
        selected_tools: Some(selected_tool_refs),
        prompt_guidelines: (!guidelines.is_empty()).then_some(guidelines),
        append_system_prompt: append_prompt,
        cwd: req.cwd.display().to_string(),
        messages_path,
        context_files,
        skills: resources.skills.clone(),
        allow_recursion: Some(req.role.allow_recursion),
        rlm_depth: Some(req.role.rlm_depth),
        rlm_parent_agent: req.role.parent_agent.as_deref(),
        daemonless: req.role.daemonless,
        can_spawn: req.role.can_spawn,
        generic_mcp_servers: generic_servers.clone(),
    });

    Ok(AssembledSessionContext {
        agent,
        breakdown,
        instructions,
        skills: resources.skills,
        allowed_tools,
        generic_mcp_servers: generic_servers,
        session_env,
        warnings,
    })
}

/// Synchronous wrapper around [`assemble_session_context`] for CLI and blocking call sites.
///
/// Async callers should await [`assemble_session_context`] directly.
///
/// # Errors
///
/// Returns [`ContextError::Runtime`] if creating a single-threaded Tokio runtime fails, or any
/// error from [`assemble_session_context`].
pub fn assemble_session_context_sync(
    req: &SessionContextRequest,
    env_store: Option<&SessionEnvironmentStore>,
) -> Result<AssembledSessionContext, ContextError> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|err| ContextError::Runtime {
            reason: err.to_string(),
        })?;
    runtime.block_on(assemble_session_context(req, env_store))
}

fn resolve_process_home_dir() -> Option<PathBuf> {
    ["HOME", "USERPROFILE"]
        .into_iter()
        .find_map(std::env::var_os)
        .filter(|val| !val.is_empty())
        .map(PathBuf::from)
}

fn build_discovery_options(req: &SessionContextRequest) -> (DiscoveryOptions, Option<PathBuf>) {
    let (mut disc_opts, effective_home) = if req.include_global_config && req.home_dir.is_none() {
        let opts = DiscoveryOptions::from_process_env(&req.cwd);
        let home = opts.home_dir.clone().or_else(resolve_process_home_dir);
        (opts, home)
    } else {
        let mut opts = DiscoveryOptions::new(&req.cwd);
        let home = req.home_dir.clone().or_else(resolve_process_home_dir);
        if let Some(ref home_dir) = home {
            opts = opts.with_home_dir(home_dir);
        }
        (opts, home)
    };
    disc_opts.include_system = req.include_global_config;
    disc_opts.include_global = req.include_global_config;
    (disc_opts, effective_home)
}

fn discover_context_config(
    req: &SessionContextRequest,
    disc_opts: &DiscoveryOptions,
    warnings: &mut Vec<String>,
) -> Result<DiscoveredConfig, ContextError> {
    match discover_and_load(disc_opts) {
        Ok(discovered) => Ok(discovered),
        Err(err) if req.include_global_config => {
            let mut project_only = disc_opts.clone();
            project_only.include_global = false;
            project_only.include_system = false;
            if let Ok(fallback) = discover_and_load(&project_only) {
                warnings.push(format!("ignored invalid global/system config: {err}"));
                return Ok(fallback);
            }
            Err(ContextError::Config {
                reason: err.to_string(),
            })
        }
        Err(err) => Err(ContextError::Config {
            reason: err.to_string(),
        }),
    }
}

fn resolve_agent(
    registry: &AgentRegistry,
    explicit_id: Option<&str>,
) -> Result<AgentInfo, ContextError> {
    if let Some(id) = explicit_id {
        return registry
            .get(id)
            .cloned()
            .ok_or_else(|| ContextError::AgentNotFound {
                agent_id: id.to_string(),
            });
    }
    Ok(registry
        .select_default()
        .cloned()
        .unwrap_or_else(|| AgentInfo::default_custom(DEFAULT_AGENT_ID)))
}

fn extract_mcp_servers(settings: &SettingsManager) -> HashMap<String, McpServerConfig> {
    settings
        .settings()
        .mcp_servers
        .clone()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(server, config)| {
            serde_json::from_value(config)
                .ok()
                .map(|parsed| (server, parsed))
        })
        .collect()
}

fn filter_skills(agent: &AgentInfo, settings: &SettingsManager, skills: &mut Vec<Skill>) {
    if !decision_api_configured(settings.settings()) {
        skills.retain(|skill| skill.name != DECISION_API_SKILL_NAME);
    }
    if !agent.is_tool_allowed("skill") {
        skills.clear();
        return;
    }
    let ruleset = agent.to_permission_ruleset();
    skills.retain(|skill| {
        ruleset.evaluate_single("skill", &skill.name).effect != PermissionEffect::Deny
    });
}

async fn load_and_merge_instructions(
    req: &SessionContextRequest,
    discovered: &DiscoveredConfig,
    effective_home: Option<&Path>,
    resource_agents_files: &[ContextFile],
    warnings: &mut Vec<String>,
) -> InstructionSnapshot {
    let mut inst_opts = InstructionLoadOptions::from_discovered(&req.cwd, discovered)
        .with_include_global(req.include_global_config)
        .with_allow_remote_urls(req.allow_remote_instructions);
    if discovered.roots.git_root.is_none() {
        if let Some(fallback_root) = infer_project_root_from_layers(discovered) {
            inst_opts = inst_opts.with_project_root(fallback_root);
        }
    }
    if let Some(home) = effective_home {
        inst_opts = inst_opts.with_home_dir(home);
    }

    let mut snapshot = load_instructions(&inst_opts).await;
    if !req.session_instructions.is_empty() {
        let mut tracker = InstructionTracker::new();
        for (key, value) in &req.session_instructions {
            if let Err(err) = tracker.put_session_entry(key, Value::String(value.clone())) {
                warnings.push(err.to_string());
            }
        }
        snapshot = tracker.with_session_entries(&snapshot);
    }

    let mut seen_keys: HashSet<String> = snapshot
        .documents
        .iter()
        .map(|doc| canonical_source_key(Path::new(&doc.source)))
        .collect();
    let mut merged_docs = snapshot.documents.clone();
    let mut added_extra = false;

    for file in resource_agents_files {
        let key = canonical_source_key(&file.path);
        if seen_keys.insert(key) {
            merged_docs.push(InstructionDocument {
                source: file.path.display().to_string(),
                origin: InstructionOrigin::ProjectAncestor,
                content: file.content.clone(),
                sha256: sha256_hex_string(file.content.as_bytes()),
            });
            added_extra = true;
        }
    }

    if added_extra {
        snapshot = InstructionSnapshot::from_documents(merged_docs, snapshot.warnings);
    }
    warnings.extend(snapshot.warnings.iter().cloned());
    snapshot
}

fn infer_project_root_from_layers(discovered: &DiscoveredConfig) -> Option<PathBuf> {
    discovered.layers.iter().find_map(|layer| {
        if layer.kind != ConfigLayerKind::Project {
            return None;
        }
        let dir = layer.path.as_deref()?.parent()?;
        let is_dot_config_dir = dir
            .file_name()
            .is_some_and(|name| name == ".resec" || name == ".opencode");
        if is_dot_config_dir {
            Some(dir.parent()?.to_path_buf())
        } else {
            Some(dir.to_path_buf())
        }
    })
}

fn canonical_source_key(path: &Path) -> String {
    let resolved = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let text = resolved.to_string_lossy();
    let stripped = if let Some(unc) = text.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else if let Some(rest) = text.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        text.into_owned()
    };
    let forward = stripped.replace('\\', "/");
    if cfg!(windows) {
        forward.to_ascii_lowercase()
    } else {
        forward
    }
}

fn sha256_hex_string(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn resolve_allowed_tools(agent: &AgentInfo, selected_tools: Option<&[String]>) -> Vec<String> {
    let candidates: Vec<String> = match selected_tools {
        Some(tools) => tools.to_vec(),
        None => vec![PYTHON_TOOL_NAME.to_string()],
    };
    candidates
        .into_iter()
        .filter(|tool| agent.is_tool_allowed(tool))
        .collect()
}

fn merge_session_env(
    req: &SessionContextRequest,
    env_store: Option<&SessionEnvironmentStore>,
) -> BTreeMap<String, String> {
    let mut merged = env_store
        .and_then(|store| {
            req.session_id
                .as_deref()
                .and_then(|session_id| store.get(session_id))
        })
        .unwrap_or_default();
    for (key, value) in &req.env_vars {
        merged.insert(key.clone(), value.clone());
    }
    merged
}

fn build_guidelines(
    req: &SessionContextRequest,
    allowed_tools: &[String],
    session_env: &BTreeMap<String, String>,
) -> Vec<String> {
    let tool_refs: Vec<&str> = allowed_tools.iter().map(String::as_str).collect();
    let mut guidelines = tool_guidance_for_tools(&tool_refs);
    guidelines.extend(req.prompt_guidelines.iter().cloned());
    if !session_env.is_empty() {
        let keys: Vec<&str> = session_env.keys().map(String::as_str).collect();
        guidelines.push(format!(
            "Session environment variables configured (values omitted): {}",
            keys.join(", ")
        ));
    }
    guidelines
}

fn build_append_prompt(
    req: &SessionContextRequest,
    agent: &AgentInfo,
    effective_home: Option<&Path>,
) -> Option<String> {
    let mut parts: Vec<String> = req
        .append_system_prompt
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if agent.id == "plan" {
        parts.push(plan_enter_reminder(&default_plan_dir(effective_home)));
    }
    (!parts.is_empty()).then(|| parts.join("\n\n"))
}

fn pick_custom_prompt(
    req: &SessionContextRequest,
    resources: &LoadedResources,
    agent: &AgentInfo,
) -> Option<String> {
    req.custom_system_prompt
        .clone()
        .filter(|s| !s.is_empty())
        .or_else(|| resources.system_prompt.clone().filter(|s| !s.is_empty()))
        .or_else(|| agent.system.clone().filter(|s| !s.is_empty()))
}

fn push_segment_line(out: &mut String, segment: &PromptSegment) {
    let _ = writeln!(
        out,
        "  {:<20} {:<38} {:>7} chars",
        segment.name,
        segment.source,
        segment.text.chars().count()
    );
}
