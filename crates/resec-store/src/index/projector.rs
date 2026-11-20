//! Projects authoritative `JSONL` session files into normalized [`ProjectedSession`] rows.

use std::fs;
use std::io;
use std::path::Path;
use std::time::UNIX_EPOCH;

use resec_types::ai::{AssistantContentBlock, Usage, UserContentBlock};
use resec_types::session::{AgentMessage, FileEntry, SessionStateStatus};

use super::IndexError;
use crate::jsonl::{parse_iso_to_millis, read_jsonl_tolerant, SessionTreeIndex};

/// Project identity derived deterministically from a session header's `cwd` and git context.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectedProject {
    /// Deterministic identifier hashed from `worktree`.
    pub id: String,
    /// Normalized workspace root path.
    pub worktree: String,
    /// Optional git remote URL.
    pub repo_url: Option<String>,
    /// Short human-readable project name (trailing path segment).
    pub name: String,
}

/// Denormalized searchable/usage row extracted from one message or summary entry.
#[derive(Debug, Clone, PartialEq)]
pub struct ProjectedMessage {
    /// Entry id within the `JSONL` tree.
    pub entry_id: String,
    /// Parent entry id, if any.
    pub parent_id: Option<String>,
    /// Normalized role (`user`, `assistant`, `tool_result`, `bash`, `custom`, `compaction`,
    /// `branch_summary`).
    pub role: String,
    /// Message timestamp in Unix milliseconds.
    pub timestamp_ms: u64,
    /// Active provider for this entry, if applicable.
    pub provider: Option<String>,
    /// Active model id for this entry, if applicable.
    pub model: Option<String>,
    /// Extracted human-readable text body indexed by `FTS5`.
    pub text_content: String,
    /// Space-delimited tool/custom type names referenced by this entry.
    pub tool_names: String,
    /// Number of tool calls issued by this entry (assistant rows only).
    pub tool_call_count: u64,
    /// Non-cached input tokens.
    pub input_tokens: u64,
    /// Output tokens.
    pub output_tokens: u64,
    /// Cache-read tokens.
    pub cache_read_tokens: u64,
    /// Cache-write tokens.
    pub cache_write_tokens: u64,
    /// Total tokens for this entry.
    pub total_tokens: u64,
    /// Cost in USD for this entry.
    pub cost_usd: f64,
}

impl ProjectedMessage {
    fn blank(entry_id: String, parent_id: Option<String>, role: &str, timestamp_ms: u64) -> Self {
        Self {
            entry_id,
            parent_id,
            role: role.to_string(),
            timestamp_ms,
            provider: None,
            model: None,
            text_content: String::new(),
            tool_names: String::new(),
            tool_call_count: 0,
            input_tokens: 0,
            output_tokens: 0,
            cache_read_tokens: 0,
            cache_write_tokens: 0,
            total_tokens: 0,
            cost_usd: 0.0,
        }
    }

    #[must_use]
    fn with_text(mut self, text_content: String, tool_names: String) -> Self {
        self.text_content = text_content;
        self.tool_names = tool_names;
        self
    }

    #[must_use]
    fn with_model(mut self, provider: Option<String>, model: Option<String>) -> Self {
        self.provider = provider;
        self.model = model;
        self
    }

    #[must_use]
    fn with_usage(mut self, usage: &Usage) -> Self {
        self.input_tokens = usage.input;
        self.output_tokens = usage.output;
        self.cache_read_tokens = usage.cache_read;
        self.cache_write_tokens = usage.cache_write;
        self.total_tokens = usage.total_tokens;
        self.cost_usd = usage.cost.total.as_f64();
        self
    }
}

/// Complete session projection derived solely from one `JSONL` session file.
#[derive(Debug, Clone, PartialEq)]
pub struct ProjectedSession {
    /// Normalized project descriptor.
    pub project: ProjectedProject,
    /// Session id from the `JSONL` header.
    pub id: String,
    /// Parent session id for forks/subagents.
    pub parent_session_id: Option<String>,
    /// Latest non-empty session title.
    pub title: Option<String>,
    /// Normalized working directory from header.
    pub cwd: String,
    /// Session lifecycle state (`active` by default).
    pub status: SessionStateStatus,
    /// Canonicalized source `JSONL` path on disk.
    pub source_path: String,
    /// File modification timestamp in Unix milliseconds.
    pub source_mtime_ms: u64,
    /// File byte size on disk.
    pub source_size_bytes: u64,
    /// Session creation timestamp in Unix milliseconds.
    pub created_at_ms: u64,
    /// Latest observed timestamp across header/entries in Unix milliseconds.
    pub updated_at_ms: u64,
    /// Total projected rows count.
    pub message_count: u64,
    /// Count of user/bash turns.
    pub user_message_count: u64,
    /// Count of assistant turns.
    pub assistant_message_count: u64,
    /// Count of assistant tool calls.
    pub tool_call_count: u64,
    /// Default active leaf id inferred from the `JSONL` tree.
    pub active_leaf_id: Option<String>,
    /// Most recent active provider.
    pub last_provider: Option<String>,
    /// Most recent active model id.
    pub last_model: Option<String>,
    /// Summed non-cached input tokens.
    pub input_tokens: u64,
    /// Summed output tokens.
    pub output_tokens: u64,
    /// Summed cache-read tokens.
    pub cache_read_tokens: u64,
    /// Summed cache-write tokens.
    pub cache_write_tokens: u64,
    /// Summed total tokens.
    pub total_tokens: u64,
    /// Summed dollar cost.
    pub total_cost_usd: f64,
    /// Projected message/summary rows.
    pub messages: Vec<ProjectedMessage>,
}

/// Canonicalizes `path` when possible so incremental sync can match stored source paths.
#[must_use]
pub(crate) fn canonical_source_path(path: &Path) -> String {
    let resolved = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    resolved.to_string_lossy().to_string()
}

/// Returns `(mtime_ms, size_bytes)` for `path`.
pub(crate) fn file_stamp(path: &Path) -> io::Result<(u64, u64)> {
    let meta = fs::metadata(path)?;
    let mtime_ms = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(0);
    Ok((mtime_ms, meta.len()))
}

/// Normalizes a working directory path string for deterministic project grouping.
#[must_use]
pub(crate) fn normalize_worktree(cwd: &str) -> String {
    let replaced = cwd.trim().replace('\\', "/");
    if replaced.is_empty() {
        return ".".to_string();
    }
    let trimmed = replaced.trim_end_matches('/');
    if trimmed.is_empty() {
        return "/".to_string();
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return format!("{trimmed}/");
    }
    trimmed.to_string()
}

/// Deterministic 64-bit `FNV-1a` project identifier so ids stay identical across rebuilds.
#[must_use]
pub(crate) fn derive_project_id(worktree: &str) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in worktree.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!("proj_{hash:016x}")
}

fn derive_project_name(worktree: &str) -> String {
    worktree
        .trim_end_matches('/')
        .rsplit('/')
        .find(|seg| !seg.is_empty() && !seg.ends_with(':'))
        .unwrap_or("default")
        .to_string()
}

const fn pick_ts(msg_ts: u64, entry_ts: u64) -> u64 {
    if msg_ts > 0 {
        msg_ts
    } else {
        entry_ts
    }
}

#[derive(Default)]
struct SessionCounts {
    message_count: u64,
    user_message_count: u64,
    assistant_message_count: u64,
    tool_call_count: u64,
    input_tokens: u64,
    output_tokens: u64,
    cache_read_tokens: u64,
    cache_write_tokens: u64,
    total_tokens: u64,
    total_cost_usd: f64,
}

struct Accumulator {
    created_at_ms: u64,
    updated_at_ms: u64,
    title: Option<String>,
    status: SessionStateStatus,
    repo_url: Option<String>,
    provider: Option<String>,
    model: Option<String>,
    counts: SessionCounts,
    messages: Vec<ProjectedMessage>,
}

impl Accumulator {
    fn visit(&mut self, idx: usize, entry: &FileEntry) {
        let entry_ts = parse_iso_to_millis(entry.timestamp()).unwrap_or(self.created_at_ms);
        self.updated_at_ms = self.updated_at_ms.max(entry_ts);
        let entry_id = entry
            .id()
            .map_or_else(|| format!("entry-{idx}"), str::to_string);
        let parent_id = entry.parent_id().map(str::to_string);

        let row = match entry {
            FileEntry::SessionInfo { payload, .. } => {
                self.title = payload
                    .name
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                None
            }
            FileEntry::SessionState { payload, .. } => {
                self.status = payload.state.status;
                None
            }
            FileEntry::GitState { payload, .. } => {
                if payload.git.repo_url.is_some() {
                    self.repo_url.clone_from(&payload.git.repo_url);
                }
                None
            }
            FileEntry::ModelChange { payload, .. } => {
                self.provider = Some(payload.provider.clone());
                self.model = Some(payload.model_id.clone());
                None
            }
            FileEntry::Message { message, .. } => {
                Some(self.project_message(message, entry_id, parent_id, entry_ts))
            }
            FileEntry::CustomMessage { payload, .. } => Some(
                ProjectedMessage::blank(entry_id, parent_id, "custom", entry_ts)
                    .with_text(payload.content.text(), payload.custom_type.clone()),
            ),
            FileEntry::Compaction { payload, .. } => Some(self.summary_row(
                ProjectedMessage::blank(entry_id, parent_id, "compaction", entry_ts),
                payload.summary.clone(),
                payload.usage.as_ref(),
            )),
            FileEntry::BranchSummary { payload, .. } => Some(self.summary_row(
                ProjectedMessage::blank(entry_id, parent_id, "branch_summary", entry_ts),
                payload.summary.clone(),
                payload.usage.as_ref(),
            )),
            FileEntry::Header { .. }
            | FileEntry::ThinkingLevelChange { .. }
            | FileEntry::ServiceTierChange { .. }
            | FileEntry::Custom { .. }
            | FileEntry::ChildUsageAttributed { .. }
            | FileEntry::Label { .. }
            | FileEntry::Unknown { .. } => None,
        };
        if let Some(row) = row {
            self.record(row);
        }
    }

    fn record(&mut self, row: ProjectedMessage) {
        self.updated_at_ms = self.updated_at_ms.max(row.timestamp_ms);
        let c = &mut self.counts;
        c.message_count += 1;
        c.tool_call_count = c.tool_call_count.saturating_add(row.tool_call_count);
        c.input_tokens = c.input_tokens.saturating_add(row.input_tokens);
        c.output_tokens = c.output_tokens.saturating_add(row.output_tokens);
        c.cache_read_tokens = c.cache_read_tokens.saturating_add(row.cache_read_tokens);
        c.cache_write_tokens = c.cache_write_tokens.saturating_add(row.cache_write_tokens);
        c.total_tokens = c.total_tokens.saturating_add(row.total_tokens);
        c.total_cost_usd += row.cost_usd;
        self.messages.push(row);
    }

    fn summary_row(
        &self,
        base: ProjectedMessage,
        summary: String,
        usage: Option<&Usage>,
    ) -> ProjectedMessage {
        let row = base
            .with_text(summary, String::new())
            .with_model(self.provider.clone(), self.model.clone());
        match usage {
            Some(u) => row.with_usage(u),
            None => row,
        }
    }

    fn project_message(
        &mut self,
        message: &AgentMessage,
        entry_id: String,
        parent_id: Option<String>,
        entry_ts: u64,
    ) -> ProjectedMessage {
        match message {
            AgentMessage::User(u) => {
                self.counts.user_message_count += 1;
                ProjectedMessage::blank(entry_id, parent_id, "user", pick_ts(u.timestamp, entry_ts))
                    .with_text(u.content.text(), String::new())
            }
            AgentMessage::Assistant(a) => {
                self.counts.assistant_message_count += 1;
                self.provider = Some(a.provider.clone());
                self.model = Some(a.model.clone());
                let mut texts = Vec::new();
                let mut tools = Vec::new();
                let mut tool_calls = 0u64;
                for block in &a.content {
                    match block {
                        AssistantContentBlock::Text(t) if !t.text.trim().is_empty() => {
                            texts.push(t.text.as_str());
                        }
                        AssistantContentBlock::ToolCall(tc) => {
                            tool_calls += 1;
                            if !tc.name.is_empty() {
                                tools.push(tc.name.as_str());
                            }
                        }
                        AssistantContentBlock::Text(_) | AssistantContentBlock::Thinking(_) => {}
                    }
                }
                let mut row = ProjectedMessage::blank(
                    entry_id,
                    parent_id,
                    "assistant",
                    pick_ts(a.timestamp, entry_ts),
                )
                .with_text(texts.join("\n"), tools.join(" "))
                .with_model(Some(a.provider.clone()), Some(a.model.clone()))
                .with_usage(&a.usage);
                row.tool_call_count = tool_calls;
                row
            }
            AgentMessage::ToolResult(tr) => {
                let text = tr
                    .content
                    .iter()
                    .filter_map(UserContentBlock::text)
                    .collect::<Vec<_>>()
                    .join(" ");
                ProjectedMessage::blank(
                    entry_id,
                    parent_id,
                    "tool_result",
                    pick_ts(tr.timestamp, entry_ts),
                )
                .with_text(text, tr.tool_name.clone())
            }
            AgentMessage::BashExecution(b) => {
                self.counts.user_message_count += 1;
                let text = [b.command.trim(), b.output.trim()]
                    .into_iter()
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
                    .join("\n");
                ProjectedMessage::blank(entry_id, parent_id, "bash", pick_ts(b.timestamp, entry_ts))
                    .with_text(text, "bash".to_string())
            }
            AgentMessage::Custom(c) => ProjectedMessage::blank(
                entry_id,
                parent_id,
                "custom",
                pick_ts(c.timestamp, entry_ts),
            )
            .with_text(c.content.text(), c.custom_type.clone()),
            AgentMessage::BranchSummary(bs) => ProjectedMessage::blank(
                entry_id,
                parent_id,
                "branch_summary",
                pick_ts(bs.timestamp, entry_ts),
            )
            .with_text(bs.summary.clone(), String::new()),
            AgentMessage::CompactionSummary(cs) => ProjectedMessage::blank(
                entry_id,
                parent_id,
                "compaction",
                pick_ts(cs.timestamp, entry_ts),
            )
            .with_text(cs.summary.clone(), String::new()),
        }
    }
}

/// Reads and projects one `JSONL` session file into a [`ProjectedSession`].
///
/// `read_jsonl_tolerant` already folds `child_usage_attributed` aggregates onto their target
/// assistant messages, so attribution entries are not summed separately (no double counting).
///
/// # Errors
///
/// Returns [`IndexError::Io`] on metadata failure or [`IndexError::Jsonl`] when the `JSONL`
/// stream lacks a valid session header.
pub fn project_session_file(path: &Path) -> Result<ProjectedSession, IndexError> {
    let (source_mtime_ms, source_size_bytes) = file_stamp(path)?;
    let source_path = canonical_source_path(path);

    let report = read_jsonl_tolerant(path)?;
    let header = report.header;
    let worktree = normalize_worktree(&header.cwd);
    let created_at_ms = parse_iso_to_millis(&header.timestamp).unwrap_or(source_mtime_ms);

    let mut acc = Accumulator {
        created_at_ms,
        updated_at_ms: created_at_ms,
        title: None,
        status: SessionStateStatus::Active,
        repo_url: header.git.as_ref().and_then(|g| g.repo_url.clone()),
        provider: None,
        model: None,
        counts: SessionCounts::default(),
        messages: Vec::new(),
    };
    for (idx, entry) in report.entries.iter().enumerate() {
        acc.visit(idx, entry);
    }
    let active_leaf_id = SessionTreeIndex::build(&report.entries).default_leaf(&report.entries);

    let project = ProjectedProject {
        id: derive_project_id(&worktree),
        name: derive_project_name(&worktree),
        worktree: worktree.clone(),
        repo_url: acc.repo_url,
    };
    let c = acc.counts;
    Ok(ProjectedSession {
        project,
        id: header.id,
        parent_session_id: header.parent_session,
        title: acc.title,
        cwd: worktree,
        status: acc.status,
        source_path,
        source_mtime_ms,
        source_size_bytes,
        created_at_ms,
        updated_at_ms: acc.updated_at_ms,
        message_count: c.message_count,
        user_message_count: c.user_message_count,
        assistant_message_count: c.assistant_message_count,
        tool_call_count: c.tool_call_count,
        active_leaf_id,
        last_provider: acc.provider,
        last_model: acc.model,
        input_tokens: c.input_tokens,
        output_tokens: c.output_tokens,
        cache_read_tokens: c.cache_read_tokens,
        cache_write_tokens: c.cache_write_tokens,
        total_tokens: c.total_tokens,
        total_cost_usd: c.total_cost_usd,
        messages: acc.messages,
    })
}
