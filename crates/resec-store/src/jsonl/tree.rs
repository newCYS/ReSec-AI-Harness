//! Cycle-safe tree index, labels, branch paths, and `/tree` navigation views.

use std::collections::{BTreeMap, HashMap, HashSet};

use resec_types::ai::AssistantContentBlock;
use resec_types::session::{AgentMessage, FileEntry};
use serde::Serialize;

use super::io::JsonlStoreError;

/// One node in a flattened `/tree` traversal view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TreeNodeView {
    /// Entry identifier.
    pub id: String,
    /// Immediate parent entry id (`None` for root entries).
    pub parent_id: Option<String>,
    /// Zero-based index inside the loaded entries slice.
    pub entry_index: usize,
    /// Zero-based depth in the tree (`0` for root entries).
    pub depth: usize,
    /// Wire entry tag (`"message"`, `"model_change"`, `"compaction"`, etc.).
    pub entry_kind: &'static str,
    /// ISO-8601 entry timestamp.
    pub timestamp: String,
    /// Effective label attached to this node, if any.
    pub label: Option<String>,
    /// Timestamp when the label was assigned.
    pub label_timestamp: Option<String>,
    /// `true` if this node lies on the path from root to the active leaf.
    pub is_on_active_branch: bool,
    /// `true` if this node has no non-label children.
    pub is_leaf: bool,
    /// Number of direct structural children.
    pub child_count: usize,
    /// Single-line summary snippet suitable for `/tree` pickers.
    pub summary_preview: String,
}

/// Snapshot of the session tree prepared for `/tree` navigation UIs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TreeNavigation {
    /// Current active leaf entry id.
    pub active_leaf_id: Option<String>,
    /// Ordered root entry ids.
    pub roots: Vec<String>,
    /// Depth-first flattened node views across all branches.
    pub nodes: Vec<TreeNodeView>,
    /// Active non-empty labels keyed by target entry id.
    pub labels: BTreeMap<String, String>,
}

/// In-memory index of the append-only session entry tree.
#[derive(Debug, Default, Clone)]
pub struct SessionTreeIndex {
    by_id: HashMap<String, usize>,
    children: HashMap<Option<String>, Vec<usize>>,
    labels: HashMap<String, Option<String>>,
    label_timestamps: HashMap<String, String>,
}

impl SessionTreeIndex {
    /// Builds a tree index from parsed post-header [`FileEntry`] items.
    #[must_use]
    pub fn build(entries: &[FileEntry]) -> Self {
        let mut by_id = HashMap::new();
        let mut labels = HashMap::new();
        let mut label_timestamps = HashMap::new();

        for (index, entry) in entries.iter().enumerate() {
            if matches!(entry, FileEntry::Header { .. }) {
                continue;
            }
            if let Some(id) = entry.id() {
                by_id.insert(id.to_string(), index);
            }
            if let FileEntry::Label { payload, .. } = entry {
                labels.insert(payload.target_id.clone(), payload.label.clone());
                let ts = entry.timestamp();
                if !ts.is_empty() {
                    label_timestamps.insert(payload.target_id.clone(), ts.to_string());
                }
            }
        }

        let mut children: HashMap<Option<String>, Vec<usize>> = HashMap::new();
        for (index, entry) in entries.iter().enumerate() {
            if matches!(entry, FileEntry::Header { .. } | FileEntry::Label { .. }) {
                continue;
            }
            let Some(_id) = entry.id() else {
                continue;
            };
            let parent = resolve_effective_parent(entries, &by_id, entry.parent_id());
            children.entry(parent).or_default().push(index);
        }

        Self {
            by_id,
            children,
            labels,
            label_timestamps,
        }
    }

    /// Resolves `entry_id` to its position in the loaded entries slice.
    #[must_use]
    pub fn index_of(&self, entry_id: &str) -> Option<usize> {
        self.by_id.get(entry_id).copied()
    }

    /// Returns `true` when `entry_id` exists anywhere in the index.
    #[must_use]
    pub fn contains_id(&self, entry_id: &str) -> bool {
        self.by_id.contains_key(entry_id)
    }

    /// Returns the last non-label entry id in file order, if any.
    #[must_use]
    pub fn default_leaf(&self, entries: &[FileEntry]) -> Option<String> {
        entries.iter().rev().find_map(|entry| {
            if matches!(entry, FileEntry::Header { .. } | FileEntry::Label { .. }) {
                None
            } else {
                entry.id().map(str::to_string)
            }
        })
    }

    /// Walks from root down to `leaf_id`, returning entry indices in root-to-leaf order.
    ///
    /// # Errors
    ///
    /// Returns [`JsonlStoreError::EntryNotFound`] when `leaf_id` does not exist, or
    /// [`JsonlStoreError::CycleDetected`] if parent links loop.
    pub fn path_to(
        &self,
        entries: &[FileEntry],
        leaf_id: &str,
    ) -> Result<Vec<usize>, JsonlStoreError> {
        let Some(&start_idx) = self.by_id.get(leaf_id) else {
            return Err(JsonlStoreError::EntryNotFound {
                id: leaf_id.to_string(),
            });
        };

        let mut path = Vec::new();
        let mut visited = HashSet::new();
        let mut current = Some(start_idx);

        while let Some(idx) = current {
            if !visited.insert(idx) {
                let cycle_id = entries[idx].id().unwrap_or(leaf_id).to_string();
                return Err(JsonlStoreError::CycleDetected { entry_id: cycle_id });
            }
            path.push(idx);
            current = next_structural_parent_idx(entries, &self.by_id, &mut visited, idx)?;
        }

        path.reverse();
        Ok(path)
    }

    /// Direct structural children indices under `parent_id` (`None` returns roots).
    #[must_use]
    pub fn children_of(&self, parent_id: Option<&str>) -> &[usize] {
        let key = parent_id.map(str::to_string);
        self.children.get(&key).map_or(&[], Vec::as_slice)
    }

    /// Sibling entry indices sharing the same effective parent as `entry_id` (excluding itself).
    #[must_use]
    pub fn siblings_of(&self, entries: &[FileEntry], entry_id: &str) -> Vec<usize> {
        let Some(&idx) = self.by_id.get(entry_id) else {
            return Vec::new();
        };
        let parent = resolve_effective_parent(entries, &self.by_id, entries[idx].parent_id());
        self.children
            .get(&parent)
            .into_iter()
            .flatten()
            .copied()
            .filter(|&child_idx| child_idx != idx)
            .collect()
    }

    /// Returns all structural leaf entry indices (nodes with no non-label children).
    #[must_use]
    pub fn leaves(&self, entries: &[FileEntry]) -> Vec<usize> {
        let mut result = Vec::new();
        for (idx, entry) in entries.iter().enumerate() {
            if matches!(entry, FileEntry::Header { .. } | FileEntry::Label { .. }) {
                continue;
            }
            let Some(id) = entry.id() else {
                continue;
            };
            if self.children_of(Some(id)).is_empty() {
                result.push(idx);
            }
        }
        result
    }

    /// Effective active label string for `target_id` (`None` if unlabeled or cleared).
    #[must_use]
    pub fn label_of(&self, target_id: &str) -> Option<&str> {
        self.labels.get(target_id).and_then(|v| v.as_deref())
    }

    /// Raw label timestamp for `target_id`.
    #[must_use]
    pub fn label_timestamp_of(&self, target_id: &str) -> Option<&str> {
        self.label_timestamps.get(target_id).map(String::as_str)
    }

    /// Snapshot of all non-empty active labels keyed by target entry id.
    #[must_use]
    pub fn active_labels(&self) -> BTreeMap<String, String> {
        let mut map = BTreeMap::new();
        for (target_id, label) in &self.labels {
            if let Some(text) = label {
                map.insert(target_id.clone(), text.clone());
            }
        }
        map
    }

    /// Returns the deepest common ancestor index shared by `entry_a` and `entry_b`.
    ///
    /// # Errors
    ///
    /// Propagates [`JsonlStoreError::EntryNotFound`] or [`JsonlStoreError::CycleDetected`] from [`Self::path_to`].
    pub fn find_common_ancestor(
        &self,
        entries: &[FileEntry],
        entry_a: &str,
        entry_b: &str,
    ) -> Result<Option<usize>, JsonlStoreError> {
        let path_a = self.path_to(entries, entry_a)?;
        let path_b = self.path_to(entries, entry_b)?;
        let mut shared = None;
        for (&a, &b) in path_a.iter().zip(path_b.iter()) {
            if a == b {
                shared = Some(a);
            } else {
                break;
            }
        }
        Ok(shared)
    }

    /// Builds a depth-first `/tree` navigation snapshot highlighting the active branch.
    ///
    /// # Errors
    ///
    /// Returns [`JsonlStoreError`] if `active_leaf` does not exist or a parent cycle exists.
    pub fn navigation(
        &self,
        entries: &[FileEntry],
        active_leaf: Option<&str>,
    ) -> Result<TreeNavigation, JsonlStoreError> {
        let active_set: HashSet<usize> = match active_leaf {
            Some(leaf_id) => self.path_to(entries, leaf_id)?.into_iter().collect(),
            None => HashSet::new(),
        };

        let roots: Vec<String> = self
            .children_of(None)
            .iter()
            .filter_map(|&idx| entries[idx].id().map(str::to_string))
            .collect();

        let mut nodes = Vec::new();
        let mut stack: Vec<(usize, usize)> = self
            .children_of(None)
            .iter()
            .rev()
            .map(|&idx| (idx, 0usize))
            .collect();
        let mut seen = HashSet::new();

        while let Some((idx, depth)) = stack.pop() {
            if !seen.insert(idx) {
                continue;
            }
            let entry = &entries[idx];
            let Some(id) = entry.id() else {
                continue;
            };
            let direct_children = self.children_of(Some(id));
            nodes.push(TreeNodeView {
                id: id.to_string(),
                parent_id: entry.parent_id().map(str::to_string),
                entry_index: idx,
                depth,
                entry_kind: entry_kind_label(entry),
                timestamp: entry.timestamp().to_string(),
                label: self.label_of(id).map(str::to_string),
                label_timestamp: self.label_timestamp_of(id).map(str::to_string),
                is_on_active_branch: active_set.contains(&idx),
                is_leaf: direct_children.is_empty(),
                child_count: direct_children.len(),
                summary_preview: entry_preview(entry),
            });

            for &child_idx in direct_children.iter().rev() {
                stack.push((child_idx, depth + 1));
            }
        }

        Ok(TreeNavigation {
            active_leaf_id: active_leaf.map(str::to_string),
            roots,
            nodes,
            labels: self.active_labels(),
        })
    }
}

/// Resolves `parent_id`, stepping past any `Label` entry if legacy files linked through one,
/// and falling back to root (`None`) if the referenced parent is absent.
fn resolve_effective_parent(
    entries: &[FileEntry],
    by_id: &HashMap<String, usize>,
    initial_parent: Option<&str>,
) -> Option<String> {
    let mut visited = HashSet::new();
    let mut current = initial_parent;
    while let Some(pid) = current {
        let &idx = by_id.get(pid)?;
        if !visited.insert(idx) {
            return None;
        }
        if matches!(entries[idx], FileEntry::Label { .. }) {
            current = entries[idx].parent_id();
        } else {
            return Some(pid.to_string());
        }
    }
    None
}

fn next_structural_parent_idx(
    entries: &[FileEntry],
    by_id: &HashMap<String, usize>,
    visited: &mut HashSet<usize>,
    idx: usize,
) -> Result<Option<usize>, JsonlStoreError> {
    let mut next_id = entries[idx].parent_id();
    while let Some(pid) = next_id {
        let Some(&parent_idx) = by_id.get(pid) else {
            return Ok(None);
        };
        if matches!(entries[parent_idx], FileEntry::Label { .. }) {
            if !visited.insert(parent_idx) {
                return Err(JsonlStoreError::CycleDetected {
                    entry_id: pid.to_string(),
                });
            }
            next_id = entries[parent_idx].parent_id();
        } else {
            return Ok(Some(parent_idx));
        }
    }
    Ok(None)
}

#[must_use]
pub(crate) fn entry_kind_label(entry: &FileEntry) -> &'static str {
    match entry {
        FileEntry::Header { .. } => "session",
        FileEntry::Message { .. } => "message",
        FileEntry::ThinkingLevelChange { .. } => "thinking_level_change",
        FileEntry::ServiceTierChange { .. } => "service_tier_change",
        FileEntry::ModelChange { .. } => "model_change",
        FileEntry::Compaction { .. } => "compaction",
        FileEntry::BranchSummary { .. } => "branch_summary",
        FileEntry::Custom { .. } => "custom",
        FileEntry::ChildUsageAttributed { .. } => "child_usage_attributed",
        FileEntry::Label { .. } => "label",
        FileEntry::SessionInfo { .. } => "session_info",
        FileEntry::SessionState { .. } => "session_state",
        FileEntry::GitState { .. } => "git_state",
        FileEntry::CustomMessage { .. } => "custom_message",
        FileEntry::Unknown { .. } => "unknown",
    }
}

fn entry_preview(entry: &FileEntry) -> String {
    let raw = match entry {
        FileEntry::Header { header } => format!("session {}", header.id),
        FileEntry::Message { message, .. } => match message {
            AgentMessage::User(u) => format!("user: {}", u.content.text()),
            AgentMessage::Assistant(a) => {
                let text = a
                    .content
                    .iter()
                    .find_map(|block| match block {
                        AssistantContentBlock::Text(t) if !t.text.trim().is_empty() => {
                            Some(t.text.as_str())
                        }
                        AssistantContentBlock::ToolCall(tc) => Some(tc.name.as_str()),
                        AssistantContentBlock::Text(_) | AssistantContentBlock::Thinking(_) => None,
                    })
                    .unwrap_or("(no text)");
                format!("assistant: {text}")
            }
            AgentMessage::ToolResult(tr) => {
                format!(
                    "tool({}): {}",
                    tr.tool_name,
                    if tr.is_error { "error" } else { "ok" }
                )
            }
            AgentMessage::BashExecution(bash) => format!("bash: {}", bash.command),
            AgentMessage::Custom(custom) => {
                format!("custom({}): {}", custom.custom_type, custom.content.text())
            }
            AgentMessage::BranchSummary(bs) => format!("branch: {}", bs.summary),
            AgentMessage::CompactionSummary(cs) => format!("compact: {}", cs.summary),
        },
        FileEntry::ModelChange { payload, .. } => {
            format!("model: {}/{}", payload.provider, payload.model_id)
        }
        FileEntry::ThinkingLevelChange { payload, .. } => {
            format!("thinking: {}", payload.thinking_level)
        }
        FileEntry::ServiceTierChange { payload, .. } => match payload.service_tier {
            Some(tier) => format!("tier: {tier:?}"),
            None => "tier: none".to_string(),
        },
        FileEntry::Compaction { payload, .. } => format!("compaction: {}", payload.summary),
        FileEntry::BranchSummary { payload, .. } => format!("branch_summary: {}", payload.summary),
        FileEntry::Custom { payload, .. } => format!("extension: {}", payload.custom_type),
        FileEntry::CustomMessage { payload, .. } => {
            format!(
                "custom_message({}): {}",
                payload.custom_type,
                payload.content.text()
            )
        }
        FileEntry::ChildUsageAttributed { payload, .. } => {
            format!("child_usage -> {}", payload.target_id)
        }
        FileEntry::Label { payload, .. } => {
            format!("label({})", payload.label.as_deref().unwrap_or("<cleared>"))
        }
        FileEntry::SessionInfo { payload, .. } => {
            format!("title: {}", payload.name.as_deref().unwrap_or("<cleared>"))
        }
        FileEntry::SessionState { payload, .. } => format!("state: {:?}", payload.state.status),
        FileEntry::GitState { payload, .. } => {
            format!(
                "git: {}",
                payload.git.branch.as_deref().unwrap_or("detached")
            )
        }
        FileEntry::Unknown { .. } => "unknown entry".to_string(),
    };
    truncate_first_line(&raw, 80)
}

fn truncate_first_line(input: &str, max_chars: usize) -> String {
    let first_line = input.lines().next().unwrap_or("").trim();
    let count = first_line.chars().count();
    if count <= max_chars {
        return first_line.to_string();
    }
    let keep = max_chars.saturating_sub(3);
    let mut out: String = first_line.chars().take(keep).collect();
    out.push_str("...");
    out
}
