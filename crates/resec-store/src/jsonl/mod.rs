//! High-level append-only `JSONL` session tree manager (`JsonlSession`).

pub mod io;
pub mod tree;

#[cfg(test)]
mod tests;

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use resec_types::ai::{ServiceTier, Usage};
use resec_types::session::{
    AgentMessage, BranchSummaryEntry, ChildUsageAttributionEntry, CompactionEntry, CustomEntry,
    CustomMessageEntry, EntryBase, FileEntry, GitContext, GitStateEntry, LabelEntry,
    ModelChangeEntry, ServiceTierChangeEntry, SessionHeader, SessionInfoEntry, SessionState,
    SessionStateEntry, SessionStateStatus, ThinkingLevelChangeEntry,
};
use resec_types::JsonMap;
use serde_json::Value;

use io::{accumulate_usage, mint_entry_id, rewrite_entry_tree_links, ParentLinkMode};
pub use io::{
    append_entry_line, atomic_write_entries, format_iso, format_iso_now, mint_session_id,
    parse_iso_to_millis, parse_jsonl_bytes_tolerant, read_jsonl_tolerant, repair_jsonl_file,
    validate_session_id, DamageFlags, FsyncPolicy, JsonlStoreError, ReadReport, RepairReport,
    CURRENT_SESSION_VERSION,
};
pub use tree::{SessionTreeIndex, TreeNavigation, TreeNodeView};

/// Parameters for creating a new `JSONL` session file or in-memory session.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct NewSessionParams {
    /// Explicit session id (`UUIDv7` minted when `None`).
    pub id: Option<String>,
    /// Working directory bound to the session.
    pub cwd: String,
    /// Optional parent session id when created via fork or subagent spawn.
    pub parent_session: Option<String>,
    /// Optional recursive depth metadata.
    pub rlm_depth: Option<u64>,
    /// Optional initial git context.
    pub git: Option<GitContext>,
    /// Optional ISO-8601 creation timestamp (current UTC time used when `None`).
    pub timestamp: Option<String>,
}

/// Input payload for appending an opaque extension entry (`type: "custom"`).
#[derive(Debug, Clone, PartialEq)]
pub struct ExtensionEntryInput {
    /// Extension namespace tag (`customType` in `JSONL`).
    pub custom_type: String,
    /// Optional structured JSON payload.
    pub data: Option<Value>,
    /// Additional top-level extension fields preserved verbatim.
    pub rest: JsonMap,
}

/// Aggregated token and cost totals across a slice of session entries.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct SessionUsageTotals {
    /// Non-cached input tokens.
    pub input: u64,
    /// Output tokens.
    pub output: u64,
    /// Cache read tokens.
    pub cache_read: u64,
    /// Cache creation tokens.
    pub cache_write: u64,
    /// Combined token count.
    pub total_tokens: u64,
    /// Aggregated dollar cost.
    pub cost_usd: f64,
}

/// Append-only `JSONL` session tree manager with in-file branching, labels, and atomic writes.
#[derive(Debug, Clone)]
pub struct JsonlSession {
    path: Option<PathBuf>,
    fsync: FsyncPolicy,
    header: SessionHeader,
    entries: Vec<FileEntry>,
    leaf_id: Option<String>,
    tree: SessionTreeIndex,
    used_ids: HashSet<String>,
}

impl JsonlSession {
    /// Creates a brand-new `JSONL` session file on disk and writes line 1 (`SessionHeader`).
    ///
    /// # Errors
    ///
    /// Returns [`JsonlStoreError::InvalidSessionId`] if a custom `params.id` is unsafe, or I/O /
    /// serialization errors if the file cannot be written.
    pub fn create(
        path: impl Into<PathBuf>,
        params: NewSessionParams,
        fsync: FsyncPolicy,
    ) -> Result<Self, JsonlStoreError> {
        let path = path.into();
        let mut session = Self::build_new(Some(path.clone()), params, fsync)?;
        atomic_write_entries(&path, &session.header, &session.entries, fsync)?;
        session.path = Some(path);
        Ok(session)
    }

    /// Creates an in-memory session without backing disk storage.
    ///
    /// # Errors
    ///
    /// Returns [`JsonlStoreError::InvalidSessionId`] when a custom `params.id` is invalid.
    pub fn in_memory(params: NewSessionParams) -> Result<Self, JsonlStoreError> {
        Self::build_new(None, params, FsyncPolicy::Never)
    }

    fn build_new(
        path: Option<PathBuf>,
        params: NewSessionParams,
        fsync: FsyncPolicy,
    ) -> Result<Self, JsonlStoreError> {
        let id = params.id.unwrap_or_else(mint_session_id);
        validate_session_id(&id)?;
        let header = SessionHeader {
            version: Some(CURRENT_SESSION_VERSION),
            id,
            timestamp: params.timestamp.unwrap_or_else(format_iso_now),
            cwd: params.cwd,
            parent_session: params.parent_session,
            rlm_depth: params.rlm_depth,
            git: params.git,
            rest: JsonMap::new(),
        };
        Ok(Self {
            path,
            fsync,
            header,
            entries: Vec::new(),
            leaf_id: None,
            tree: SessionTreeIndex::default(),
            used_ids: HashSet::new(),
        })
    }

    /// Opens an existing `JSONL` session file with corruption tolerance (read-only on disk).
    ///
    /// # Errors
    ///
    /// Returns [`JsonlStoreError`] if reading fails or no valid header is found.
    pub fn open(
        path: impl Into<PathBuf>,
        fsync: FsyncPolicy,
    ) -> Result<(Self, ReadReport), JsonlStoreError> {
        let path = path.into();
        let report = read_jsonl_tolerant(&path)?;
        let session = Self::from_parts(
            Some(path),
            fsync,
            report.header.clone(),
            report.entries.clone(),
        );
        Ok((session, report))
    }

    /// Repairs any detected crash damage or pending format migration on disk, then opens the session.
    ///
    /// # Errors
    ///
    /// Returns [`JsonlStoreError`] if reading, header validation, or atomic repair write fails.
    pub fn open_and_repair(
        path: impl Into<PathBuf>,
        fsync: FsyncPolicy,
    ) -> Result<(Self, RepairReport), JsonlStoreError> {
        let path = path.into();
        let read_report = read_jsonl_tolerant(&path)?;
        let needs_rewrite =
            read_report.skipped_lines > 0 || read_report.damage.any() || read_report.migrated;
        if needs_rewrite {
            atomic_write_entries(
                &path,
                &read_report.header,
                &read_report.entries,
                FsyncPolicy::Always,
            )?;
        }
        let session = Self::from_parts(Some(path), fsync, read_report.header, read_report.entries);
        Ok((
            session,
            RepairReport {
                rewritten: needs_rewrite,
                skipped_lines: read_report.skipped_lines,
                damage: read_report.damage,
                migrated: read_report.migrated,
                warnings: read_report.warnings,
            },
        ))
    }

    fn from_parts(
        path: Option<PathBuf>,
        fsync: FsyncPolicy,
        header: SessionHeader,
        entries: Vec<FileEntry>,
    ) -> Self {
        let tree = SessionTreeIndex::build(&entries);
        let leaf_id = tree.default_leaf(&entries);
        let used_ids = entries
            .iter()
            .filter_map(|e| e.id().map(str::to_string))
            .collect();
        Self {
            path,
            fsync,
            header,
            entries,
            leaf_id,
            tree,
            used_ids,
        }
    }

    /// Backing file path, if persisted on disk.
    #[must_use]
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Active fsync policy.
    #[must_use]
    pub const fn fsync_policy(&self) -> FsyncPolicy {
        self.fsync
    }

    /// Updates the fsync policy used for subsequent appends and rewrites.
    pub fn set_fsync_policy(&mut self, fsync: FsyncPolicy) {
        self.fsync = fsync;
    }

    /// Session header metadata.
    #[must_use]
    pub const fn header(&self) -> &SessionHeader {
        &self.header
    }

    /// All loaded entries in file append order (excluding the header line).
    #[must_use]
    pub fn entries(&self) -> &[FileEntry] {
        &self.entries
    }

    /// Current active branch leaf entry id (`None` at root / empty session).
    #[must_use]
    pub fn leaf_id(&self) -> Option<&str> {
        self.leaf_id.as_deref()
    }

    /// Borrowed tree index over the current entries.
    #[must_use]
    pub const fn tree(&self) -> &SessionTreeIndex {
        &self.tree
    }

    /// Looks up an entry by id.
    #[must_use]
    pub fn get_entry(&self, entry_id: &str) -> Option<&FileEntry> {
        self.tree
            .index_of(entry_id)
            .and_then(|idx| self.entries.get(idx))
    }

    /// Returns the latest non-empty session title from `session_info` entries, if set.
    #[must_use]
    pub fn title(&self) -> Option<&str> {
        self.entries.iter().rev().find_map(|entry| {
            if let FileEntry::SessionInfo { payload, .. } = entry {
                payload.name.as_deref().filter(|s| !s.trim().is_empty())
            } else {
                None
            }
        })
    }

    /// Returns entries along the root-to-`leaf_id` path in chronological branch order.
    ///
    /// # Errors
    ///
    /// Returns [`JsonlStoreError::EntryNotFound`] or [`JsonlStoreError::CycleDetected`] if the
    /// active leaf or its ancestor chain is invalid.
    pub fn active_branch(&self) -> Result<Vec<&FileEntry>, JsonlStoreError> {
        let Some(leaf) = self.leaf_id.as_deref() else {
            return Ok(Vec::new());
        };
        self.branch_to(leaf)
    }

    /// Returns entries along the root-to-`entry_id` path.
    ///
    /// # Errors
    ///
    /// Returns [`JsonlStoreError::EntryNotFound`] or [`JsonlStoreError::CycleDetected`].
    pub fn branch_to(&self, entry_id: &str) -> Result<Vec<&FileEntry>, JsonlStoreError> {
        let indices = self.tree.path_to(&self.entries, entry_id)?;
        Ok(indices.into_iter().map(|i| &self.entries[i]).collect())
    }

    /// Builds a depth-first `/tree` navigation snapshot for the entire session tree.
    ///
    /// # Errors
    ///
    /// Propagates tree traversal errors from [`SessionTreeIndex::navigation`].
    pub fn tree_navigation(&self) -> Result<TreeNavigation, JsonlStoreError> {
        self.tree.navigation(&self.entries, self.leaf_id.as_deref())
    }

    /// Totals usage across all messages/compactions/branch summaries on the active branch.
    ///
    /// # Errors
    ///
    /// Propagates branch traversal errors from [`Self::active_branch`].
    pub fn active_branch_usage(&self) -> Result<SessionUsageTotals, JsonlStoreError> {
        let branch = self.active_branch()?;
        Ok(sum_entry_usage(branch.into_iter()))
    }

    /// Totals usage across every entry in the file (all branches combined).
    #[must_use]
    pub fn all_entries_usage(&self) -> SessionUsageTotals {
        sum_entry_usage(self.entries.iter())
    }

    fn next_base(&self) -> (String, EntryBase) {
        let id = mint_entry_id(&self.used_ids);
        let base = EntryBase {
            id: Some(id.clone()),
            parent_id: self.leaf_id.clone(),
            timestamp: Some(format_iso_now()),
            rest: JsonMap::new(),
        };
        (id, base)
    }

    fn persist_and_record(
        &mut self,
        entry: FileEntry,
        advance_leaf: bool,
    ) -> Result<String, JsonlStoreError> {
        let id = entry
            .id()
            .ok_or_else(|| JsonlStoreError::InvalidHeader {
                reason: "generated entry missing id".to_string(),
            })?
            .to_string();

        if let Some(path) = self.path.as_deref() {
            append_entry_line(path, &entry, self.fsync)?;
        }

        self.used_ids.insert(id.clone());
        self.entries.push(entry);
        self.tree = SessionTreeIndex::build(&self.entries);
        if advance_leaf {
            self.leaf_id = Some(id.clone());
        }
        Ok(id)
    }

    /// Appends a conversation message under the current active leaf and advances `leaf_id`.
    ///
    /// # Errors
    ///
    /// Returns persistence errors without mutating in-memory state.
    pub fn append_message(&mut self, message: AgentMessage) -> Result<String, JsonlStoreError> {
        let (_, base) = self.next_base();
        self.persist_and_record(FileEntry::Message { message, base }, true)
    }

    /// Appends a provider/model switch entry and advances `leaf_id`.
    ///
    /// # Errors
    ///
    /// Returns persistence errors without mutating in-memory state.
    pub fn append_model_change(
        &mut self,
        provider: impl Into<String>,
        model_id: impl Into<String>,
    ) -> Result<String, JsonlStoreError> {
        let (_, base) = self.next_base();
        let entry = FileEntry::ModelChange {
            payload: ModelChangeEntry {
                provider: provider.into(),
                model_id: model_id.into(),
            },
            base,
        };
        self.persist_and_record(entry, true)
    }

    /// Appends a thinking-level switch entry and advances `leaf_id`.
    ///
    /// # Errors
    ///
    /// Returns persistence errors without mutating in-memory state.
    pub fn append_thinking_level_change(
        &mut self,
        thinking_level: impl Into<String>,
    ) -> Result<String, JsonlStoreError> {
        let (_, base) = self.next_base();
        let entry = FileEntry::ThinkingLevelChange {
            payload: ThinkingLevelChangeEntry {
                thinking_level: thinking_level.into(),
            },
            base,
        };
        self.persist_and_record(entry, true)
    }

    /// Appends a service-tier switch entry and advances `leaf_id`.
    ///
    /// # Errors
    ///
    /// Returns persistence errors without mutating in-memory state.
    pub fn append_service_tier_change(
        &mut self,
        service_tier: Option<ServiceTier>,
    ) -> Result<String, JsonlStoreError> {
        let (_, base) = self.next_base();
        let entry = FileEntry::ServiceTierChange {
            payload: ServiceTierChangeEntry { service_tier },
            base,
        };
        self.persist_and_record(entry, true)
    }

    /// Appends a compaction summary entry and advances `leaf_id`.
    ///
    /// # Errors
    ///
    /// Returns persistence errors without mutating in-memory state.
    pub fn append_compaction(
        &mut self,
        compaction: CompactionEntry,
    ) -> Result<String, JsonlStoreError> {
        let (_, base) = self.next_base();
        let entry = FileEntry::Compaction {
            payload: compaction,
            base,
        };
        self.persist_and_record(entry, true)
    }

    /// Appends an extension entry (`type: "custom"`) and advances `leaf_id`.
    ///
    /// # Errors
    ///
    /// Returns persistence errors without mutating in-memory state.
    pub fn append_extension(
        &mut self,
        input: ExtensionEntryInput,
    ) -> Result<String, JsonlStoreError> {
        let (_, base) = self.next_base();
        let entry = FileEntry::Custom {
            payload: CustomEntry {
                custom_type: input.custom_type,
                data: input.data,
                rest: input.rest,
            },
            base,
        };
        self.persist_and_record(entry, true)
    }

    /// Appends a custom replayable message (`type: "custom_message"`) and advances `leaf_id`.
    ///
    /// # Errors
    ///
    /// Returns persistence errors without mutating in-memory state.
    pub fn append_custom_message(
        &mut self,
        payload: CustomMessageEntry,
    ) -> Result<String, JsonlStoreError> {
        let (_, base) = self.next_base();
        self.persist_and_record(FileEntry::CustomMessage { payload, base }, true)
    }

    /// Appends a label entry targeting `target_id` without moving `leaf_id`.
    ///
    /// Passing `label: None` clears any previous label for `target_id`.
    ///
    /// # Errors
    ///
    /// Returns [`JsonlStoreError::EntryNotFound`] if `target_id` is absent, or persistence errors.
    pub fn append_label(
        &mut self,
        target_id: &str,
        label: Option<String>,
    ) -> Result<String, JsonlStoreError> {
        if !self.tree.contains_id(target_id) {
            return Err(JsonlStoreError::EntryNotFound {
                id: target_id.to_string(),
            });
        }
        let (_, base) = self.next_base();
        let entry = FileEntry::Label {
            payload: LabelEntry {
                target_id: target_id.to_string(),
                label,
            },
            base,
        };
        self.persist_and_record(entry, false)
    }

    /// Appends a `session_info` display name entry and advances `leaf_id`.
    ///
    /// # Errors
    ///
    /// Returns persistence errors without mutating in-memory state.
    pub fn append_session_info(&mut self, name: Option<String>) -> Result<String, JsonlStoreError> {
        let (_, base) = self.next_base();
        let entry = FileEntry::SessionInfo {
            payload: SessionInfoEntry { name },
            base,
        };
        self.persist_and_record(entry, true)
    }

    /// Appends a `session_state` lifecycle status entry and advances `leaf_id`.
    ///
    /// # Errors
    ///
    /// Returns persistence errors without mutating in-memory state.
    pub fn append_session_state(
        &mut self,
        status: SessionStateStatus,
    ) -> Result<String, JsonlStoreError> {
        let (_, base) = self.next_base();
        let entry = FileEntry::SessionState {
            payload: SessionStateEntry {
                state: SessionState { status },
            },
            base,
        };
        self.persist_and_record(entry, true)
    }

    /// Appends a `git_state` snapshot entry and advances `leaf_id`.
    ///
    /// # Errors
    ///
    /// Returns persistence errors without mutating in-memory state.
    pub fn append_git_state(&mut self, git: GitContext) -> Result<String, JsonlStoreError> {
        let (_, base) = self.next_base();
        let entry = FileEntry::GitState {
            payload: GitStateEntry { git },
            base,
        };
        self.persist_and_record(entry, true)
    }

    /// Appends a `child_usage_attributed` entry and folds `aggregate_usage` onto the target assistant message.
    ///
    /// # Errors
    ///
    /// Returns [`JsonlStoreError::EntryNotFound`] when `attribution.target_id` is missing, or I/O errors.
    pub fn append_child_usage(
        &mut self,
        attribution: ChildUsageAttributionEntry,
    ) -> Result<String, JsonlStoreError> {
        let Some(target_idx) = self.tree.index_of(&attribution.target_id) else {
            return Err(JsonlStoreError::EntryNotFound {
                id: attribution.target_id,
            });
        };
        let aggregate = attribution.aggregate_usage;
        let (_, base) = self.next_base();
        let id = self.persist_and_record(
            FileEntry::ChildUsageAttributed {
                payload: attribution,
                base,
            },
            true,
        )?;
        if let Some(FileEntry::Message {
            message: AgentMessage::Assistant(assistant),
            ..
        }) = self.entries.get_mut(target_idx)
        {
            assistant.usage = aggregate;
        }
        Ok(id)
    }

    /// Moves the active leaf pointer to an existing entry inside the session tree.
    ///
    /// # Errors
    ///
    /// Returns [`JsonlStoreError::EntryNotFound`] when `entry_id` does not exist.
    pub fn checkout(&mut self, entry_id: &str) -> Result<(), JsonlStoreError> {
        if !self.tree.contains_id(entry_id) {
            return Err(JsonlStoreError::EntryNotFound {
                id: entry_id.to_string(),
            });
        }
        self.leaf_id = Some(entry_id.to_string());
        Ok(())
    }

    /// Resets the active leaf pointer to root (`None`), causing the next append to start a new root branch.
    pub fn checkout_root(&mut self) {
        self.leaf_id = None;
    }

    /// Checks out `target_id` (or root when `None`) and appends a `branch_summary` entry.
    ///
    /// Restores the previous `leaf_id` if appending fails.
    ///
    /// # Errors
    ///
    /// Returns [`JsonlStoreError::EntryNotFound`] if `target_id` does not exist, or persistence errors.
    pub fn branch_with_summary(
        &mut self,
        target_id: Option<&str>,
        summary: BranchSummaryEntry,
    ) -> Result<String, JsonlStoreError> {
        let previous_leaf = self.leaf_id.clone();
        match target_id {
            Some(id) => self.checkout(id)?,
            None => self.checkout_root(),
        }
        let (_, base) = self.next_base();
        match self.persist_and_record(
            FileEntry::BranchSummary {
                payload: summary,
                base,
            },
            true,
        ) {
            Ok(id) => Ok(id),
            Err(err) => {
                self.leaf_id = previous_leaf;
                Err(err)
            }
        }
    }

    /// Clones the branch path up to `from_leaf_id` as an independent sibling root branch in the same file.
    ///
    /// Fresh entry ids are minted for every cloned entry and active labels for cloned nodes are copied.
    /// Moves `leaf_id` to the cloned leaf entry and returns its new id.
    ///
    /// # Errors
    ///
    /// Returns [`JsonlStoreError::EntryNotFound`], [`JsonlStoreError::CycleDetected`], or atomic write errors.
    pub fn clone_branch_in_file(
        &mut self,
        from_leaf_id: &str,
    ) -> Result<Option<String>, JsonlStoreError> {
        let path_indices = self.tree.path_to(&self.entries, from_leaf_id)?;
        let mut working_ids = self.used_ids.clone();
        let mut id_map: HashMap<String, String> = HashMap::new();
        let mut cloned_entries = Vec::with_capacity(path_indices.len());
        let mut prev_new_id: Option<String> = None;

        for &idx in &path_indices {
            let mut cloned = self.entries[idx].clone();
            let old_id = cloned.id().map(str::to_string);
            let new_id = mint_entry_id(&working_ids);
            working_ids.insert(new_id.clone());
            if let Some(old) = old_id {
                id_map.insert(old, new_id.clone());
            }
            rewrite_entry_tree_links(
                &mut cloned,
                &new_id,
                prev_new_id.clone(),
                ParentLinkMode::Overwrite,
            );
            prev_new_id = Some(new_id);
            cloned_entries.push(cloned);
        }

        for cloned in &mut cloned_entries {
            remap_cloned_internal_refs(cloned, &id_map);
        }

        // Preserve active labels for entries on the cloned branch in deterministic branch order.
        for &idx in &path_indices {
            if let Some(old_target) = self.entries[idx].id() {
                if let (Some(new_target), Some(label_text)) =
                    (id_map.get(old_target), self.tree.label_of(old_target))
                {
                    let label_id = mint_entry_id(&working_ids);
                    working_ids.insert(label_id.clone());
                    cloned_entries.push(FileEntry::Label {
                        payload: LabelEntry {
                            target_id: new_target.clone(),
                            label: Some(label_text.to_string()),
                        },
                        base: EntryBase {
                            id: Some(label_id),
                            parent_id: prev_new_id.clone(),
                            timestamp: Some(format_iso_now()),
                            rest: JsonMap::new(),
                        },
                    });
                }
            }
        }

        let mut next_entries = self.entries.clone();
        next_entries.extend(cloned_entries);
        if let Some(path) = self.path.as_deref() {
            atomic_write_entries(path, &self.header, &next_entries, self.fsync)?;
        }

        self.entries = next_entries;
        self.used_ids = working_ids;
        self.tree = SessionTreeIndex::build(&self.entries);
        self.leaf_id.clone_from(&prev_new_id);
        Ok(prev_new_id)
    }

    /// Forks the branch path from root through `from_entry_id` into a brand-new `JSONL` session file.
    ///
    /// The new header gets a fresh `UUIDv7` id and records `parent_session: Some(self.header.id)`.
    /// Active labels targeting entries on the forked path are preserved.
    ///
    /// # Errors
    ///
    /// Returns [`JsonlStoreError::EntryNotFound`], [`JsonlStoreError::CycleDetected`], or atomic write errors.
    pub fn fork_to_file(
        &self,
        from_entry_id: &str,
        dest_path: impl Into<PathBuf>,
        fsync: FsyncPolicy,
    ) -> Result<Self, JsonlStoreError> {
        let dest_path = dest_path.into();
        let path_indices = self.tree.path_to(&self.entries, from_entry_id)?;
        let mut forked_entries: Vec<FileEntry> = path_indices
            .iter()
            .map(|&idx| self.entries[idx].clone())
            .collect();
        let mut used_ids: HashSet<String> = forked_entries
            .iter()
            .filter_map(|e| e.id().map(str::to_string))
            .collect();

        // Carry active labels belonging to entries on the forked path.
        for &idx in &path_indices {
            if let Some(target_id) = self.entries[idx].id() {
                if let Some(label_text) = self.tree.label_of(target_id) {
                    let label_id = mint_entry_id(&used_ids);
                    used_ids.insert(label_id.clone());
                    forked_entries.push(FileEntry::Label {
                        payload: LabelEntry {
                            target_id: target_id.to_string(),
                            label: Some(label_text.to_string()),
                        },
                        base: EntryBase {
                            id: Some(label_id),
                            parent_id: Some(from_entry_id.to_string()),
                            timestamp: Some(format_iso_now()),
                            rest: JsonMap::new(),
                        },
                    });
                }
            }
        }

        let new_header = SessionHeader {
            version: Some(CURRENT_SESSION_VERSION),
            id: mint_session_id(),
            timestamp: format_iso_now(),
            cwd: self.header.cwd.clone(),
            parent_session: Some(self.header.id.clone()),
            rlm_depth: self.header.rlm_depth,
            git: self.header.git.clone(),
            rest: JsonMap::new(),
        };
        atomic_write_entries(&dest_path, &new_header, &forked_entries, fsync)?;

        let mut forked = Self::from_parts(Some(dest_path), fsync, new_header, forked_entries);
        forked.leaf_id = Some(from_entry_id.to_string());
        Ok(forked)
    }

    /// Explicitly flushes OS buffers for the backing file (useful under [`FsyncPolicy::OnRewriteOnly`] or `Never`).
    ///
    /// # Errors
    ///
    /// Returns [`JsonlStoreError::Io`] if opening or syncing the file fails.
    pub fn flush_sync(&self) -> Result<(), JsonlStoreError> {
        let Some(path) = self.path.as_deref() else {
            return Ok(());
        };
        let mut options = std::fs::File::options();
        options.read(true);
        // Windows `FlushFileBuffers` requires a writable handle to flush file metadata/data.
        #[cfg(windows)]
        options.write(true);
        options.open(path)?.sync_all()?;
        Ok(())
    }

    /// Atomically rewrites the full file from in-memory header and entries.
    ///
    /// # Errors
    ///
    /// Returns serialization or I/O errors during rewrite.
    pub fn rewrite_atomic(&self) -> Result<(), JsonlStoreError> {
        let Some(path) = self.path.as_deref() else {
            return Ok(());
        };
        atomic_write_entries(path, &self.header, &self.entries, self.fsync)
    }
}

fn remap_cloned_internal_refs(entry: &mut FileEntry, id_map: &HashMap<String, String>) {
    match entry {
        FileEntry::Compaction { payload, .. } => {
            if let Some(mapped) = id_map.get(&payload.first_kept_entry_id) {
                payload.first_kept_entry_id.clone_from(mapped);
            }
        }
        FileEntry::BranchSummary { payload, .. } => {
            if let Some(mapped) = id_map.get(&payload.from_id) {
                payload.from_id.clone_from(mapped);
            }
        }
        FileEntry::Message {
            message: AgentMessage::BranchSummary(msg),
            ..
        } => {
            if let Some(mapped) = id_map.get(&msg.from_id) {
                msg.from_id.clone_from(mapped);
            }
        }
        FileEntry::ChildUsageAttributed { payload, .. } => {
            if let Some(mapped) = id_map.get(&payload.target_id) {
                payload.target_id.clone_from(mapped);
            }
        }
        _ => {}
    }
}

fn sum_entry_usage<'a>(entries: impl Iterator<Item = &'a FileEntry>) -> SessionUsageTotals {
    let mut usage = Usage::default();
    for entry in entries {
        match entry {
            FileEntry::Message {
                message: AgentMessage::Assistant(assistant),
                ..
            } => accumulate_usage(&mut usage, &assistant.usage),
            FileEntry::Compaction { payload, .. } => {
                if let Some(u) = &payload.usage {
                    accumulate_usage(&mut usage, u);
                }
            }
            FileEntry::BranchSummary { payload, .. } => {
                if let Some(u) = &payload.usage {
                    accumulate_usage(&mut usage, u);
                }
            }
            _ => {}
        }
    }
    SessionUsageTotals {
        input: usage.input,
        output: usage.output,
        cache_read: usage.cache_read,
        cache_write: usage.cache_write,
        total_tokens: usage.total_tokens,
        cost_usd: usage.cost.total.as_f64(),
    }
}
