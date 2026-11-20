//! Project instruction discovery (`AGENTS.md`, `CLAUDE.md`, `config.instructions` globs/URLs),
//! nearest-file precedence ordering, dynamic prompt-tail injection, and epoch-aware staleness tracking.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use globset::{GlobBuilder, GlobMatcher};
use ignore::WalkBuilder;
use resec_config::DiscoveredConfig;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;
use tracing::{debug, warn};
use url::Url;

use crate::prompts::BuildSystemPromptOptions;

/// Instruction filenames checked in descending same-directory preference order.
pub const INSTRUCTION_FILE_CANDIDATES: &[&str] =
    &["AGENTS.md", "AGENTS.MD", "CLAUDE.md", "CLAUDE.MD"];

/// Default timeout for fetching a single remote instruction URL.
pub const DEFAULT_REMOTE_TIMEOUT: Duration = Duration::from_secs(5);
/// Default size limit when reading a local instruction file (`512 KiB`).
pub const DEFAULT_MAX_FILE_BYTES: usize = 512 * 1024;
/// Default size limit when reading a remote instruction URL (`256 KiB`).
pub const DEFAULT_MAX_REMOTE_BYTES: usize = 256 * 1024;
/// Maximum serialized byte size of a single session instruction entry (`64 KiB`).
pub const MAX_SESSION_ENTRY_BYTES: usize = 64 * 1024;

/// Failure returned by session-instruction mutation operations.
#[derive(Debug, Error)]
pub enum InstructionError {
    #[error(
        "Instruction entry `{key}` is {actual_bytes} bytes; the maximum allowed size is {max_bytes} bytes"
    )]
    SessionEntryTooLarge {
        key: String,
        actual_bytes: usize,
        max_bytes: usize,
    },
    #[error("Invalid instruction entry key: `{0}`")]
    InvalidEntryKey(String),
}

/// Origin category of a loaded instruction document.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstructionOrigin {
    Global,
    ProjectAncestor,
    ConfiguredGlob,
    RemoteUrl,
    SessionEntry,
}

/// Single instruction source with content and SHA-256 digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstructionDocument {
    pub source: String,
    pub origin: InstructionOrigin,
    pub content: String,
    pub sha256: String,
}

impl InstructionDocument {
    fn format_rendered(&self) -> String {
        match self.origin {
            InstructionOrigin::SessionEntry => {
                let key = self.source.strip_prefix("api/").unwrap_or(&self.source);
                format!("<context key=\"{key}\">\n{}\n</context>", self.content)
            }
            InstructionOrigin::Global
            | InstructionOrigin::ProjectAncestor
            | InstructionOrigin::ConfiguredGlob
            | InstructionOrigin::RemoteUrl => {
                format!("Instructions from: {}\n{}", self.source, self.content)
            }
        }
    }

    const fn is_local_file(&self) -> bool {
        matches!(
            self.origin,
            InstructionOrigin::Global
                | InstructionOrigin::ProjectAncestor
                | InstructionOrigin::ConfiguredGlob
        )
    }
}

/// Ordered, deduplicated set of active instruction documents and their combined digest.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct InstructionSnapshot {
    pub documents: Vec<InstructionDocument>,
    pub fingerprint: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

impl InstructionSnapshot {
    /// Construct a deduplicated snapshot in ascending precedence order (broadest first,
    /// nearest/most-specific last) and compute its deterministic SHA-256 fingerprint.
    #[must_use]
    pub fn from_documents(documents: Vec<InstructionDocument>, warnings: Vec<String>) -> Self {
        let mut seen = HashSet::new();
        let mut deduped = Vec::with_capacity(documents.len());
        for doc in documents {
            if seen.insert(doc.source.clone()) {
                deduped.push(doc);
            }
        }
        let fingerprint = compute_snapshot_fingerprint(&deduped);
        Self {
            documents: deduped,
            fingerprint,
            warnings,
        }
    }

    /// Convert documents into `(source, content)` pairs compatible with [`BuildSystemPromptOptions`].
    #[must_use]
    pub fn to_context_files(&self) -> Vec<(String, String)> {
        self.documents
            .iter()
            .map(|doc| {
                let content = match doc.origin {
                    InstructionOrigin::SessionEntry => {
                        let key = doc.source.strip_prefix("api/").unwrap_or(&doc.source);
                        format!("<context key=\"{key}\">\n{}\n</context>", doc.content)
                    }
                    InstructionOrigin::Global
                    | InstructionOrigin::ProjectAncestor
                    | InstructionOrigin::ConfiguredGlob
                    | InstructionOrigin::RemoteUrl => doc.content.clone(),
                };
                (doc.source.clone(), content)
            })
            .collect()
    }

    /// Render the baseline instruction text shown to the model.
    #[must_use]
    pub fn render_initial(&self) -> String {
        self.documents
            .iter()
            .map(InstructionDocument::format_rendered)
            .collect::<Vec<_>>()
            .join("\n\n")
    }

    /// Inject loaded instructions into [`BuildSystemPromptOptions::context_files`] (dynamic tail
    /// only, leaving `cached_prefix_len` untouched). Existing matching sources are updated in
    /// place; new sources are appended in precedence order.
    pub fn inject_into_prompt_options(&self, options: &mut BuildSystemPromptOptions<'_>) {
        let mut index_by_source: HashMap<String, usize> = options
            .context_files
            .iter()
            .enumerate()
            .map(|(idx, (src, _))| (src.clone(), idx))
            .collect();

        for (source, content) in self.to_context_files() {
            if let Some(&existing_idx) = index_by_source.get(&source) {
                options.context_files[existing_idx].1 = content;
            } else {
                let next_idx = options.context_files.len();
                index_by_source.insert(source.clone(), next_idx);
                options.context_files.push((source, content));
            }
        }
    }
}

/// Controls where and how [`load_instructions`] discovers instruction sources.
#[derive(Debug, Clone)]
pub struct InstructionLoadOptions {
    pub cwd: PathBuf,
    pub project_root: Option<PathBuf>,
    pub global_config_dir: Option<PathBuf>,
    pub home_dir: Option<PathBuf>,
    pub configured_sources: Vec<String>,
    pub include_global: bool,
    pub include_project: bool,
    pub allow_remote_urls: bool,
    pub remote_timeout: Duration,
    pub max_file_bytes: usize,
    pub max_remote_bytes: usize,
    pub previous_remote_cache: HashMap<String, InstructionDocument>,
}

impl InstructionLoadOptions {
    /// Build default options rooted at `cwd`.
    #[must_use]
    pub fn new(cwd: impl AsRef<Path>) -> Self {
        Self {
            cwd: cwd.as_ref().to_path_buf(),
            project_root: None,
            global_config_dir: None,
            home_dir: None,
            configured_sources: Vec::new(),
            include_global: true,
            include_project: true,
            allow_remote_urls: true,
            remote_timeout: DEFAULT_REMOTE_TIMEOUT,
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
            max_remote_bytes: DEFAULT_MAX_REMOTE_BYTES,
            previous_remote_cache: HashMap::new(),
        }
    }

    /// Seed loader options from a [`DiscoveredConfig`] and working directory.
    #[must_use]
    pub fn from_discovered(cwd: impl AsRef<Path>, discovered: &DiscoveredConfig) -> Self {
        let mut opts = Self::new(cwd);
        opts.project_root.clone_from(&discovered.roots.git_root);
        opts.configured_sources
            .clone_from(&discovered.config.instructions);
        opts
    }

    /// Override explicit project stop boundary (`git` root fallback).
    #[must_use]
    pub fn with_project_root(mut self, root: impl AsRef<Path>) -> Self {
        self.project_root = Some(root.as_ref().to_path_buf());
        self
    }

    /// Override global config directory (typically `~/.config/resec`).
    #[must_use]
    pub fn with_global_config_dir(mut self, dir: impl AsRef<Path>) -> Self {
        self.global_config_dir = Some(dir.as_ref().to_path_buf());
        self
    }

    /// Override home directory used for `~/` expansion and ancestor walk boundary fallback.
    #[must_use]
    pub fn with_home_dir(mut self, home: impl AsRef<Path>) -> Self {
        self.home_dir = Some(home.as_ref().to_path_buf());
        self
    }

    /// Set configured `instructions[]` paths, globs, and HTTP(S) URLs.
    #[must_use]
    pub fn with_configured_sources(mut self, sources: Vec<String>) -> Self {
        self.configured_sources = sources;
        self
    }

    /// Toggle global instruction discovery.
    #[must_use]
    pub const fn with_include_global(mut self, include: bool) -> Self {
        self.include_global = include;
        self
    }

    /// Toggle project ancestor `AGENTS.md` / `CLAUDE.md` discovery.
    #[must_use]
    pub const fn with_include_project(mut self, include: bool) -> Self {
        self.include_project = include;
        self
    }

    /// Toggle fetching HTTP(S) URLs listed in `configured_sources`.
    #[must_use]
    pub const fn with_allow_remote_urls(mut self, allow: bool) -> Self {
        self.allow_remote_urls = allow;
        self
    }

    /// Set timeout per remote instruction fetch.
    #[must_use]
    pub const fn with_remote_timeout(mut self, timeout: Duration) -> Self {
        self.remote_timeout = timeout;
        self
    }

    /// Set maximum byte size for local instruction files.
    #[must_use]
    pub const fn with_max_file_bytes(mut self, max_bytes: usize) -> Self {
        self.max_file_bytes = max_bytes;
        self
    }

    /// Provide previously fetched remote documents for fallback on transient HTTP/network failures.
    #[must_use]
    pub fn with_previous_remote_cache(
        mut self,
        cache: HashMap<String, InstructionDocument>,
    ) -> Self {
        self.previous_remote_cache = cache;
        self
    }
}

/// Discover and load global, project-ancestor (nearest-last precedence), configured glob/path,
/// and remote URL instructions into an [`InstructionSnapshot`].
pub async fn load_instructions(options: &InstructionLoadOptions) -> InstructionSnapshot {
    let start = canonicalize_or_self(&options.cwd);
    let stop = resolve_stop_boundary(
        &start,
        options.project_root.as_deref(),
        options.home_dir.as_deref(),
    );

    let global_dir = options
        .global_config_dir
        .as_deref()
        .map(canonicalize_or_self);
    let excluded_global_paths = global_dir
        .as_deref()
        .map(candidate_canonical_paths)
        .unwrap_or_default();

    let mut docs = Vec::new();
    let mut warnings = Vec::new();

    if options.include_global {
        if let Some(ref gdir) = global_dir {
            if let Some(doc) = load_first_candidate_in_dir(
                gdir,
                InstructionOrigin::Global,
                options.max_file_bytes,
                &mut warnings,
            ) {
                docs.push(doc);
            }
        }
    }

    if options.include_project {
        for ancestor in ancestor_chain_ascending(&start, &stop) {
            if let Some(doc) = load_first_candidate_in_dir(
                &ancestor,
                InstructionOrigin::ProjectAncestor,
                options.max_file_bytes,
                &mut warnings,
            ) {
                if options.include_global || !excluded_global_paths.contains(&doc.source) {
                    docs.push(doc);
                }
            }
        }
    }

    let mut unique_sources = Vec::new();
    let mut seen_sources = HashSet::new();
    for raw in &options.configured_sources {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && seen_sources.insert(trimmed.to_string()) {
            unique_sources.push(trimmed.to_string());
        }
    }

    for source in unique_sources {
        if is_http_url(&source) {
            if !options.allow_remote_urls {
                warnings.push(format!(
                    "Skipped remote instruction `{source}`: remote instruction URLs are disabled"
                ));
                continue;
            }
            match fetch_remote_instruction(
                &source,
                options.remote_timeout,
                options.max_remote_bytes,
            )
            .await
            {
                Ok(doc) => docs.push(doc),
                Err(err) => {
                    warn!(url = %source, error = %err, "failed to fetch remote instruction");
                    warnings.push(format!(
                        "Failed to fetch remote instruction `{source}`: {err}"
                    ));
                    if let Some(cached) = options.previous_remote_cache.get(&source) {
                        docs.push(cached.clone());
                    }
                }
            }
            continue;
        }

        let matched = collect_configured_local_files(
            &source,
            &start,
            &stop,
            options.home_dir.as_deref(),
            global_dir.as_deref(),
            options.include_global,
            options.include_project,
            &mut warnings,
        );
        for path in matched {
            if let Some(doc) = read_local_instruction_file(
                &path,
                InstructionOrigin::ConfiguredGlob,
                options.max_file_bytes,
                &mut warnings,
            ) {
                docs.push(doc);
            }
        }
    }

    InstructionSnapshot::from_documents(docs, warnings)
}

/// Content modification details for one instruction document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstructionChange {
    pub source: String,
    pub previous_sha256: String,
    pub current_sha256: String,
    pub previous_content: String,
    pub current_content: String,
}

/// Difference between two instruction snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct InstructionDelta {
    pub added: Vec<InstructionDocument>,
    pub changed: Vec<InstructionChange>,
    pub removed: Vec<String>,
}

impl InstructionDelta {
    /// Returns `true` when no instruction source was added, changed, or removed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.changed.is_empty() && self.removed.is_empty()
    }

    /// Render added/changed/removed deltas concisely for the conversation stream (emitting a
    /// compact unified diff for edits when shorter than reprinting the full file).
    #[must_use]
    pub fn render_update(&self) -> Option<String> {
        if self.is_empty() {
            return None;
        }

        let mut parts = Vec::new();
        for source in &self.removed {
            parts.push(format!("The instructions from {source} no longer apply."));
        }
        for doc in &self.added {
            parts.push(format!(
                "New instructions apply from:\n{}",
                doc.format_rendered()
            ));
        }
        for change in &self.changed {
            parts.push(render_changed_document(change));
        }

        Some(parts.join("\n\n"))
    }
}

/// Result of comparing observed instructions against tracked session state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstructionStatus {
    Initial,
    Fresh,
    Stale(InstructionDelta),
}

/// Stateful per-session tracker managing epoch baselines (prompt-cache stability),
/// staleness deltas, API/session context entries, cached remote URLs, and lazy
/// nested-directory discovery.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InstructionTracker {
    epoch_baseline: Option<InstructionSnapshot>,
    current: Option<InstructionSnapshot>,
    session_entries: BTreeMap<String, Value>,
    injected_paths: BTreeSet<String>,
    remote_cache: HashMap<String, InstructionDocument>,
}

impl InstructionTracker {
    /// Create an empty instruction tracker.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Store or overwrite a session-scoped instruction entry (`api/<key>`).
    ///
    /// # Errors
    ///
    /// Returns [`InstructionError::InvalidEntryKey`] if `key` is blank or contains newlines, or
    /// [`InstructionError::SessionEntryTooLarge`] if serialized JSON exceeds [`MAX_SESSION_ENTRY_BYTES`].
    pub fn put_session_entry(
        &mut self,
        key: impl Into<String>,
        value: Value,
    ) -> Result<(), InstructionError> {
        let key = key.into();
        if key.trim().is_empty() || key.contains(['\n', '\r']) {
            return Err(InstructionError::InvalidEntryKey(key));
        }
        let actual_bytes = serde_json::to_vec(&value).map_or(usize::MAX, |bytes| bytes.len());
        if actual_bytes > MAX_SESSION_ENTRY_BYTES {
            return Err(InstructionError::SessionEntryTooLarge {
                key,
                actual_bytes,
                max_bytes: MAX_SESSION_ENTRY_BYTES,
            });
        }
        self.session_entries.insert(key, value);
        Ok(())
    }

    /// Remove a session instruction entry by key, returning `true` if it was present.
    pub fn remove_session_entry(&mut self, key: &str) -> bool {
        self.session_entries.remove(key).is_some()
    }

    /// Return currently registered session entries.
    #[must_use]
    pub const fn session_entries(&self) -> &BTreeMap<String, Value> {
        &self.session_entries
    }

    /// Return the snapshot frozen at the start of the active prompt-cache epoch.
    #[must_use]
    pub const fn epoch_baseline(&self) -> Option<&InstructionSnapshot> {
        self.epoch_baseline.as_ref()
    }

    /// Return the most recently committed instruction snapshot.
    #[must_use]
    pub const fn current(&self) -> Option<&InstructionSnapshot> {
        self.current.as_ref()
    }

    /// Return the cache of successfully fetched remote instruction documents.
    #[must_use]
    pub const fn remote_cache(&self) -> &HashMap<String, InstructionDocument> {
        &self.remote_cache
    }

    /// Append active session entries (`api/<key>`) in sorted key order to `base`.
    #[must_use]
    pub fn with_session_entries(&self, base: &InstructionSnapshot) -> InstructionSnapshot {
        if self.session_entries.is_empty() {
            return base.clone();
        }
        let mut docs = Vec::with_capacity(base.documents.len() + self.session_entries.len());
        docs.extend(base.documents.iter().cloned());
        for (key, value) in &self.session_entries {
            let content = match value {
                Value::String(s) => s.clone(),
                other => serde_json::to_string_pretty(other).unwrap_or_default(),
            };
            let sha256 = sha256_hex(content.as_bytes());
            docs.push(InstructionDocument {
                source: format!("api/{key}"),
                origin: InstructionOrigin::SessionEntry,
                content,
                sha256,
            });
        }
        InstructionSnapshot::from_documents(docs, base.warnings.clone())
    }

    /// Compare `observed` (composed with active session entries) against committed state without
    /// mutating the tracker.
    #[must_use]
    pub fn check_staleness(&self, observed: &InstructionSnapshot) -> InstructionStatus {
        let composed = self.with_session_entries(observed);
        diff_snapshots(self.current.as_ref(), &composed)
    }

    /// Record `observed` instructions (updating `remote_cache`, `current`, and on initial baseline
    /// `epoch_baseline` without invalidating prior epoch prompt-cache baselines on updates).
    pub fn observe_and_commit(&mut self, observed: &InstructionSnapshot) -> InstructionStatus {
        for doc in &observed.documents {
            if doc.origin == InstructionOrigin::RemoteUrl {
                self.remote_cache.insert(doc.source.clone(), doc.clone());
            }
        }
        let composed = self.with_session_entries(observed);
        let status = diff_snapshots(self.current.as_ref(), &composed);
        match status {
            InstructionStatus::Initial => {
                self.epoch_baseline = Some(composed.clone());
                self.record_local_paths(&composed);
                self.current = Some(composed);
            }
            InstructionStatus::Stale(_) => {
                self.record_local_paths(&composed);
                self.current = Some(composed);
            }
            InstructionStatus::Fresh => {}
        }
        status
    }

    /// Fold the current committed state into a new epoch baseline (e.g. after compaction/revert)
    /// and reset nested-file claim tracking to only the active baseline local files.
    pub fn advance_epoch(&mut self) {
        self.epoch_baseline.clone_from(&self.current);
        self.injected_paths.clear();
        if let Some(cur) = self.current.clone() {
            self.record_local_paths(&cur);
        }
    }

    fn record_local_paths(&mut self, snapshot: &InstructionSnapshot) {
        for doc in &snapshot.documents {
            if doc.is_local_file() {
                self.injected_paths.insert(doc.source.clone());
            }
        }
    }

    /// Discover and claim previously un-injected instruction files between `project_root` and
    /// `target_file`'s directory (broadest ancestor to nearest). Repeated calls or files already
    /// in the active epoch are deduplicated until [`Self::advance_epoch`] resets the claim set.
    pub fn claim_nested_instructions(
        &mut self,
        target_file: &Path,
        project_root: &Path,
    ) -> Vec<InstructionDocument> {
        let canon_root = canonicalize_or_self(project_root);
        let Some(start_dir) = resolve_existing_dir_for_target(target_file) else {
            return Vec::new();
        };
        let canon_dir = canonicalize_or_self(&start_dir);
        if !canon_dir.starts_with(&canon_root) {
            return Vec::new();
        }

        let mut claimed = Vec::new();
        let mut ignored_warnings = Vec::new();
        for ancestor in ancestor_chain_ascending(&canon_dir, &canon_root) {
            if let Some(doc) = load_first_candidate_in_dir(
                &ancestor,
                InstructionOrigin::ProjectAncestor,
                DEFAULT_MAX_FILE_BYTES,
                &mut ignored_warnings,
            ) {
                if self.injected_paths.insert(doc.source.clone()) {
                    claimed.push(doc);
                }
            }
        }
        claimed
    }

    /// Fast synchronous check whether any tracked local instruction file has changed or vanished on disk.
    #[must_use]
    pub fn is_stale_on_disk(&self) -> bool {
        let Some(ref cur) = self.current else {
            return false;
        };
        cur.documents
            .iter()
            .filter(|doc| doc.is_local_file())
            .any(|doc| match fs::read(&doc.source) {
                Ok(bytes) => sha256_hex(&bytes) != doc.sha256,
                Err(_) => true,
            })
    }
}

fn diff_snapshots(
    previous: Option<&InstructionSnapshot>,
    next: &InstructionSnapshot,
) -> InstructionStatus {
    let Some(prev) = previous else {
        return InstructionStatus::Initial;
    };

    let prev_by_source: HashMap<&str, &InstructionDocument> = prev
        .documents
        .iter()
        .map(|doc| (doc.source.as_str(), doc))
        .collect();
    let next_sources: HashSet<&str> = next
        .documents
        .iter()
        .map(|doc| doc.source.as_str())
        .collect();

    let mut added = Vec::new();
    let mut changed = Vec::new();
    let mut removed = Vec::new();

    for prev_doc in &prev.documents {
        if !next_sources.contains(prev_doc.source.as_str()) {
            removed.push(prev_doc.source.clone());
        }
    }

    for next_doc in &next.documents {
        match prev_by_source.get(next_doc.source.as_str()) {
            None => added.push(next_doc.clone()),
            Some(prev_doc) if prev_doc.sha256 != next_doc.sha256 => {
                changed.push(InstructionChange {
                    source: next_doc.source.clone(),
                    previous_sha256: prev_doc.sha256.clone(),
                    current_sha256: next_doc.sha256.clone(),
                    previous_content: prev_doc.content.clone(),
                    current_content: next_doc.content.clone(),
                });
            }
            Some(_) => {}
        }
    }

    let delta = InstructionDelta {
        added,
        changed,
        removed,
    };
    if delta.is_empty() {
        InstructionStatus::Fresh
    } else {
        InstructionStatus::Stale(delta)
    }
}

fn canonicalize_or_self(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn resolve_stop_boundary(
    start: &Path,
    project_root: Option<&Path>,
    home_dir: Option<&Path>,
) -> PathBuf {
    if let Some(root) = project_root {
        let canon_root = canonicalize_or_self(root);
        if start.starts_with(&canon_root) {
            return canon_root;
        }
    }

    let mut cursor = Some(start);
    while let Some(dir) = cursor {
        if dir.join(".git").exists() {
            return dir.to_path_buf();
        }
        cursor = dir.parent();
    }

    if let Some(home) = home_dir {
        let canon_home = canonicalize_or_self(home);
        if start.starts_with(&canon_home) {
            return canon_home;
        }
    }

    start.to_path_buf()
}

fn ancestor_chain_ascending(start: &Path, stop: &Path) -> Vec<PathBuf> {
    let mut chain = Vec::new();
    let mut cursor = start.to_path_buf();
    loop {
        chain.push(cursor.clone());
        if cursor == stop {
            break;
        }
        let Some(parent) = cursor.parent() else {
            break;
        };
        if parent == cursor {
            break;
        }
        cursor = parent.to_path_buf();
        if !cursor.starts_with(stop) {
            break;
        }
    }
    chain.reverse();
    chain
}

fn resolve_existing_dir_for_target(target: &Path) -> Option<PathBuf> {
    if target.is_dir() {
        return Some(target.to_path_buf());
    }
    let mut cursor = target.parent()?;
    loop {
        if cursor.is_dir() {
            return Some(cursor.to_path_buf());
        }
        cursor = cursor.parent()?;
    }
}

fn candidate_canonical_paths(dir: &Path) -> HashSet<String> {
    let mut paths = HashSet::new();
    for name in INSTRUCTION_FILE_CANDIDATES {
        let candidate = dir.join(name);
        if candidate.is_file() {
            paths.insert(
                canonicalize_or_self(&candidate)
                    .to_string_lossy()
                    .into_owned(),
            );
        }
    }
    paths
}

fn load_first_candidate_in_dir(
    dir: &Path,
    origin: InstructionOrigin,
    max_file_bytes: usize,
    warnings: &mut Vec<String>,
) -> Option<InstructionDocument> {
    for name in INSTRUCTION_FILE_CANDIDATES {
        let candidate = dir.join(name);
        if candidate.is_file() {
            if let Some(doc) =
                read_local_instruction_file(&candidate, origin, max_file_bytes, warnings)
            {
                return Some(doc);
            }
        }
    }
    None
}

fn read_local_instruction_file(
    path: &Path,
    origin: InstructionOrigin,
    max_file_bytes: usize,
    warnings: &mut Vec<String>,
) -> Option<InstructionDocument> {
    let Ok(canon) = fs::canonicalize(path) else {
        debug!(path = %path.display(), "instruction path could not be canonicalized");
        return None;
    };
    if !canon.is_file() {
        return None;
    }
    let meta = match fs::metadata(&canon) {
        Ok(m) => m,
        Err(err) => {
            warnings.push(format!(
                "Skipped instruction `{}`: cannot read metadata ({err})",
                canon.display()
            ));
            return None;
        }
    };
    if meta.len() > u64::try_from(max_file_bytes).unwrap_or(u64::MAX) {
        warnings.push(format!(
            "Skipped instruction `{}`: size {} bytes exceeds limit of {max_file_bytes} bytes",
            canon.display(),
            meta.len()
        ));
        return None;
    }
    let bytes = match fs::read(&canon) {
        Ok(b) => b,
        Err(err) => {
            debug!(path = %canon.display(), error = %err, "instruction file skipped");
            return None;
        }
    };
    if bytes.contains(&0) {
        warnings.push(format!(
            "Skipped instruction `{}`: binary NUL bytes detected",
            canon.display()
        ));
        return None;
    }
    let content = match String::from_utf8(bytes) {
        Ok(text) => text,
        Err(err) => {
            warnings.push(format!(
                "Skipped instruction `{}`: invalid UTF-8 ({err})",
                canon.display()
            ));
            return None;
        }
    };
    let sha256 = sha256_hex(content.as_bytes());
    Some(InstructionDocument {
        source: canon.to_string_lossy().into_owned(),
        origin,
        content,
        sha256,
    })
}

fn is_http_url(raw: &str) -> bool {
    Url::parse(raw).is_ok_and(|url| matches!(url.scheme(), "http" | "https"))
}

fn is_loopback_url(url: &Url) -> bool {
    matches!(
        url.host_str(),
        Some("localhost" | "127.0.0.1" | "::1" | "[::1]")
    )
}

async fn fetch_remote_instruction(
    url_str: &str,
    timeout: Duration,
    max_remote_bytes: usize,
) -> Result<InstructionDocument, String> {
    let parsed = Url::parse(url_str).map_err(|err| format!("invalid URL: {err}"))?;
    let mut builder = reqwest::Client::builder().timeout(timeout);
    if is_loopback_url(&parsed) {
        builder = builder.no_proxy();
    }
    let client = builder
        .build()
        .map_err(|err| format!("client build failed: {err}"))?;

    let mut response = client
        .get(parsed)
        .send()
        .await
        .map_err(|err| format!("request failed: {err}"))?;
    let status = response.status();
    if !status.is_success() {
        return Err(format!("HTTP {status}"));
    }

    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|err| format!("stream read failed: {err}"))?
    {
        if body.len().saturating_add(chunk.len()) > max_remote_bytes {
            return Err(format!(
                "response exceeds limit of {max_remote_bytes} bytes"
            ));
        }
        body.extend_from_slice(&chunk);
    }

    if body.contains(&0) {
        return Err(String::from("response contains binary NUL bytes"));
    }
    let content =
        String::from_utf8(body).map_err(|err| format!("response is not valid UTF-8: {err}"))?;
    let sha256 = sha256_hex(content.as_bytes());
    Ok(InstructionDocument {
        source: url_str.to_string(),
        origin: InstructionOrigin::RemoteUrl,
        content,
        sha256,
    })
}

#[allow(clippy::too_many_arguments)]
fn collect_configured_local_files(
    source: &str,
    start: &Path,
    stop: &Path,
    home_dir: Option<&Path>,
    global_dir: Option<&Path>,
    include_global: bool,
    include_project: bool,
    warnings: &mut Vec<String>,
) -> Vec<PathBuf> {
    let expanded = if let Some(rest) = source
        .strip_prefix("~/")
        .or_else(|| source.strip_prefix("~\\"))
    {
        let Some(home) = home_dir else {
            warnings.push(format!(
                "Skipped instruction pattern `{source}`: home directory is unknown"
            ));
            return Vec::new();
        };
        home.join(rest).to_string_lossy().into_owned()
    } else {
        source.to_string()
    };

    let expanded_path = Path::new(&expanded);
    if expanded_path.is_absolute() {
        if !has_glob_meta(&expanded) {
            return fs::canonicalize(expanded_path)
                .ok()
                .filter(|p| p.is_file())
                .into_iter()
                .collect();
        }
        let Some((base_dir, rel_glob)) = split_absolute_glob(&expanded) else {
            warnings.push(format!(
                "Skipped instruction pattern `{source}`: invalid absolute glob"
            ));
            return Vec::new();
        };
        return scan_glob_under_dir(&base_dir, &rel_glob, warnings);
    }

    let search_roots: Vec<PathBuf> = if include_project {
        ancestor_chain_ascending(start, stop)
    } else if include_global {
        global_dir.into_iter().map(Path::to_path_buf).collect()
    } else {
        Vec::new()
    };

    let mut results = Vec::new();
    for root in search_roots {
        if has_glob_meta(&expanded) {
            let (base_dir, rel_glob) = split_relative_glob(&root, &expanded);
            results.extend(scan_glob_under_dir(&base_dir, &rel_glob, warnings));
        } else {
            let candidate = root.join(expanded_path);
            if let Ok(canon) = fs::canonicalize(candidate) {
                if canon.is_file() {
                    results.push(canon);
                }
            }
        }
    }
    results
}

fn has_glob_meta(pattern: &str) -> bool {
    pattern.contains(['*', '?', '[', '{'])
}

fn component_has_glob_meta(comp: &Component<'_>) -> bool {
    match comp {
        Component::Normal(os) => has_glob_meta(&os.to_string_lossy()),
        Component::Prefix(_) | Component::RootDir | Component::CurDir | Component::ParentDir => {
            false
        }
    }
}

fn split_absolute_glob(pattern: &str) -> Option<(PathBuf, String)> {
    let path = Path::new(pattern);
    let mut base = PathBuf::new();
    let mut rel_parts = Vec::new();
    let mut seen_glob = false;

    for comp in path.components() {
        if seen_glob || component_has_glob_meta(&comp) {
            seen_glob = true;
            rel_parts.push(comp.as_os_str().to_string_lossy().into_owned());
        } else {
            base.push(comp);
        }
    }

    if base.as_os_str().is_empty() || rel_parts.is_empty() {
        return None;
    }
    Some((base, rel_parts.join("/")))
}

fn split_relative_glob(root: &Path, pattern: &str) -> (PathBuf, String) {
    let normalized = pattern.replace('\\', "/");
    let mut base = root.to_path_buf();
    let mut rel_parts = Vec::new();
    let mut seen_glob = false;

    for seg in normalized.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seen_glob || has_glob_meta(seg) {
            seen_glob = true;
            rel_parts.push(seg);
        } else {
            base.push(seg);
        }
    }

    if rel_parts.is_empty() {
        (root.to_path_buf(), normalized)
    } else {
        (base, rel_parts.join("/"))
    }
}

fn compile_glob(pattern: &str) -> Result<GlobMatcher, globset::Error> {
    Ok(GlobBuilder::new(pattern)
        .literal_separator(true)
        .build()?
        .compile_matcher())
}

fn scan_glob_under_dir(
    base_dir: &Path,
    rel_glob: &str,
    warnings: &mut Vec<String>,
) -> Vec<PathBuf> {
    if !base_dir.is_dir() {
        return Vec::new();
    }
    let matcher = match compile_glob(rel_glob) {
        Ok(m) => m,
        Err(err) => {
            warnings.push(format!("Invalid instruction glob `{rel_glob}`: {err}"));
            return Vec::new();
        }
    };

    let Ok(canon_base) = fs::canonicalize(base_dir) else {
        return Vec::new();
    };

    let mut discovered = Vec::new();
    let skip_git = !rel_glob.contains(".git");
    let mut builder = WalkBuilder::new(&canon_base);
    builder
        .hidden(false)
        .git_ignore(false)
        .git_global(false)
        .git_exclude(false)
        .follow_links(false);
    if !rel_glob.contains("**") {
        builder.max_depth(Some(rel_glob.split('/').count()));
    }
    if skip_git {
        builder.filter_entry(|entry| entry.file_name() != ".git");
    }
    let walker = builder.build();

    for entry in walker.flatten() {
        if !entry.file_type().is_some_and(|ft| ft.is_file()) {
            continue;
        }
        let entry_path = entry.path();
        let Ok(rel) = entry_path.strip_prefix(&canon_base) else {
            continue;
        };
        let rel_slash = rel.to_string_lossy().replace('\\', "/");
        if matcher.is_match(&rel_slash) {
            if let Ok(canon_file) = fs::canonicalize(entry_path) {
                discovered.push(canon_file);
            }
        }
    }

    discovered.sort();
    discovered
}

fn compute_snapshot_fingerprint(documents: &[InstructionDocument]) -> String {
    let mut hasher = Sha256::new();
    for doc in documents {
        hasher.update(doc.source.as_bytes());
        hasher.update(b"\0");
        hasher.update(doc.sha256.as_bytes());
        hasher.update(b"\n");
    }
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn render_changed_document(change: &InstructionChange) -> String {
    let replacement = format!(
        "The instructions changed:\nInstructions from: {}\n{}",
        change.source, change.current_content
    );
    if let Some(hunks) =
        compute_line_unified_diff(&change.previous_content, &change.current_content, 3)
    {
        let diff_msg = format!(
            "The instructions from {} changed. Here's the diff:\n```diff\n{hunks}\n```",
            change.source
        );
        if diff_msg.len() < replacement.len() {
            return diff_msg;
        }
    }
    replacement
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DiffOp<'a> {
    Equal(&'a str),
    Delete(&'a str),
    Insert(&'a str),
}

fn compute_line_unified_diff(previous: &str, current: &str, context: usize) -> Option<String> {
    let old_lines: Vec<&str> = previous.lines().collect();
    let new_lines: Vec<&str> = current.lines().collect();
    let old_len = old_lines.len();
    let new_len = new_lines.len();

    if old_len.saturating_mul(new_len) > 250_000 {
        return None;
    }

    let stride = new_len + 1;
    let mut lcs = vec![0usize; (old_len + 1) * stride];
    for old_idx in (0..old_len).rev() {
        for new_idx in (0..new_len).rev() {
            lcs[old_idx * stride + new_idx] = if old_lines[old_idx] == new_lines[new_idx] {
                1 + lcs[(old_idx + 1) * stride + (new_idx + 1)]
            } else {
                lcs[(old_idx + 1) * stride + new_idx].max(lcs[old_idx * stride + (new_idx + 1)])
            };
        }
    }

    let mut ops = Vec::with_capacity(old_len + new_len);
    let (mut old_idx, mut new_idx) = (0usize, 0usize);
    while old_idx < old_len && new_idx < new_len {
        if old_lines[old_idx] == new_lines[new_idx] {
            ops.push(DiffOp::Equal(old_lines[old_idx]));
            old_idx += 1;
            new_idx += 1;
        } else if lcs[(old_idx + 1) * stride + new_idx] >= lcs[old_idx * stride + (new_idx + 1)] {
            ops.push(DiffOp::Delete(old_lines[old_idx]));
            old_idx += 1;
        } else {
            ops.push(DiffOp::Insert(new_lines[new_idx]));
            new_idx += 1;
        }
    }
    while old_idx < old_len {
        ops.push(DiffOp::Delete(old_lines[old_idx]));
        old_idx += 1;
    }
    while new_idx < new_len {
        ops.push(DiffOp::Insert(new_lines[new_idx]));
        new_idx += 1;
    }

    let mut old_pos = Vec::with_capacity(ops.len());
    let mut new_pos = Vec::with_capacity(ops.len());
    let (mut old_line, mut new_line) = (1usize, 1usize);
    for op in &ops {
        old_pos.push(old_line);
        new_pos.push(new_line);
        match op {
            DiffOp::Equal(_) => {
                old_line += 1;
                new_line += 1;
            }
            DiffOp::Delete(_) => old_line += 1,
            DiffOp::Insert(_) => new_line += 1,
        }
    }

    let change_indices: Vec<usize> = ops
        .iter()
        .enumerate()
        .filter_map(|(idx, op)| (!matches!(op, DiffOp::Equal(_))).then_some(idx))
        .collect();
    if change_indices.is_empty() {
        return None;
    }

    let mut ranges: Vec<(usize, usize)> = Vec::new();
    for idx in change_indices {
        let start = idx.saturating_sub(context);
        let end = (idx + context + 1).min(ops.len());
        if let Some(last) = ranges.last_mut() {
            if start <= last.1 {
                last.1 = last.1.max(end);
                continue;
            }
        }
        ranges.push((start, end));
    }

    let mut out = Vec::new();
    for (start, end) in ranges {
        let hunk_ops = &ops[start..end];
        let old_count = hunk_ops
            .iter()
            .filter(|op| matches!(op, DiffOp::Equal(_) | DiffOp::Delete(_)))
            .count();
        let new_count = hunk_ops
            .iter()
            .filter(|op| matches!(op, DiffOp::Equal(_) | DiffOp::Insert(_)))
            .count();
        let old_start = if old_count == 0 {
            old_pos[start].saturating_sub(1)
        } else {
            old_pos[start]
        };
        let new_start = if new_count == 0 {
            new_pos[start].saturating_sub(1)
        } else {
            new_pos[start]
        };
        out.push(format!(
            "@@ -{old_start},{old_count} +{new_start},{new_count} @@"
        ));
        for op in hunk_ops {
            match op {
                DiffOp::Equal(line) => out.push(format!(" {line}")),
                DiffOp::Delete(line) => out.push(format!("-{line}")),
                DiffOp::Insert(line) => out.push(format!("+{line}")),
            }
        }
    }

    Some(out.join("\n"))
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;
    use crate::prompts::system_prompt_breakdown;

    fn canon_string(path: &Path) -> String {
        fs::canonicalize(path)
            .expect("canonical path")
            .to_string_lossy()
            .into_owned()
    }

    #[tokio::test]
    async fn discovers_global_and_project_ancestors_with_nearest_precedence_and_agents_over_claude()
    {
        let dir = tempdir().expect("tempdir");
        let global_dir = dir.path().join("global_cfg");
        let proj = dir.path().join("repo");
        let sub = proj.join("crates").join("app");
        let sub_under_global = global_dir.join("nested");

        fs::create_dir_all(&global_dir).expect("global dir");
        fs::create_dir_all(proj.join(".git")).expect(".git");
        fs::create_dir_all(proj.join("crates")).expect("crates");
        fs::create_dir_all(&sub).expect("sub");
        fs::create_dir_all(&sub_under_global).expect("sub_under_global");

        fs::write(global_dir.join("AGENTS.md"), "global rule").expect("global");
        fs::write(proj.join("AGENTS.md"), "root agents rule").expect("root agents");
        fs::write(proj.join("CLAUDE.md"), "shadowed claude").expect("root claude");
        fs::write(proj.join("crates").join("CLAUDE.md"), "mid claude rule").expect("mid claude");
        fs::write(sub.join("AGENTS.md"), "nearest sub rule").expect("sub agents");

        let opts = InstructionLoadOptions::new(&sub).with_global_config_dir(&global_dir);
        let snap = load_instructions(&opts).await;

        let sources: Vec<&str> = snap.documents.iter().map(|d| d.source.as_str()).collect();
        let expected = vec![
            canon_string(&global_dir.join("AGENTS.md")),
            canon_string(&proj.join("AGENTS.md")),
            canon_string(&proj.join("crates").join("CLAUDE.md")),
            canon_string(&sub.join("AGENTS.md")),
        ];
        assert_eq!(sources, expected);
        assert_eq!(snap.documents[0].origin, InstructionOrigin::Global);
        assert_eq!(snap.documents[1].origin, InstructionOrigin::ProjectAncestor);

        // Even when cwd resides beneath global_config_dir, include_global(false) excludes global file.
        fs::write(sub_under_global.join("AGENTS.md"), "nested local").expect("nested");
        let no_global_opts = InstructionLoadOptions::new(&sub_under_global)
            .with_global_config_dir(&global_dir)
            .with_home_dir(&global_dir)
            .with_include_global(false);
        let no_global_snap = load_instructions(&no_global_opts).await;
        let no_global_sources: Vec<&str> = no_global_snap
            .documents
            .iter()
            .map(|d| d.source.as_str())
            .collect();
        assert_eq!(
            no_global_sources,
            vec![canon_string(&sub_under_global.join("AGENTS.md"))]
        );
    }

    #[tokio::test]
    async fn loads_configured_globs_tilde_and_remote_urls_with_fallback_cache() {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");

        let server = tokio::spawn(async move {
            for _ in 0..4 {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let mut req_buf = [0u8; 1024];
                let n = socket.read(&mut req_buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&req_buf[..n]);
                let resp = if req.contains("GET /rules.md ") {
                    let body = "Remote rule: verify all inputs.";
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/markdown\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                } else {
                    let body = "upstream error";
                    format!(
                        "HTTP/1.1 500 Internal Server Error\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                };
                let _ = socket.write_all(resp.as_bytes()).await;
            }
        });

        let dir = tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let proj = dir.path().join("proj");
        let sub = proj.join("sub");
        fs::create_dir_all(home.join("shared")).expect("home shared");
        fs::create_dir_all(proj.join(".git")).expect(".git");
        fs::create_dir_all(proj.join("docs")).expect("proj docs");
        fs::create_dir_all(sub.join("docs")).expect("sub docs");
        fs::create_dir_all(proj.join("abs_extra")).expect("abs extra");

        fs::write(home.join("shared").join("global-rule.md"), "tilde rule").expect("tilde");
        fs::write(proj.join("docs").join("a.md"), "root doc a").expect("root a");
        fs::write(sub.join("docs").join("b.md"), "sub doc b").expect("sub b");
        fs::write(proj.join("abs_extra").join("one.md"), "abs one").expect("abs");

        let ok_url = format!("http://{addr}/rules.md");
        let broken_url = format!("http://{addr}/broken.md");
        let mut cache = HashMap::new();
        cache.insert(
            broken_url.clone(),
            InstructionDocument {
                source: broken_url.clone(),
                origin: InstructionOrigin::RemoteUrl,
                content: String::from("last-known-good remote"),
                sha256: sha256_hex(b"last-known-good remote"),
            },
        );

        let abs_glob = proj
            .join("abs_extra")
            .join("*.md")
            .to_string_lossy()
            .into_owned();
        let opts = InstructionLoadOptions::new(&sub)
            .with_home_dir(&home)
            .with_configured_sources(vec![
                String::from("docs/*.md"),
                String::from("~/shared/*.md"),
                abs_glob,
                ok_url.clone(),
                broken_url.clone(),
            ])
            .with_previous_remote_cache(cache);

        let snap = load_instructions(&opts).await;
        server.abort();

        let expected_sources = vec![
            canon_string(&proj.join("docs").join("a.md")),
            canon_string(&sub.join("docs").join("b.md")),
            canon_string(&home.join("shared").join("global-rule.md")),
            canon_string(&proj.join("abs_extra").join("one.md")),
            ok_url,
            broken_url,
        ];
        let actual_sources: Vec<String> = snap.documents.iter().map(|d| d.source.clone()).collect();
        assert_eq!(actual_sources, expected_sources);
        assert_eq!(snap.documents[4].content, "Remote rule: verify all inputs.");
        assert_eq!(snap.documents[5].content, "last-known-good remote");
        assert!(
            snap.warnings.iter().any(|w| w.contains("HTTP 500")),
            "expected HTTP 500 fallback warning, got: {:?}",
            snap.warnings
        );
    }

    #[tokio::test]
    async fn injects_into_system_prompt_dynamic_tail_without_changing_cached_prefix() {
        let dir = tempdir().expect("tempdir");
        let proj = dir.path().join("proj");
        let sub = proj.join("pkg");
        fs::create_dir_all(proj.join(".git")).expect(".git");
        fs::create_dir_all(&sub).expect("sub");
        fs::write(proj.join("AGENTS.md"), "root instructions").expect("root");
        fs::write(sub.join("AGENTS.md"), "pkg instructions").expect("pkg");

        let snap = load_instructions(&InstructionLoadOptions::new(&sub)).await;

        let base_opts = BuildSystemPromptOptions {
            cwd: sub.to_string_lossy().into_owned(),
            ..Default::default()
        };
        let baseline = system_prompt_breakdown(&base_opts);

        let mut injected_opts = BuildSystemPromptOptions {
            cwd: sub.to_string_lossy().into_owned(),
            ..Default::default()
        };
        snap.inject_into_prompt_options(&mut injected_opts);
        let with_instructions = system_prompt_breakdown(&injected_opts);

        assert_eq!(
            baseline.cached_prefix_len,
            with_instructions.cached_prefix_len
        );
        assert_eq!(
            &baseline.assembled[..baseline.cached_prefix_len],
            &with_instructions.assembled[..with_instructions.cached_prefix_len]
        );

        let ctx_seg = with_instructions
            .segments
            .iter()
            .find(|seg| seg.name == "project-context")
            .expect("project-context segment present");
        let root_pos = ctx_seg
            .text
            .find("root instructions")
            .expect("root instructions rendered");
        let pkg_pos = ctx_seg
            .text
            .find("pkg instructions")
            .expect("pkg instructions rendered");
        assert!(
            root_pos < pkg_pos,
            "nearest file must follow broader ancestor"
        );
    }

    #[tokio::test]
    async fn tracks_staleness_renders_diff_or_replacement_and_advances_epoch() {
        let dir = tempdir().expect("tempdir");
        let proj = dir.path().join("proj");
        fs::create_dir_all(proj.join(".git")).expect(".git");
        let agents_file = proj.join("AGENTS.md");
        let original = (1..=30)
            .map(|n| format!("Rule {n}: keep invariant {n} intact."))
            .collect::<Vec<_>>()
            .join("\n");
        fs::write(&agents_file, &original).expect("write initial");

        let opts = InstructionLoadOptions::new(&proj);
        let first = load_instructions(&opts).await;
        let mut tracker = InstructionTracker::new();

        assert_eq!(
            tracker.observe_and_commit(&first),
            InstructionStatus::Initial
        );
        let baseline_fp = tracker
            .epoch_baseline()
            .expect("baseline present")
            .fingerprint
            .clone();
        assert!(!tracker.is_stale_on_disk());
        assert_eq!(
            tracker.observe_and_commit(&load_instructions(&opts).await),
            InstructionStatus::Fresh
        );

        let updated = original.replace(
            "Rule 15: keep invariant 15 intact.",
            "Rule 15: verify strict input bounds.",
        );
        fs::write(&agents_file, &updated).expect("modify AGENTS.md");
        assert!(tracker.is_stale_on_disk());

        let observed = load_instructions(&opts).await;
        let status = tracker.observe_and_commit(&observed);
        let InstructionStatus::Stale(delta) = status else {
            panic!("expected Stale delta, got {status:?}");
        };
        let rendered = delta.render_update().expect("rendered update");
        assert!(
            rendered.contains("```diff"),
            "expected unified diff: {rendered}"
        );
        assert!(rendered.contains("-Rule 15: keep invariant 15 intact."));
        assert!(rendered.contains("+Rule 15: verify strict input bounds."));
        assert!(!tracker.is_stale_on_disk());

        // Epoch baseline remains untouched until advance_epoch().
        assert_eq!(
            tracker.epoch_baseline().expect("baseline").fingerprint,
            baseline_fp
        );
        tracker.advance_epoch();
        assert_ne!(
            tracker.epoch_baseline().expect("new baseline").fingerprint,
            baseline_fp
        );
        assert_eq!(
            tracker.epoch_baseline().expect("synced").fingerprint,
            tracker.current().expect("current").fingerprint
        );

        // Removing the file yields a removed delta notice.
        fs::remove_file(&agents_file).expect("remove AGENTS.md");
        assert!(tracker.is_stale_on_disk());
        let removed_status = tracker.observe_and_commit(&load_instructions(&opts).await);
        let InstructionStatus::Stale(rem_delta) = removed_status else {
            panic!("expected removed Stale delta");
        };
        assert_eq!(rem_delta.removed.len(), 1);
        assert!(rem_delta
            .render_update()
            .expect("render removed")
            .contains("no longer apply."));
    }

    #[tokio::test]
    async fn claims_nested_subdirectory_instructions_once_per_epoch_and_enforces_session_entry_cap()
    {
        let dir = tempdir().expect("tempdir");
        let proj = dir.path().join("proj");
        let deep = proj.join("services").join("auth");
        let outside = dir.path().join("outside");
        fs::create_dir_all(proj.join(".git")).expect(".git");
        fs::create_dir_all(&deep).expect("deep");
        fs::create_dir_all(&outside).expect("outside");

        fs::write(proj.join("AGENTS.md"), "top rule").expect("top");
        fs::write(proj.join("services").join("AGENTS.md"), "services rule").expect("services");
        fs::write(deep.join("AGENTS.md"), "auth rule").expect("auth");
        fs::write(deep.join("handler.rs"), "pub fn check() {}").expect("handler");
        fs::write(outside.join("AGENTS.md"), "outside rule").expect("outside agents");
        fs::write(outside.join("secret.rs"), "").expect("outside rs");

        let mut tracker = InstructionTracker::new();
        let root_snap = load_instructions(&InstructionLoadOptions::new(&proj)).await;
        assert_eq!(
            tracker.observe_and_commit(&root_snap),
            InstructionStatus::Initial
        );

        let first_claim = tracker.claim_nested_instructions(&deep.join("handler.rs"), &proj);
        assert_eq!(
            first_claim
                .iter()
                .map(|d| d.content.as_str())
                .collect::<Vec<_>>(),
            vec!["services rule", "auth rule"]
        );

        // Duplicate read in same epoch yields nothing.
        assert!(tracker
            .claim_nested_instructions(&deep.join("handler.rs"), &proj)
            .is_empty());

        // Outside project root never leaks out-of-tree instructions.
        assert!(tracker
            .claim_nested_instructions(&outside.join("secret.rs"), &proj)
            .is_empty());

        // Post-compaction epoch advance resets ephemeral claims while retaining baseline root.
        tracker.advance_epoch();
        let after_compaction = tracker.claim_nested_instructions(&deep.join("handler.rs"), &proj);
        assert_eq!(
            after_compaction
                .iter()
                .map(|d| d.content.as_str())
                .collect::<Vec<_>>(),
            vec!["services rule", "auth rule"]
        );

        // Session entries: key validation, byte limit, delta propagation, and removal.
        let invalid = tracker.put_session_entry("  ", Value::String("bad".to_string()));
        assert!(matches!(invalid, Err(InstructionError::InvalidEntryKey(_))));

        let oversized = Value::String("x".repeat(MAX_SESSION_ENTRY_BYTES + 16));
        let too_big = tracker.put_session_entry("huge", oversized);
        assert!(matches!(
            too_big,
            Err(InstructionError::SessionEntryTooLarge { .. })
        ));

        tracker
            .put_session_entry("target", Value::String("staging-api".to_string()))
            .expect("valid entry");
        let after_put = tracker
            .observe_and_commit(&load_instructions(&InstructionLoadOptions::new(&proj)).await);
        let InstructionStatus::Stale(put_delta) = after_put else {
            panic!("expected Stale after session entry put");
        };
        assert_eq!(put_delta.added.len(), 1);
        assert_eq!(put_delta.added[0].source, "api/target");
        assert!(tracker
            .current()
            .expect("current")
            .render_initial()
            .contains("<context key=\"target\">\nstaging-api\n</context>"));

        assert!(tracker.remove_session_entry("target"));
        let after_rem = tracker
            .observe_and_commit(&load_instructions(&InstructionLoadOptions::new(&proj)).await);
        assert!(
            matches!(after_rem, InstructionStatus::Stale(d) if d.removed == vec!["api/target"])
        );
    }
}
