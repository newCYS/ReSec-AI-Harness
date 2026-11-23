//! Per-turn workspace snapshots, undo/redo, and revert diff data.
//!
//! Behavioural contract derived from `OpenCode` `session/revert.ts` and
//! `session/diff.ts`, reimplemented in Rust. Every object is a git-format
//! loose object in a caller-supplied, session-scoped directory; no git child
//! process is started and the user's git history is never modified.

#![forbid(unsafe_code)]

mod objects;
mod snapshot;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use resec_tools::diff::FileDiff;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use objects::ObjectStore;
use snapshot::{capture_snapshot, diff_snapshots, load_snapshot, restore_snapshot};

/// Version written into every snapshot manifest.
pub const CURRENT_REVERT_FORMAT: u32 = 1;

const MANIFEST_ENTRY: &str = "manifest";
const STATE_FILE: &str = "state.json";
const UNDO_FILE: &str = "undo.json";

/// A git object id (40 lowercase hexadecimal characters, SHA-1 format).
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
pub struct SnapshotId(String);

impl SnapshotId {
    /// Parse and validate a hexadecimal snapshot id.
    ///
    /// # Errors
    ///
    /// Returns [`RevertError::InvalidId`] when `value` is not exactly 40
    /// lowercase hexadecimal characters.
    pub fn parse(value: impl AsRef<str>) -> Result<Self, RevertError> {
        let value = value.as_ref();
        if value.len() != 40
            || !value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(RevertError::InvalidId {
                detail: value.to_string(),
            });
        }
        Ok(Self(value.to_string()))
    }

    /// The hexadecimal object id.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Wrap a digest produced internally by this module.
    pub(super) fn from_trusted_hex(value: String) -> Self {
        Self(value)
    }
}

impl FromStr for SnapshotId {
    type Err = RevertError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse(value)
    }
}

impl fmt::Display for SnapshotId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for SnapshotId {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let value = String::deserialize(deserializer)?;
        Self::parse(value).map_err(serde::de::Error::custom)
    }
}

/// Git file mode recorded for a snapshot entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotFileMode {
    /// Regular, non-executable file (`100644`).
    Regular,
    /// Executable file (`100755`).
    Executable,
    /// Symbolic link (`120000`).
    Symlink,
}

impl SnapshotFileMode {
    /// The git tree mode string for this entry.
    #[must_use]
    pub const fn as_git_mode(self) -> &'static str {
        match self {
            Self::Regular => "100644",
            Self::Executable => "100755",
            Self::Symlink => "120000",
        }
    }
}

/// One captured file: a slash-normalized path, its mode, blob id, and size.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotFile {
    /// Worktree-relative path using `/` separators.
    pub path: String,
    /// File mode at capture time.
    pub mode: SnapshotFileMode,
    /// Git blob object holding the file bytes (or link target).
    pub object: SnapshotId,
    /// Byte length of the blob payload.
    pub size: u64,
}

/// A versioned workspace manifest addressed by its root tree id.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceSnapshot {
    /// Root tree object id identifying this snapshot.
    pub id: SnapshotId,
    /// Manifest format version.
    pub version: u32,
    /// Path-sorted captured files.
    pub files: Vec<SnapshotFile>,
}

/// File-level view data stored with a staged revert.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevertState {
    /// Boundary message that opened the staged turn range.
    pub message_id: String,
    /// Snapshot of the workspace before the staged files were restored.
    pub original: Option<SnapshotId>,
    /// Diffs from the original snapshot to the restored worktree.
    pub files: Vec<FileDiff>,
    /// Exact paths staged for restoration, including unchanged paths.
    pub paths: Vec<String>,
    /// Whether the staged change has been committed by the host.
    pub committed: bool,
}

/// Paths actually changed by a restore.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RestoreReport {
    /// Paths written (including recreated deleted files).
    pub written: Vec<String>,
    /// Paths removed because the target snapshot does not contain them.
    pub deleted: Vec<String>,
}

/// Bounds applied while capturing a workspace.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevertLimits {
    /// Maximum number of captured entries.
    pub max_entries: usize,
    /// Maximum bytes in one file or symbolic link target.
    pub max_file_bytes: u64,
    /// Maximum total captured bytes.
    pub max_total_bytes: u64,
}

impl Default for RevertLimits {
    fn default() -> Self {
        Self {
            max_entries: 10_000,
            max_file_bytes: 64 * 1024 * 1024,
            max_total_bytes: 512 * 1024 * 1024,
        }
    }
}

/// Role of an in-session message used to locate a revert boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevertMessageRole {
    /// A user prompt; may be a staged boundary.
    User,
    /// An assistant step carrying per-turn snapshot data.
    Assistant,
}

/// One session message's recorded snapshot data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevertTurnRecord {
    /// Session message id.
    pub message_id: String,
    /// Whether the message is a user prompt or an assistant step.
    pub role: RevertMessageRole,
    /// Start snapshot recorded for an assistant step.
    pub start_snapshot: Option<SnapshotId>,
    /// Worktree-relative paths touched by the assistant step.
    pub files: Vec<String>,
}

/// Whether staging should restore and diff the planned file set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StageMode {
    /// Restore the recorded files and capture their diffs.
    RestoreFiles,
    /// Record only the original snapshot; touch no files.
    OriginalOnly,
}

/// A parsed revert slash command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevertCommand {
    /// Restore the previous snapshot.
    Undo,
    /// Re-apply the snapshot undone last.
    Redo,
}

/// Persisted undo/redo stacks.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UndoStack {
    /// Snapshots older than `current`, newest last.
    pub undo: Vec<SnapshotId>,
    /// Snapshot the worktree is currently at.
    pub current: Option<SnapshotId>,
    /// Undone snapshots, most recently undone last.
    pub redo: Vec<SnapshotId>,
}

/// Failures raised by the revert subsystem.
#[derive(Debug, thiserror::Error)]
pub enum RevertError {
    /// A configured capture bound was exceeded.
    #[error("revert limit exceeded ({limit}): {detail}")]
    Limit {
        /// Name of the bound.
        limit: String,
        /// Path or size that exceeded it.
        detail: String,
    },
    /// A path was not a safe worktree-relative path.
    #[error("unsafe snapshot path: {detail}")]
    InvalidPath {
        /// Why the path was rejected.
        detail: String,
    },
    /// An object id was malformed.
    #[error("invalid snapshot id: {detail}")]
    InvalidId {
        /// Offending id.
        detail: String,
    },
    /// An object or manifest was missing or malformed.
    #[error("snapshot {id} is invalid: {detail}")]
    InvalidSnapshot {
        /// Snapshot id being read.
        id: String,
        /// Validation failure.
        detail: String,
    },
    /// A manifest used an unsupported format version.
    #[error("unsupported snapshot format version {version} (current is {current})")]
    UnsupportedVersion {
        /// Version found in the manifest.
        version: u32,
        /// Version this build understands.
        current: u32,
    },
    /// A snapshot or state record was not found.
    #[error("snapshot {id} not found")]
    NotFound {
        /// Missing object id.
        id: String,
    },
    /// Directory walking failed.
    #[error("worktree walk failed: {detail}")]
    Walk {
        /// Walker error text.
        detail: String,
    },
    /// Filesystem operation failed.
    #[error("io error at {path}: {source}")]
    Io {
        /// Path involved in the failure.
        path: PathBuf,
        /// Underlying error.
        source: std::io::Error,
    },
    /// JSON serialization or parsing failed.
    #[error("revert metadata error: {detail}")]
    Metadata {
        /// Serialization failure text.
        detail: String,
    },
    /// The object store lies inside the worktree being captured.
    #[error("revert store {} lies inside the worktree", path.display())]
    StoreInsideWorktree {
        /// Store path.
        path: PathBuf,
    },
    /// A revert is already staged for this session.
    #[error("a revert is already staged for message {message_id}")]
    AlreadyStaged {
        /// Boundary message of the staged revert.
        message_id: String,
    },
    /// The requested boundary message was not recorded.
    #[error("unknown revert boundary message {message_id}")]
    UnknownMessageBoundary {
        /// Missing boundary message id.
        message_id: String,
    },
    /// An undo or redo stack was empty.
    #[error("revert stack is empty")]
    EmptyStack,
    /// A slash command was not recognized.
    #[error("invalid revert command: {detail}")]
    InvalidCommand {
        /// Offending command text.
        detail: String,
    },
}

/// Session-scoped store for snapshots, staged state, and undo stacks.
pub struct RevertStore {
    root: PathBuf,
    limits: RevertLimits,
}

impl RevertStore {
    /// Create a store rooted at `root` with default capture limits.
    ///
    /// The root must be outside the worktrees it captures; it is created on
    /// first capture. No git process is used.
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self::with_limits(root, RevertLimits::default())
    }

    /// Create a store rooted at `root` with explicit capture limits.
    #[must_use]
    pub fn with_limits(root: impl Into<PathBuf>, limits: RevertLimits) -> Self {
        Self {
            root: root.into(),
            limits,
        }
    }

    /// The private store root.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Capture the current worktree into a new immutable snapshot.
    ///
    /// # Errors
    ///
    /// Returns a [`RevertError`] when the store is inside `worktree`, the
    /// walk fails, a capture bound is exceeded, or object writing fails.
    pub fn capture(&self, worktree: &Path) -> Result<WorkspaceSnapshot, RevertError> {
        let objects = self.prepare(worktree)?;
        capture_snapshot(&objects, worktree, &self.limits)
    }

    /// Load a snapshot by its root tree id.
    ///
    /// # Errors
    ///
    /// Returns a [`RevertError`] when the object is missing, corrupt, or uses
    /// an unsupported manifest version.
    pub fn load(&self, id: &SnapshotId) -> Result<WorkspaceSnapshot, RevertError> {
        load_snapshot(&self.objects(), id)
    }

    /// Restore paths from `snapshot`, deleting paths absent from its manifest.
    ///
    /// An empty `paths` slice selects every path in the snapshot. Symbolic
    /// links in ancestor components are rejected; the file itself may be a
    /// symbolic link and is replaced, never followed.
    ///
    /// # Errors
    ///
    /// Returns a [`RevertError`] when validation, object reading, or a
    /// filesystem write fails.
    pub fn restore(
        &self,
        worktree: &Path,
        id: &SnapshotId,
        paths: &[String],
    ) -> Result<RestoreReport, RevertError> {
        let objects = self.objects();
        let snapshot = load_snapshot(&objects, id)?;
        restore_snapshot(&objects, worktree, &snapshot, paths)
    }

    /// Compute file-level diffs between two snapshots.
    ///
    /// An empty `paths` slice selects the union of both manifests. Binary or
    /// non-UTF-8 content yields a [`FileDiff`] with an empty patch.
    ///
    /// # Errors
    ///
    /// Returns a [`RevertError`] when either snapshot or a blob cannot be
    /// read.
    pub fn diff(
        &self,
        from: &SnapshotId,
        to: &SnapshotId,
        paths: &[String],
    ) -> Result<Vec<FileDiff>, RevertError> {
        let objects = self.objects();
        let from_snapshot = load_snapshot(&objects, from)?;
        let to_snapshot = load_snapshot(&objects, to)?;
        diff_snapshots(&objects, &from_snapshot, &to_snapshot, paths)
    }

    /// Validate a worktree-relative restore path against `worktree`.
    ///
    /// # Errors
    ///
    /// Returns [`RevertError::InvalidPath`] for absolute paths, `..`
    /// components, and paths crossing a symbolic link.
    pub fn validate_restore_path(
        &self,
        worktree: &Path,
        path: &str,
    ) -> Result<PathBuf, RevertError> {
        let key = snapshot::validate_relative_path(path)?;
        snapshot::safe_target_path(worktree, &key)
    }

    /// Stage a revert at `message_id` using recorded turn snapshots.
    ///
    /// # Errors
    ///
    /// Returns [`RevertError::AlreadyStaged`] when state already exists,
    /// [`RevertError::UnknownMessageBoundary`] when `message_id` is absent,
    /// or another [`RevertError`] for capture, restore, or diff failures.
    pub fn stage(
        &self,
        worktree: &Path,
        message_id: &str,
        turns: &[RevertTurnRecord],
        mode: StageMode,
    ) -> Result<RevertState, RevertError> {
        if let Some(existing) = self.state()? {
            return Err(RevertError::AlreadyStaged {
                message_id: existing.message_id,
            });
        }
        let boundary = turns
            .iter()
            .position(|record| {
                record.role == RevertMessageRole::User && record.message_id == message_id
            })
            .ok_or_else(|| RevertError::UnknownMessageBoundary {
                message_id: message_id.to_string(),
            })?;

        let original = self.capture(worktree)?;
        let mut planned: BTreeMap<String, SnapshotId> = BTreeMap::new();
        for record in turns.iter().skip(boundary.saturating_add(1)) {
            if record.role != RevertMessageRole::Assistant {
                continue;
            }
            let Some(start) = &record.start_snapshot else {
                continue;
            };
            for file in &record.files {
                let key = snapshot::validate_relative_path(file)?;
                planned.entry(key).or_insert_with(|| start.clone());
            }
        }

        let staged_paths: Vec<String> = planned.keys().cloned().collect();
        if mode == StageMode::RestoreFiles {
            let mut by_snapshot: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for (path, snapshot_id) in planned {
                by_snapshot
                    .entry(snapshot_id.to_string())
                    .or_default()
                    .push(path);
            }
            let objects = self.objects();
            for (snapshot_id, paths) in by_snapshot {
                let id = SnapshotId::parse(snapshot_id)?;
                let snapshot = load_snapshot(&objects, &id)?;
                restore_snapshot(&objects, worktree, &snapshot, &paths)?;
            }
        }

        let files = if mode == StageMode::RestoreFiles {
            let restored = self.capture(worktree)?;
            self.diff(&original.id, &restored.id, &staged_paths)?
        } else {
            Vec::new()
        };
        let state = RevertState {
            message_id: message_id.to_string(),
            original: Some(original.id),
            files,
            paths: if mode == StageMode::RestoreFiles {
                staged_paths
            } else {
                Vec::new()
            },
            committed: false,
        };
        self.write_state(&state)?;
        Ok(state)
    }

    /// Read the staged revert state, if any.
    ///
    /// # Errors
    ///
    /// Returns a [`RevertError`] when the state record is unreadable.
    pub fn state(&self) -> Result<Option<RevertState>, RevertError> {
        read_json(&self.state_path())
    }

    /// Restore the original files and remove the staged state.
    ///
    /// Returns `Ok(None)` when no revert is staged.
    ///
    /// # Errors
    ///
    /// Returns a [`RevertError`] when state, snapshot, or restore data is
    /// invalid.
    pub fn clear(&self, worktree: &Path) -> Result<Option<RestoreReport>, RevertError> {
        let Some(state) = self.state()? else {
            return Ok(None);
        };
        let mut report = RestoreReport::default();
        if let Some(original) = &state.original {
            self.load(original)?;
            if !state.paths.is_empty() {
                report = self.restore(worktree, original, &state.paths)?;
            }
        }
        match fs::remove_file(self.state_path()) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(RevertError::Io {
                    path: self.state_path(),
                    source: error,
                });
            }
        }
        Ok(Some(report))
    }

    /// Mark the staged revert as committed.
    ///
    /// Returns `Ok(None)` when no revert is staged.
    ///
    /// # Errors
    ///
    /// Returns a [`RevertError`] when the state record is unreadable or
    /// unwritable.
    pub fn commit(&self) -> Result<Option<RevertState>, RevertError> {
        let Some(mut state) = self.state()? else {
            return Ok(None);
        };
        if !state.committed {
            state.committed = true;
            self.write_state(&state)?;
        }
        Ok(Some(state))
    }

    /// Read the persisted undo stack.
    ///
    /// # Errors
    ///
    /// Returns a [`RevertError`] when the stack record is unreadable.
    pub fn undo_stack(&self) -> Result<UndoStack, RevertError> {
        Ok(read_json(&self.undo_path())?.unwrap_or_default())
    }

    /// Record a newly captured snapshot as the current undo position.
    ///
    /// New snapshots advance history and clear the redo stack.
    ///
    /// # Errors
    ///
    /// Returns a [`RevertError`] when the snapshot is invalid or the stack
    /// cannot be written.
    pub fn record_snapshot(&self, id: SnapshotId) -> Result<UndoStack, RevertError> {
        self.load(&id)?;
        let mut stack = self.undo_stack()?;
        if let Some(current) = stack.current.take() {
            if current != id {
                stack.undo.push(current);
            }
        }
        stack.current = Some(id);
        stack.redo.clear();
        self.write_undo_stack(&stack)?;
        Ok(stack)
    }

    /// Restore the previous snapshot and move the current one to the redo stack.
    ///
    /// # Errors
    ///
    /// Returns [`RevertError::EmptyStack`] when there is no previous snapshot,
    /// or another [`RevertError`] for restore failures.
    pub fn undo(&self, worktree: &Path) -> Result<RestoreReport, RevertError> {
        let mut stack = self.undo_stack()?;
        let current = stack.current.clone().ok_or(RevertError::EmptyStack)?;
        let target = stack.undo.pop().ok_or(RevertError::EmptyStack)?;
        let report = self.restore_between(worktree, &current, &target)?;
        stack.redo.push(current);
        stack.current = Some(target);
        self.write_undo_stack(&stack)?;
        Ok(report)
    }

    /// Restore the next undone snapshot and move it back to the undo stack.
    ///
    /// # Errors
    ///
    /// Returns [`RevertError::EmptyStack`] when nothing has been undone, or
    /// another [`RevertError`] for restore failures.
    pub fn redo(&self, worktree: &Path) -> Result<RestoreReport, RevertError> {
        let mut stack = self.undo_stack()?;
        let current = stack.current.clone().ok_or(RevertError::EmptyStack)?;
        let target = stack.redo.pop().ok_or(RevertError::EmptyStack)?;
        let report = self.restore_between(worktree, &current, &target)?;
        stack.undo.push(current);
        stack.current = Some(target);
        self.write_undo_stack(&stack)?;
        Ok(report)
    }

    fn restore_between(
        &self,
        worktree: &Path,
        from: &SnapshotId,
        to: &SnapshotId,
    ) -> Result<RestoreReport, RevertError> {
        let objects = self.objects();
        let source = load_snapshot(&objects, from)?;
        let target = load_snapshot(&objects, to)?;
        let mut paths = BTreeSet::new();
        paths.extend(source.files.iter().map(|file| file.path.clone()));
        paths.extend(target.files.iter().map(|file| file.path.clone()));
        let paths: Vec<String> = paths.into_iter().collect();
        restore_snapshot(&objects, worktree, &target, &paths)
    }

    fn prepare(&self, worktree: &Path) -> Result<ObjectStore, RevertError> {
        let worktree_root = fs::canonicalize(worktree).map_err(|source| RevertError::Io {
            path: worktree.to_path_buf(),
            source,
        })?;
        let absolute_root = if self.root.is_absolute() {
            self.root.clone()
        } else {
            std::env::current_dir()
                .map_err(|source| RevertError::Io {
                    path: PathBuf::from("."),
                    source,
                })?
                .join(&self.root)
        };
        let pre_create = resolve_nonexistent_canonical(&absolute_root)?;
        if pre_create.starts_with(&worktree_root) {
            return Err(RevertError::StoreInsideWorktree {
                path: self.root.clone(),
            });
        }
        fs::create_dir_all(&self.root).map_err(|source| RevertError::Io {
            path: self.root.clone(),
            source,
        })?;
        let store_root = fs::canonicalize(&self.root).map_err(|source| RevertError::Io {
            path: self.root.clone(),
            source,
        })?;
        if store_root.starts_with(&worktree_root) {
            return Err(RevertError::StoreInsideWorktree {
                path: self.root.clone(),
            });
        }
        Ok(self.objects())
    }

    fn objects(&self) -> ObjectStore {
        ObjectStore::new(self.root.clone())
    }

    fn state_path(&self) -> PathBuf {
        self.root.join(STATE_FILE)
    }

    fn undo_path(&self) -> PathBuf {
        self.root.join(UNDO_FILE)
    }

    fn write_state(&self, state: &RevertState) -> Result<(), RevertError> {
        write_json(&self.state_path(), state)
    }

    fn write_undo_stack(&self, stack: &UndoStack) -> Result<(), RevertError> {
        write_json(&self.undo_path(), stack)
    }
}

fn resolve_nonexistent_canonical(path: &Path) -> Result<PathBuf, RevertError> {
    let mut existing = PathBuf::new();
    for comp in path.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                existing.pop();
            }
            _ => existing.push(comp.as_os_str()),
        }
    }
    let mut suffix = Vec::new();
    while !existing.exists() {
        let Some(name) = existing.file_name().map(std::ffi::OsStr::to_os_string) else {
            break;
        };
        suffix.push(name);
        if !existing.pop() {
            break;
        }
    }
    let mut resolved = fs::canonicalize(&existing).map_err(|source| RevertError::Io {
        path: existing,
        source,
    })?;
    for segment in suffix.into_iter().rev() {
        resolved.push(segment);
    }
    Ok(resolved)
}

fn read_json<T: DeserializeOwned>(path: &Path) -> Result<Option<T>, RevertError> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(source) => {
            return Err(RevertError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
    };
    let value = serde_json::from_slice(&bytes).map_err(|error| RevertError::Metadata {
        detail: error.to_string(),
    })?;
    Ok(Some(value))
}

fn write_json<T: Serialize>(path: &Path, value: &T) -> Result<(), RevertError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|source| RevertError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    let bytes = serde_json::to_vec_pretty(value).map_err(|error| RevertError::Metadata {
        detail: error.to_string(),
    })?;
    fs::write(path, bytes).map_err(|source| RevertError::Io {
        path: path.to_path_buf(),
        source,
    })
}

/// Parse an exact `/undo` or `/redo` command.
///
/// # Errors
///
/// Returns [`RevertError::InvalidCommand`] for any other input.
pub fn parse_revert_command(input: &str) -> Result<RevertCommand, RevertError> {
    match input.trim() {
        "/undo" => Ok(RevertCommand::Undo),
        "/redo" => Ok(RevertCommand::Redo),
        other => Err(RevertError::InvalidCommand {
            detail: other.to_string(),
        }),
    }
}

/// Render a stable user-facing result line for a revert command.
#[must_use]
pub fn format_revert_result(command: RevertCommand, report: &RestoreReport) -> String {
    format!(
        "{label}: restored {written} file(s), deleted {deleted} file(s)",
        label = match command {
            RevertCommand::Undo => "Undone",
            RevertCommand::Redo => "Redone",
        },
        written = report.written.len(),
        deleted = report.deleted.len(),
    )
}
