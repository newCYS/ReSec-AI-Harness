//! Session branching, relocation, JSON bundle transfer, and static HTML export.
//!
//! Behavioural contract derived from `OpenCode` `session/move.ts` and
//! `session/transfer.ts`, backed by `resec-store` (`JSONL` trees and
//! rebuildable `SQLite` index) and `crate::export_html`.

#![forbid(unsafe_code)]

#[cfg(test)]
mod tests;

use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use resec_store::index::{IndexError, SessionIndex};
use resec_store::jsonl::{
    atomic_write_entries, format_iso_now, mint_session_id, read_jsonl_tolerant,
    validate_session_id, FsyncPolicy, JsonlSession, JsonlStoreError, SessionTreeIndex,
    CURRENT_SESSION_VERSION,
};
use resec_telemetry::rename_onto;
use resec_types::session::{CustomEntry, EntryBase, FileEntry, GitContext, SessionHeader};
use resec_types::JsonMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use uuid::Uuid;

use crate::export_html::{export_session_to_html, SessionExportData};

/// Version stamped into exported [`SessionBundle`] archives.
pub const SESSION_BUNDLE_VERSION: u32 = 1;

/// `custom` entry `customType` appended whenever a session moves between directories.
pub const SESSION_MOVED_CUSTOM_TYPE: &str = "session_moved";

const SECRET_PREFIXES: &[&str] = &[
    "github_pat_",
    "sk-ant-",
    "sk-proj-",
    "sk-or-v1-",
    "sk_live_",
    "glpat-",
    "xoxb-",
    "xoxp-",
    "ghp_",
    "gho_",
    "ghs_",
    "AIza",
    "AKIA",
    "ASIA",
    "sk-",
];

const PRESERVED_METADATA_KEYS: &[&str] = &[
    "type",
    "id",
    "parentId",
    "parentSession",
    "targetId",
    "fromId",
    "firstKeptEntryId",
    "role",
    "timestamp",
    "version",
    "customType",
    "formatVersion",
    "exportedAt",
];

/// Controls whether exported JSON bundles or HTML files strip secrets and workspace paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SanitizeMode {
    /// Keep all message content, tool payloads, and paths verbatim.
    #[default]
    PreserveAll,
    /// Replace known secret tokens with `[REDACTED]` and workspace paths with `<workspace>`.
    RedactSecretsAndPaths,
}

/// Controls how [`import_session_bundle`] handles an existing session id collision in the index.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ConflictPolicy {
    /// Fail with [`ForkMoveError::SessionIdExists`] when `bundle.header.id` is already indexed.
    #[default]
    RejectExisting,
    /// Mint a fresh `UUIDv7` session id and preserve the source id in `importedFromSession`.
    MintNewSessionId,
}

/// Errors returned by session fork, move, transfer bundle, and HTML export operations.
#[derive(Debug, Error)]
pub enum ForkMoveError {
    /// Filesystem I/O failure.
    #[error("session transfer I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// JSON serialization or deserialization failure.
    #[error("session transfer JSON error: {0}")]
    Json(#[from] serde_json::Error),
    /// Authoritative `JSONL` session store error.
    #[error("session JSONL error: {0}")]
    Jsonl(#[from] JsonlStoreError),
    /// Rebuildable `SQLite` session index error.
    #[error("session index error: {0}")]
    Index(#[from] IndexError),
    /// Target file path already exists and would be overwritten.
    #[error("destination session file already exists: {}", path.display())]
    DestinationExists {
        /// Existing destination file path.
        path: PathBuf,
    },
    /// Session id already exists in the index under [`ConflictPolicy::RejectExisting`].
    #[error("session id already exists in index: {session_id}")]
    SessionIdExists {
        /// Conflicting session id.
        session_id: String,
    },
    /// Target workspace directory does not exist or is not a directory.
    #[error("invalid target directory `{}`: {reason}", path.display())]
    InvalidTargetDirectory {
        /// Supplied target path.
        path: PathBuf,
        /// Failure cause.
        reason: String,
    },
    /// Bundle `formatVersion` does not match [`SESSION_BUNDLE_VERSION`].
    #[error("unsupported session bundle version {found} (supported: {supported})")]
    UnsupportedBundleVersion {
        /// Version encoded in the bundle.
        found: u32,
        /// Supported bundle format version.
        supported: u32,
    },
    /// Bundle structure failed validation.
    #[error("invalid session bundle: {reason}")]
    InvalidBundle {
        /// Validation failure message.
        reason: String,
    },
    /// Static HTML export failed.
    #[error("static HTML export failed: {reason}")]
    HtmlExport {
        /// Error detail returned by the HTML exporter or path conversion.
        reason: String,
    },
}

/// Input parameters for [`fork_session_at_message`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForkRequest {
    /// Existing authoritative `JSONL` session file.
    pub source_path: PathBuf,
    /// Entry id at which the branch terminates in the forked child session.
    pub from_entry_id: String,
    /// New `JSONL` file path for the forked child session (must not already exist).
    pub dest_path: PathBuf,
    /// Fsync durability policy for writing the forked file.
    pub fsync: FsyncPolicy,
}

/// Summary returned by [`fork_session_at_message`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForkResult {
    /// Newly minted `UUIDv7` id of the forked session.
    pub session_id: String,
    /// Source session id recorded in the fork's `parentSession` header field.
    pub parent_session_id: String,
    /// Entry id at which the fork was cut.
    pub forked_from_entry_id: String,
    /// Written child `JSONL` file path.
    pub dest_path: PathBuf,
    /// Total entries (messages plus carried labels) written to the forked session.
    pub entry_count: usize,
}

/// Input parameters for [`move_session`].
#[derive(Debug, Clone, PartialEq)]
pub struct MoveRequest {
    /// Existing authoritative `JSONL` session file.
    pub source_path: PathBuf,
    /// Existing destination workspace directory (`header.cwd` is updated to its normalized path).
    pub target_cwd: PathBuf,
    /// Optional new `JSONL` file path when also relocating the session file on disk.
    pub dest_session_path: Option<PathBuf>,
    /// Optional workspace identifier recorded in the `session_moved` audit entry.
    pub workspace_id: Option<String>,
    /// Optional replacement git metadata for the destination workspace.
    pub git: Option<GitContext>,
    /// Fsync durability policy for writing the updated session file.
    pub fsync: FsyncPolicy,
}

/// Summary returned by [`move_session`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MoveResult {
    /// Session id preserved across the move.
    pub session_id: String,
    /// Prior `header.cwd` value before relocation.
    pub previous_cwd: String,
    /// Normalized destination workspace path written to `header.cwd`.
    pub new_cwd: String,
    /// Original `JSONL` path provided in the request.
    pub source_path: PathBuf,
    /// Final `JSONL` path after the move completes.
    pub final_path: PathBuf,
    /// Entry id of the appended `session_moved` custom audit entry.
    pub audit_entry_id: String,
}

/// Portable JSON transfer archive produced by [`export_session_bundle`] and consumed by
/// [`import_session_bundle`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionBundle {
    /// Transfer bundle schema version ([`SESSION_BUNDLE_VERSION`]).
    pub format_version: u32,
    /// ISO-8601 UTC timestamp recorded at export time.
    pub exported_at: String,
    /// `true` when secrets and workspace paths were redacted during export.
    pub sanitized: bool,
    /// Authoritative session header metadata.
    pub header: SessionHeader,
    /// Ordered non-header `JSONL` entries.
    pub entries: Vec<FileEntry>,
}

/// Input parameters for [`import_session_bundle`] and [`import_session_bundle_from_file`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportRequest {
    /// Destination `JSONL` file path (must not already exist).
    pub dest_path: PathBuf,
    /// Optional replacement workspace directory (`header.cwd` is rebound when supplied).
    pub target_cwd: Option<PathBuf>,
    /// Strategy used if `bundle.header.id` already exists in the supplied `SessionIndex`.
    pub conflict_policy: ConflictPolicy,
    /// Fsync durability policy for writing the imported `JSONL` file.
    pub fsync: FsyncPolicy,
}

/// Summary returned by [`import_session_bundle`] and [`import_session_bundle_from_file`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportResult {
    /// Effective session id written into the imported header.
    pub session_id: String,
    /// Original session id present in the input bundle header.
    pub original_session_id: String,
    /// `true` when [`ConflictPolicy::MintNewSessionId`] reassigned the session id.
    pub reminted_id: bool,
    /// Written `JSONL` session file path.
    pub dest_path: PathBuf,
    /// Number of non-header entries written.
    pub entry_count: usize,
}

/// Input options for [`export_session_html`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HtmlExportOptions {
    /// Optional explicit output `.html` path (defaults to exporter's current-directory convention).
    pub output_path: Option<PathBuf>,
    /// Optional UI theme name resolved against `agent_dir` or bundled defaults.
    pub theme_name: Option<String>,
    /// Agent configuration root used for custom theme lookup.
    pub agent_dir: PathBuf,
    /// Whether to strip known secret tokens and workspace paths from embedded session JSON.
    pub sanitize: SanitizeMode,
    /// Optional assembled system prompt embedded in the exported viewer payload.
    pub system_prompt: Option<String>,
}

/// Forks the branch path ending at `req.from_entry_id` into a new `JSONL` session file and
/// optionally indexes it into `SessionIndex`.
///
/// # Errors
///
/// Returns [`ForkMoveError::DestinationExists`] if `req.dest_path` already exists,
/// [`ForkMoveError::Jsonl`] if opening or forking fails (for example unknown `from_entry_id`), or
/// [`ForkMoveError::Index`] if syncing the optional `SQLite` index fails.
pub fn fork_session_at_message(
    req: &ForkRequest,
    index: Option<&mut SessionIndex>,
) -> Result<ForkResult, ForkMoveError> {
    if path_occupied(&req.dest_path) {
        return Err(ForkMoveError::DestinationExists {
            path: req.dest_path.clone(),
        });
    }

    let (source, _) = JsonlSession::open(&req.source_path, req.fsync)?;
    let parent_session_id = source.header().id.clone();
    let forked = source.fork_to_file(&req.from_entry_id, &req.dest_path, req.fsync)?;
    let session_id = forked.header().id.clone();
    let entry_count = forked.entries().len();

    if let Some(idx) = index {
        idx.upsert_from_jsonl(&req.dest_path)?;
    }

    Ok(ForkResult {
        session_id,
        parent_session_id,
        forked_from_entry_id: req.from_entry_id.clone(),
        dest_path: req.dest_path.clone(),
        entry_count,
    })
}

/// Moves a session to an existing target workspace directory (`target_cwd`), optionally
/// relocating its `JSONL` file to `dest_session_path`, appending a `session_moved` audit entry,
/// and updating `SessionIndex` (including orphan-project pruning).
///
/// # Errors
///
/// Returns [`ForkMoveError::InvalidTargetDirectory`] if `req.target_cwd` does not exist or is not
/// a directory, [`ForkMoveError::DestinationExists`] if relocating to an already-existing
/// destination file, [`ForkMoveError::Jsonl`] if loading or atomic writing fails,
/// [`ForkMoveError::Io`] if removing the relocated source fails, or [`ForkMoveError::Index`] if
/// updating the `SQLite` index fails.
pub fn move_session(
    req: &MoveRequest,
    index: Option<&mut SessionIndex>,
) -> Result<MoveResult, ForkMoveError> {
    let new_cwd = normalize_directory(&req.target_cwd)?;
    let (source, _) = JsonlSession::open(&req.source_path, req.fsync)?;

    let final_path = req
        .dest_session_path
        .as_deref()
        .unwrap_or(&req.source_path)
        .to_path_buf();
    let relocating = !paths_refer_to_same_file(&req.source_path, &final_path);
    if relocating && path_occupied(&final_path) {
        return Err(ForkMoveError::DestinationExists { path: final_path });
    }

    let mut header = source.header().clone();
    let mut entries = source.entries().to_vec();
    let previous_cwd = header.cwd.clone();
    let cwd_changed = cwd_differs(&previous_cwd, &new_cwd);
    header.cwd.clone_from(&new_cwd);

    if let Some(git) = &req.git {
        header.git = Some(git.clone());
    } else if cwd_changed {
        header.git = None;
    }

    let audit_entry_id = mint_unique_entry_id(&entries);
    let audit_data = serde_json::json!({
        "previousCwd": previous_cwd,
        "newCwd": new_cwd,
        "workspaceId": req.workspace_id,
    });
    entries.push(FileEntry::Custom {
        payload: CustomEntry {
            custom_type: SESSION_MOVED_CUSTOM_TYPE.to_string(),
            data: Some(audit_data),
            rest: JsonMap::new(),
        },
        base: EntryBase {
            id: Some(audit_entry_id.clone()),
            parent_id: source.leaf_id().map(str::to_string),
            timestamp: Some(format_iso_now()),
            rest: JsonMap::new(),
        },
    });

    atomic_write_entries(&final_path, &header, &entries, req.fsync)?;
    if relocating {
        fs::remove_file(&req.source_path)?;
    }

    if let Some(idx) = index {
        idx.upsert_from_jsonl(&final_path)?;
    }

    Ok(MoveResult {
        session_id: header.id,
        previous_cwd,
        new_cwd,
        source_path: req.source_path.clone(),
        final_path,
        audit_entry_id,
    })
}

/// Loads `session_path` tolerantly and packages it into an in-memory [`SessionBundle`].
///
/// # Errors
///
/// Returns [`ForkMoveError::Jsonl`] if loading or migrating the source `JSONL` file fails, or
/// [`ForkMoveError::Json`] if sanitization serialization fails.
pub fn export_session_bundle(
    session_path: &Path,
    sanitize: SanitizeMode,
) -> Result<SessionBundle, ForkMoveError> {
    let report = read_jsonl_tolerant(session_path)?;
    let mut header = report.header;
    let mut entries = report.entries;
    let sanitized = sanitize == SanitizeMode::RedactSecretsAndPaths;
    if sanitized {
        redact_session(&mut header, &mut entries)?;
    }

    Ok(SessionBundle {
        format_version: SESSION_BUNDLE_VERSION,
        exported_at: format_iso_now(),
        sanitized,
        header,
        entries,
    })
}

/// Exports `session_path` as a pretty-printed JSON [`SessionBundle`] file using an atomic sibling
/// write and rename.
///
/// # Errors
///
/// Returns [`ForkMoveError::Jsonl`], [`ForkMoveError::Json`], or [`ForkMoveError::Io`] on read,
/// encoding, sync, or rename failures.
pub fn export_session_bundle_to_file(
    session_path: &Path,
    dest_path: &Path,
    sanitize: SanitizeMode,
) -> Result<SessionBundle, ForkMoveError> {
    let bundle = export_session_bundle(session_path, sanitize)?;
    let mut encoded = serde_json::to_vec_pretty(&bundle)?;
    encoded.push(b'\n');

    atomic_write_bytes(dest_path, &encoded)?;
    Ok(bundle)
}

/// Validates `bundle` and writes an authoritative `JSONL` session file to `req.dest_path`,
/// optionally indexing it into `SessionIndex`.
///
/// # Errors
///
/// Returns [`ForkMoveError::UnsupportedBundleVersion`] for unknown bundle versions,
/// [`ForkMoveError::InvalidBundle`] for invalid headers or embedded header entries,
/// [`ForkMoveError::DestinationExists`] if `req.dest_path` exists,
/// [`ForkMoveError::InvalidTargetDirectory`] if `req.target_cwd` is not a valid directory,
/// [`ForkMoveError::SessionIdExists`] under [`ConflictPolicy::RejectExisting`], or underlying
/// `JSONL` / `SQLite` errors.
pub fn import_session_bundle(
    bundle: &SessionBundle,
    req: &ImportRequest,
    index: Option<&mut SessionIndex>,
) -> Result<ImportResult, ForkMoveError> {
    if bundle.format_version != SESSION_BUNDLE_VERSION {
        return Err(ForkMoveError::UnsupportedBundleVersion {
            found: bundle.format_version,
            supported: SESSION_BUNDLE_VERSION,
        });
    }
    validate_session_id(&bundle.header.id)?;
    if bundle
        .entries
        .iter()
        .any(|entry| matches!(entry, FileEntry::Header { .. }))
    {
        return Err(ForkMoveError::InvalidBundle {
            reason: "bundle entries must not contain a header record".to_string(),
        });
    }
    if path_occupied(&req.dest_path) {
        return Err(ForkMoveError::DestinationExists {
            path: req.dest_path.clone(),
        });
    }

    let mut header = bundle.header.clone();
    header.version = Some(CURRENT_SESSION_VERSION);
    let original_session_id = header.id.clone();

    if let Some(target_cwd) = &req.target_cwd {
        let new_cwd = normalize_directory(target_cwd)?;
        if cwd_differs(&header.cwd, &new_cwd) {
            header.git = None;
        }
        header.cwd = new_cwd;
    }

    let id_exists = match index.as_ref() {
        Some(idx) => idx.get_session(&header.id)?.is_some(),
        None => false,
    };
    let mut reminted_id = false;
    if id_exists {
        match req.conflict_policy {
            ConflictPolicy::RejectExisting => {
                return Err(ForkMoveError::SessionIdExists {
                    session_id: original_session_id,
                });
            }
            ConflictPolicy::MintNewSessionId => {
                let mut new_id = mint_session_id();
                while new_id == original_session_id {
                    new_id = mint_session_id();
                }
                header.id = new_id;
                header.rest.insert(
                    "importedFromSession".to_string(),
                    Value::String(original_session_id.clone()),
                );
                reminted_id = true;
            }
        }
    }

    atomic_write_entries(&req.dest_path, &header, &bundle.entries, req.fsync)?;
    if let Some(idx) = index {
        idx.upsert_from_jsonl(&req.dest_path)?;
    }

    Ok(ImportResult {
        session_id: header.id,
        original_session_id,
        reminted_id,
        dest_path: req.dest_path.clone(),
        entry_count: bundle.entries.len(),
    })
}

/// Reads a JSON [`SessionBundle`] from `bundle_path` and imports it via [`import_session_bundle`].
///
/// # Errors
///
/// Returns [`ForkMoveError::Io`] if reading `bundle_path` fails, [`ForkMoveError::Json`] if
/// decoding the bundle fails, or any validation/persistence error from [`import_session_bundle`].
pub fn import_session_bundle_from_file(
    bundle_path: &Path,
    req: &ImportRequest,
    index: Option<&mut SessionIndex>,
) -> Result<ImportResult, ForkMoveError> {
    let bytes = fs::read(bundle_path)?;
    let bundle: SessionBundle = serde_json::from_slice(&bytes)?;
    import_session_bundle(&bundle, req, index)
}

/// Exports `session_path` into a standalone viewer HTML file via [`export_session_to_html`].
///
/// Returns the written output path string reported by the HTML exporter.
///
/// # Errors
///
/// Returns [`ForkMoveError::Jsonl`], [`ForkMoveError::Json`], [`ForkMoveError::Io`] (when
/// creating parent directories), or [`ForkMoveError::HtmlExport`] when UTF-8 path conversion,
/// theme resolution, or HTML file writing fails.
pub fn export_session_html(
    session_path: &Path,
    opts: &HtmlExportOptions,
) -> Result<String, ForkMoveError> {
    let report = read_jsonl_tolerant(session_path)?;
    let mut header = report.header;
    let mut entries = report.entries;
    let system_prompt = if opts.sanitize == SanitizeMode::RedactSecretsAndPaths {
        let cwd_variants = collect_cwd_variants(&header.cwd);
        redact_session(&mut header, &mut entries)?;
        opts.system_prompt
            .as_deref()
            .map(|prompt| redact_text(prompt, &cwd_variants))
    } else {
        opts.system_prompt.clone()
    };

    let leaf_id = SessionTreeIndex::build(&entries).default_leaf(&entries);
    let header_value = serde_json::to_value(FileEntry::Header { header })?;
    let entry_values: Vec<Value> = entries
        .iter()
        .map(serde_json::to_value)
        .collect::<Result<_, _>>()?;
    let data = SessionExportData {
        header: header_value,
        entries: entry_values,
        leaf_id,
        system_prompt,
        tools: None,
        rendered_tools: None,
    };

    let output_str = opts
        .output_path
        .as_deref()
        .map(|path| {
            let path_str = path.to_str().ok_or_else(|| ForkMoveError::HtmlExport {
                reason: format!("output path is not valid UTF-8: {}", path.display()),
            })?;
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() {
                    fs::create_dir_all(parent)?;
                }
            }
            Ok::<_, ForkMoveError>(path_str)
        })
        .transpose()?;

    export_session_to_html(
        &data,
        opts.theme_name.as_deref(),
        &opts.agent_dir,
        session_path,
        output_str,
    )
    .map_err(|err| ForkMoveError::HtmlExport {
        reason: err.to_string(),
    })
}

fn normalize_directory(path: &Path) -> Result<String, ForkMoveError> {
    let metadata = fs::metadata(path).map_err(|err| ForkMoveError::InvalidTargetDirectory {
        path: path.to_path_buf(),
        reason: err.to_string(),
    })?;
    if !metadata.is_dir() {
        return Err(ForkMoveError::InvalidTargetDirectory {
            path: path.to_path_buf(),
            reason: "target path is not a directory".to_string(),
        });
    }
    let canonical =
        fs::canonicalize(path).map_err(|err| ForkMoveError::InvalidTargetDirectory {
            path: path.to_path_buf(),
            reason: err.to_string(),
        })?;
    Ok(normalize_cwd_string(&strip_windows_verbatim_prefix(
        &canonical,
    )))
}

fn strip_windows_verbatim_prefix(path: &Path) -> String {
    let raw = path.to_string_lossy();
    if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
        return format!(r"\\{unc}");
    }
    if let Some(stripped) = raw.strip_prefix(r"\\?\") {
        return stripped.to_string();
    }
    raw.into_owned()
}

fn normalize_cwd_string(raw: &str) -> String {
    let replaced = raw.trim().replace('\\', "/");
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

fn path_occupied(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

fn cwd_differs(previous_cwd: &str, normalized_new_cwd: &str) -> bool {
    normalize_cwd_string(&strip_windows_verbatim_prefix(Path::new(previous_cwd)))
        != normalized_new_cwd
}

fn paths_refer_to_same_file(left: &Path, right: &Path) -> bool {
    if left == right {
        return true;
    }
    if fs::symlink_metadata(right).is_ok_and(|meta| meta.file_type().is_symlink()) {
        return false;
    }
    match (fs::canonicalize(left), fs::canonicalize(right)) {
        (Ok(left_canon), Ok(right_canon)) => left_canon == right_canon,
        _ => false,
    }
}

fn mint_unique_entry_id(entries: &[FileEntry]) -> String {
    let existing: HashSet<&str> = entries.iter().filter_map(FileEntry::id).collect();
    for _ in 0..100 {
        let candidate = Uuid::new_v4().simple().to_string()[..8].to_string();
        if !existing.contains(candidate.as_str()) {
            return candidate;
        }
    }
    Uuid::new_v4().to_string()
}

fn atomic_write_bytes(dest_path: &Path, bytes: &[u8]) -> Result<(), ForkMoveError> {
    if let Some(parent) = dest_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let temp_path = unique_temp_path(dest_path);
    let write_res = (|| -> Result<(), ForkMoveError> {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&temp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        rename_onto(&temp_path, dest_path)?;
        Ok(())
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    write_res
}

fn unique_temp_path(target: &Path) -> PathBuf {
    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    let stem = target
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("bundle");
    let pid = std::process::id();
    let nonce = &Uuid::new_v4().simple().to_string()[..8];
    parent.join(format!(".{stem}.{pid}.{nonce}.tmp"))
}

fn redact_session(
    header: &mut SessionHeader,
    entries: &mut Vec<FileEntry>,
) -> Result<(), ForkMoveError> {
    let cwd_variants = collect_cwd_variants(&header.cwd);
    let mut header_val = serde_json::to_value(&*header)?;
    redact_value(&mut header_val, None, &cwd_variants);
    *header = serde_json::from_value(header_val)?;

    let mut entries_val = serde_json::to_value(&*entries)?;
    redact_value(&mut entries_val, None, &cwd_variants);
    *entries = serde_json::from_value(entries_val)?;
    Ok(())
}

fn collect_cwd_variants(cwd: &str) -> Vec<String> {
    let trimmed = cwd.trim();
    if trimmed.is_empty() || trimmed == "." || trimmed == "/" || trimmed == r"\" {
        return Vec::new();
    }
    let unprefixed = if let Some(unc) = trimmed.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else if let Some(stripped) = trimmed.strip_prefix(r"\\?\") {
        stripped.to_string()
    } else {
        trimmed.to_string()
    };

    let mut candidates = Vec::new();
    for raw in [trimmed, unprefixed.as_str()] {
        push_path_variant(&mut candidates, raw);
        let forward = raw.replace('\\', "/");
        push_path_variant(&mut candidates, &forward);
        let backward = forward.replace('/', r"\");
        push_path_variant(&mut candidates, &backward);
    }
    candidates.sort_by(|left, right| right.len().cmp(&left.len()).then_with(|| left.cmp(right)));
    candidates.dedup();
    candidates
}

fn push_path_variant(target: &mut Vec<String>, candidate: &str) {
    let trimmed = candidate.trim_end_matches(['/', '\\']);
    let bytes = trimmed.as_bytes();
    let is_bare_drive = bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
    if trimmed.len() >= 2 && !is_bare_drive {
        target.push(trimmed.to_string());
    }
}

fn redact_value(value: &mut Value, field_key: Option<&str>, cwd_variants: &[String]) {
    match value {
        Value::String(text) => {
            if field_key.is_some_and(|key| PRESERVED_METADATA_KEYS.contains(&key)) {
                return;
            }
            *text = redact_text(text, cwd_variants);
        }
        Value::Array(items) => {
            for item in items {
                redact_value(item, None, cwd_variants);
            }
        }
        Value::Object(map) => {
            for (key, item) in map.iter_mut() {
                redact_value(item, Some(key.as_str()), cwd_variants);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

fn redact_text(input: &str, cwd_variants: &[String]) -> String {
    let mut with_paths = input.to_string();
    for variant in cwd_variants {
        if !variant.is_empty() && with_paths.contains(variant.as_str()) {
            with_paths = with_paths.replace(variant.as_str(), "<workspace>");
        }
    }
    redact_secrets(&with_paths)
}

fn redact_secrets(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut idx = 0usize;
    let bytes = input.as_bytes();

    while idx < input.len() {
        let rest = &input[idx..];
        let prev = if idx == 0 {
            None
        } else {
            input[..idx].chars().next_back()
        };
        let at_boundary =
            prev.is_none_or(|ch| !(ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-')));

        if at_boundary && (rest.starts_with("Bearer") || rest.starts_with("BEARER")) {
            let ws_len = rest[6..]
                .bytes()
                .take_while(|&b| b == b' ' || b == b'\t')
                .count();
            if ws_len > 0 {
                let after_bearer = &rest[6 + ws_len..];
                let token_len = after_bearer
                    .find(|ch: char| ch.is_whitespace() || matches!(ch, '"' | '\'' | ',' | ';'))
                    .unwrap_or(after_bearer.len());
                if token_len > 0 {
                    out.push_str(&rest[..6 + ws_len]);
                    out.push_str("[REDACTED]");
                    idx += 6 + ws_len + token_len;
                    continue;
                }
            }
        }

        if at_boundary {
            if let Some(prefix_len) = matching_secret_prefix(rest) {
                let after_prefix = &rest[prefix_len..];
                let token_len = after_prefix
                    .find(|ch: char| {
                        !(ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.' | '/' | '+'))
                    })
                    .unwrap_or(after_prefix.len());
                if token_len >= 3 {
                    out.push_str("[REDACTED]");
                    idx += prefix_len + token_len;
                    continue;
                }
            }
        }

        let Some(ch) = rest.chars().next() else {
            break;
        };
        let step = ch.len_utf8().max(usize::from(bytes[idx] != 0));
        out.push(ch);
        idx += step;
    }

    out
}

fn matching_secret_prefix(text: &str) -> Option<usize> {
    SECRET_PREFIXES
        .iter()
        .find_map(|prefix| text.starts_with(prefix).then_some(prefix.len()))
}
