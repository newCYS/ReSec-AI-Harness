//! Capture, restore, and file-level diff implementation.
//!
//! Snapshot manifests are JSON blobs behind a one-entry git tree. Paths are
//! slash-normalized, sorted, and validated before any restore touches disk.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Component, Path, PathBuf};

use ignore::WalkBuilder;
use resec_tools::diff::{create_unified_diff, DiffStatus, FileDiff};
use serde::{Deserialize, Serialize};

use super::objects::{ObjectStore, TreeEntry};
use super::{
    RestoreReport, RevertError, SnapshotFile, SnapshotFileMode, SnapshotId, WorkspaceSnapshot,
    CURRENT_REVERT_FORMAT, MANIFEST_ENTRY,
};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

#[derive(Debug, Serialize, Deserialize)]
struct Manifest {
    version: u32,
    files: Vec<SnapshotFile>,
}

/// Capture a bounded view of `worktree`.
pub(super) fn capture_snapshot(
    objects: &ObjectStore,
    worktree: &Path,
    limits: &super::RevertLimits,
) -> Result<WorkspaceSnapshot, RevertError> {
    let mut files = Vec::new();
    let mut total_bytes = 0u64;

    let mut walker = WalkBuilder::new(worktree);
    walker.hidden(false);
    walker.git_ignore(true);
    walker.ignore(true);
    walker.follow_links(false);
    walker.require_git(false);

    for entry in walker.build() {
        let entry = entry.map_err(|error| RevertError::Walk {
            detail: error.to_string(),
        })?;
        let path = entry.path();
        let Ok(relative) = path.strip_prefix(worktree) else {
            continue;
        };
        let Ok(key) = relative_path(relative) else {
            continue;
        };
        if key.is_empty()
            || key.split('/').any(|part| {
                part == ".git"
                    || (part.contains(".resec-revert-")
                        && Path::new(part)
                            .extension()
                            .is_some_and(|extension| extension.eq_ignore_ascii_case("tmp")))
            })
        {
            continue;
        }
        let Some(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_dir() {
            continue;
        }

        let (mode, bytes) = if file_type.is_symlink() {
            let target = fs::read_link(path).map_err(|source| RevertError::Io {
                path: path.to_path_buf(),
                source,
            })?;
            if fs::metadata(path).is_ok_and(|metadata| metadata.is_dir()) {
                continue;
            }
            if validate_link_target(&key, &target).is_err() {
                continue;
            }
            let target_text = target.to_string_lossy();
            let bytes = target_text.as_bytes().to_vec();
            (SnapshotFileMode::Symlink, bytes)
        } else if file_type.is_file() {
            let metadata = fs::metadata(path).map_err(|source| RevertError::Io {
                path: path.to_path_buf(),
                source,
            })?;
            if metadata.len() > limits.max_file_bytes {
                return Err(RevertError::Limit {
                    limit: "max_file_bytes".to_string(),
                    detail: key,
                });
            }
            let bytes = fs::read(path).map_err(|source| RevertError::Io {
                path: path.to_path_buf(),
                source,
            })?;
            (file_mode(&metadata), bytes)
        } else {
            continue;
        };

        let size = u64::try_from(bytes.len()).map_err(|_| RevertError::Limit {
            limit: "max_file_bytes".to_string(),
            detail: key.clone(),
        })?;
        if size > limits.max_file_bytes {
            return Err(RevertError::Limit {
                limit: "max_file_bytes".to_string(),
                detail: key,
            });
        }
        total_bytes = total_bytes
            .checked_add(size)
            .ok_or_else(|| RevertError::Limit {
                limit: "max_total_bytes".to_string(),
                detail: key.clone(),
            })?;
        if total_bytes > limits.max_total_bytes {
            return Err(RevertError::Limit {
                limit: "max_total_bytes".to_string(),
                detail: key,
            });
        }
        if files.len() >= limits.max_entries {
            return Err(RevertError::Limit {
                limit: "max_entries".to_string(),
                detail: key,
            });
        }

        let object = objects.write_blob(&bytes)?;
        files.push(SnapshotFile {
            path: key,
            mode,
            object,
            size,
        });
    }

    files.sort_by(|left, right| left.path.cmp(&right.path));
    let manifest = Manifest {
        version: CURRENT_REVERT_FORMAT,
        files,
    };
    let manifest_bytes = serde_json::to_vec(&manifest).map_err(|error| RevertError::Metadata {
        detail: error.to_string(),
    })?;
    let manifest_object = objects.write_blob(&manifest_bytes)?;
    let id = objects.write_tree(&[TreeEntry {
        mode: "100644".to_string(),
        name: MANIFEST_ENTRY.to_string(),
        object: manifest_object,
    }])?;
    Ok(WorkspaceSnapshot {
        id,
        version: CURRENT_REVERT_FORMAT,
        files: manifest.files,
    })
}

/// Load and validate a snapshot manifest by root tree id.
pub(super) fn load_snapshot(
    objects: &ObjectStore,
    id: &SnapshotId,
) -> Result<WorkspaceSnapshot, RevertError> {
    let tree = objects.read_tree(id)?;
    let manifest_entry = tree
        .iter()
        .find(|entry| entry.name == MANIFEST_ENTRY)
        .ok_or_else(|| RevertError::InvalidSnapshot {
            id: id.to_string(),
            detail: "root tree has no manifest entry".to_string(),
        })?;
    let bytes = objects.read_blob(&manifest_entry.object)?;
    let manifest: Manifest =
        serde_json::from_slice(&bytes).map_err(|error| RevertError::InvalidSnapshot {
            id: id.to_string(),
            detail: format!("invalid manifest: {error}"),
        })?;
    if manifest.version != CURRENT_REVERT_FORMAT {
        return Err(RevertError::UnsupportedVersion {
            version: manifest.version,
            current: CURRENT_REVERT_FORMAT,
        });
    }
    let mut previous: Option<&str> = None;
    for file in &manifest.files {
        validate_relative_path(&file.path)?;
        if previous.is_some_and(|value| value >= file.path.as_str()) {
            return Err(RevertError::InvalidSnapshot {
                id: id.to_string(),
                detail: "manifest paths are not strictly sorted".to_string(),
            });
        }
        previous = Some(&file.path);
        match file.mode {
            SnapshotFileMode::Regular
            | SnapshotFileMode::Executable
            | SnapshotFileMode::Symlink => {}
        }
    }
    Ok(WorkspaceSnapshot {
        id: id.clone(),
        version: manifest.version,
        files: manifest.files,
    })
}

/// Restore selected paths from `snapshot` into `worktree`.
pub(super) fn restore_snapshot(
    objects: &ObjectStore,
    worktree: &Path,
    snapshot: &WorkspaceSnapshot,
    paths: &[String],
) -> Result<RestoreReport, RevertError> {
    let by_path: HashMap<&str, &SnapshotFile> = snapshot
        .files
        .iter()
        .map(|file| (file.path.as_str(), file))
        .collect();
    let selected: BTreeSet<String> = if paths.is_empty() {
        snapshot
            .files
            .iter()
            .map(|file| file.path.clone())
            .collect()
    } else {
        paths
            .iter()
            .map(|path| validate_relative_path(path))
            .collect::<Result<BTreeSet<_>, _>>()?
    };

    let mut report = RestoreReport::default();
    for key in selected {
        let target = safe_target_path(worktree, &key)?;
        match by_path.get(key.as_str()) {
            Some(file) => {
                let bytes = objects.read_blob(&file.object)?;
                if bytes.len() != usize::try_from(file.size).unwrap_or(usize::MAX) {
                    return Err(RevertError::InvalidSnapshot {
                        id: snapshot.id.to_string(),
                        detail: format!("{} has an unexpected blob size", file.path),
                    });
                }
                match file.mode {
                    SnapshotFileMode::Regular | SnapshotFileMode::Executable => {
                        write_regular(&target, &bytes, file.mode)?;
                    }
                    SnapshotFileMode::Symlink => {
                        let link_text = std::str::from_utf8(&bytes).map_err(|_| {
                            RevertError::InvalidSnapshot {
                                id: snapshot.id.to_string(),
                                detail: format!("{} has a non-UTF-8 link target", file.path),
                            }
                        })?;
                        let link_target = Path::new(link_text);
                        validate_link_target(&key, link_target)?;
                        write_symlink(&target, link_target)?;
                    }
                }
                report.written.push(key);
            }
            None => {
                if remove_existing(&target)? {
                    report.deleted.push(key);
                }
            }
        }
    }
    Ok(report)
}

/// Compute file-level diffs for `paths`, or the union of both manifests when empty.
pub(super) fn diff_snapshots(
    objects: &ObjectStore,
    from: &WorkspaceSnapshot,
    to: &WorkspaceSnapshot,
    paths: &[String],
) -> Result<Vec<FileDiff>, RevertError> {
    let from_files: HashMap<&str, &SnapshotFile> = from
        .files
        .iter()
        .map(|file| (file.path.as_str(), file))
        .collect();
    let to_files: HashMap<&str, &SnapshotFile> = to
        .files
        .iter()
        .map(|file| (file.path.as_str(), file))
        .collect();
    let mut selected: BTreeSet<String> = BTreeSet::new();
    if paths.is_empty() {
        selected.extend(from.files.iter().map(|file| file.path.clone()));
        selected.extend(to.files.iter().map(|file| file.path.clone()));
    } else {
        for path in paths {
            selected.insert(validate_relative_path(path)?);
        }
    }

    let mut diffs = Vec::new();
    for key in selected {
        match (from_files.get(key.as_str()), to_files.get(key.as_str())) {
            (None, None) => {}
            (Some(before), Some(after)) => {
                if before.object == after.object && before.mode == after.mode {
                    continue;
                }
                let before_bytes = objects.read_blob(&before.object)?;
                let after_bytes = objects.read_blob(&after.object)?;
                diffs.push(text_diff(
                    &key,
                    &before_bytes,
                    &after_bytes,
                    DiffStatus::Modified,
                ));
            }
            (None, Some(after)) => {
                let after_bytes = objects.read_blob(&after.object)?;
                diffs.push(text_diff(&key, &[], &after_bytes, DiffStatus::Added));
            }
            (Some(before), None) => {
                let before_bytes = objects.read_blob(&before.object)?;
                diffs.push(text_diff(&key, &before_bytes, &[], DiffStatus::Deleted));
            }
        }
    }
    Ok(diffs)
}

/// Validate and normalize a slash-separated worktree-relative path.
pub(super) fn validate_relative_path(path: &str) -> Result<String, RevertError> {
    if path.is_empty()
        || path.contains('\0')
        || path.contains('\\')
        || path.contains(':')
        || path.starts_with('/')
    {
        return Err(RevertError::InvalidPath {
            detail: path.to_string(),
        });
    }
    let mut parts = Vec::new();
    for component in Path::new(path).components() {
        match component {
            Component::Normal(part) => {
                let text = part.to_str().ok_or_else(|| RevertError::InvalidPath {
                    detail: path.to_string(),
                })?;
                parts.push(text);
            }
            _ => {
                return Err(RevertError::InvalidPath {
                    detail: path.to_string(),
                });
            }
        }
    }
    if parts.is_empty() {
        return Err(RevertError::InvalidPath {
            detail: path.to_string(),
        });
    }
    Ok(parts.join("/"))
}

/// Resolve a validated key to a filesystem path, rejecting symlinked parents.
pub(super) fn safe_target_path(worktree: &Path, key: &str) -> Result<PathBuf, RevertError> {
    let parts: Vec<&str> = key.split('/').collect();
    let mut current = worktree.to_path_buf();
    for part in parts.iter().take(parts.len().saturating_sub(1)) {
        current.push(part);
        match fs::symlink_metadata(&current) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    return Err(RevertError::InvalidPath {
                        detail: format!("{key} crosses a symbolic link or non-directory"),
                    });
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(RevertError::Io {
                    path: current,
                    source,
                });
            }
        }
    }
    if let Some(last) = parts.last() {
        current.push(last);
    }
    Ok(current)
}

fn relative_path(path: &Path) -> Result<String, RevertError> {
    let mut parts = Vec::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => {
                parts.push(part.to_str().ok_or_else(|| RevertError::InvalidPath {
                    detail: path.display().to_string(),
                })?);
            }
            _ => {
                return Err(RevertError::InvalidPath {
                    detail: path.display().to_string(),
                });
            }
        }
    }
    Ok(parts.join("/"))
}

fn file_mode(metadata: &fs::Metadata) -> SnapshotFileMode {
    #[cfg(unix)]
    {
        if metadata.permissions().mode() & 0o111 != 0 {
            SnapshotFileMode::Executable
        } else {
            SnapshotFileMode::Regular
        }
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        SnapshotFileMode::Regular
    }
}

fn validate_link_target(key: &str, target: &Path) -> Result<(), RevertError> {
    let raw = target.to_string_lossy();
    if raw.is_empty() || raw.contains('\\') || raw.contains(':') || raw.starts_with('/') {
        return Err(RevertError::InvalidPath {
            detail: format!("link target for {key} escapes the worktree"),
        });
    }
    let base: Vec<&str> = key.split('/').collect();
    let mut resolved: Vec<&str> = base
        .iter()
        .take(base.len().saturating_sub(1))
        .copied()
        .collect();
    for component in target.components() {
        match component {
            Component::Normal(part) => {
                let text = part.to_str().ok_or_else(|| RevertError::InvalidPath {
                    detail: format!("link target for {key} is not UTF-8"),
                })?;
                resolved.push(text);
            }
            Component::ParentDir => {
                if resolved.pop().is_none() {
                    return Err(RevertError::InvalidPath {
                        detail: format!("link target for {key} escapes the worktree"),
                    });
                }
            }
            Component::CurDir => {}
            Component::Prefix(_) | Component::RootDir => {
                return Err(RevertError::InvalidPath {
                    detail: format!("link target for {key} is absolute"),
                });
            }
        }
    }
    if resolved.is_empty() {
        return Err(RevertError::InvalidPath {
            detail: format!("link target for {key} is empty"),
        });
    }
    Ok(())
}

fn text_diff(path: &str, before: &[u8], after: &[u8], status: DiffStatus) -> FileDiff {
    if before.contains(&0) || after.contains(&0) {
        return FileDiff {
            file: path.to_string(),
            patch: String::new(),
            additions: 0,
            deletions: 0,
            status,
        };
    }
    match (std::str::from_utf8(before), std::str::from_utf8(after)) {
        (Ok(before_text), Ok(after_text)) => {
            create_unified_diff(path, before_text, after_text, status)
        }
        _ => FileDiff {
            file: path.to_string(),
            patch: String::new(),
            additions: 0,
            deletions: 0,
            status,
        },
    }
}

fn write_regular(target: &Path, bytes: &[u8], mode: SnapshotFileMode) -> Result<(), RevertError> {
    let temp = temp_path(target)?;
    if let Some(parent) = temp.parent() {
        fs::create_dir_all(parent).map_err(|source| RevertError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    fs::write(&temp, bytes).map_err(|source| RevertError::Io {
        path: temp.clone(),
        source,
    })?;
    if mode == SnapshotFileMode::Executable {
        #[cfg(unix)]
        set_executable(&temp)?;
        #[cfg(not(unix))]
        set_executable(&temp);
    }
    remove_existing(target)?;
    fs::rename(&temp, target).map_err(|source| RevertError::Io {
        path: target.to_path_buf(),
        source,
    })?;
    Ok(())
}

fn write_symlink(target: &Path, link_text: &Path) -> Result<(), RevertError> {
    let temp = temp_path(target)?;
    if let Some(parent) = temp.parent() {
        fs::create_dir_all(parent).map_err(|source| RevertError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
    }
    create_symlink(link_text, &temp)?;
    remove_existing(target)?;
    fs::rename(&temp, target).map_err(|source| RevertError::Io {
        path: target.to_path_buf(),
        source,
    })?;
    Ok(())
}

#[cfg(unix)]
fn create_symlink(target: &Path, link: &Path) -> Result<(), RevertError> {
    std::os::unix::fs::symlink(target, link).map_err(|source| RevertError::Io {
        path: link.to_path_buf(),
        source,
    })
}

#[cfg(windows)]
fn create_symlink(target: &Path, link: &Path) -> Result<(), RevertError> {
    std::os::windows::fs::symlink_file(target, link).map_err(|source| RevertError::Io {
        path: link.to_path_buf(),
        source,
    })
}

#[cfg(not(any(unix, windows)))]
fn create_symlink(target: &Path, link: &Path) -> Result<(), RevertError> {
    Err(RevertError::InvalidPath {
        detail: format!("symbolic links are unsupported for {}", link.display()),
    })
}

#[cfg(unix)]
fn set_executable(path: &Path) -> Result<(), RevertError> {
    let mut permissions = fs::metadata(path)
        .map_err(|source| RevertError::Io {
            path: path.to_path_buf(),
            source,
        })?
        .permissions();
    permissions.set_mode(permissions.mode() | 0o111);
    fs::set_permissions(path, permissions).map_err(|source| RevertError::Io {
        path: path.to_path_buf(),
        source,
    })
}

#[cfg(not(unix))]
fn set_executable(path: &Path) {
    let _ = path;
}

fn remove_existing(path: &Path) -> Result<bool, RevertError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.is_dir() && !metadata.file_type().is_symlink() {
                return Err(RevertError::InvalidPath {
                    detail: format!("{} is a directory", path.display()),
                });
            }
            fs::remove_file(path).map_err(|source| RevertError::Io {
                path: path.to_path_buf(),
                source,
            })?;
            Ok(true)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(source) => Err(RevertError::Io {
            path: path.to_path_buf(),
            source,
        }),
    }
}

fn temp_path(target: &Path) -> Result<PathBuf, RevertError> {
    let name = target
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| RevertError::InvalidPath {
            detail: target.display().to_string(),
        })?;
    let unique = uuid::Uuid::new_v4().simple();
    let temporary = format!(".{name}.resec-revert-{unique}.tmp");
    Ok(target.with_file_name(temporary))
}
