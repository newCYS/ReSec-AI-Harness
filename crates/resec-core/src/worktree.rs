//! Managed Git worktree lifecycle scoped to a single repository and managed directory.

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use resec_config::WorktreeConfig;
use resec_perm::{expand_user_path, lexical_normalize, path_inside, real_path, really_inside};
use resec_sandbox::process::{Process, StdinMode};

use crate::vcs::{run_git_command, vcs_info, VcsError};

const START_COMMAND_TIMEOUT: Duration = Duration::from_secs(60);
const START_COMMAND_STDOUT_CAP: usize = 1024 * 1024;
const START_COMMAND_STDERR_CAP: usize = 256 * 1024;

/// Failures raised while listing, creating, resetting, or removing managed worktrees.
#[derive(Debug, thiserror::Error)]
pub enum WorktreeError {
    #[error("not a git repository: {0}")]
    NotAGitRepo(PathBuf),
    #[error("invalid worktree input: {0}")]
    InvalidInput(String),
    #[error("cannot modify or remove main worktree: {0}")]
    CannotModifyMainWorktree(PathBuf),
    #[error("worktree target is outside the managed worktrees directory: {0}")]
    UnmanagedTarget(PathBuf),
    #[error("worktree not found: {0}")]
    NotFound(PathBuf),
    #[error("worktree already exists: {0}")]
    AlreadyExists(PathBuf),
    #[error("git worktree command failed: {0}")]
    CommandFailed(String),
    #[error("worktree I/O error: {0}")]
    Io(#[from] std::io::Error),
}

impl From<VcsError> for WorktreeError {
    fn from(value: VcsError) -> Self {
        match value {
            VcsError::NotAGitRepo(path) => Self::NotAGitRepo(path),
            VcsError::InvalidInput(msg) => Self::InvalidInput(msg),
            VcsError::CommandFailed(msg) => Self::CommandFailed(msg),
            VcsError::Io(err) => Self::Io(err),
        }
    }
}

/// Metadata for a single Git worktree belonging to a repository.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WorktreeInfo {
    pub name: String,
    pub path: PathBuf,
    pub branch: Option<String>,
    pub head: Option<String>,
    pub is_main: bool,
    pub is_managed: bool,
    pub locked: bool,
    pub prunable: bool,
}

/// Parameters for creating a new managed Git worktree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateWorktreeOptions {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub branch: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start_command: Option<String>,
}

/// Outcome returned when a new managed worktree is created.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateWorktreeResult {
    pub worktree: WorktreeInfo,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_command_exit_code: Option<i32>,
}

/// Validate and normalize a managed worktree slug (`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`,
/// excluding `.`, `..`, and `..` substrings, normalized to lowercase).
///
/// # Errors
///
/// Returns [`WorktreeError::InvalidInput`] when the slug is empty, too long, or contains unsafe characters.
pub fn sanitize_worktree_slug(raw: &str) -> Result<String, WorktreeError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return Err(WorktreeError::InvalidInput(
            "worktree name must be between 1 and 64 characters".to_string(),
        ));
    }
    if trimmed == "." || trimmed == ".." || trimmed.contains("..") {
        return Err(WorktreeError::InvalidInput(
            "worktree name cannot contain `..`".to_string(),
        ));
    }
    if trimmed.starts_with('.') || trimmed.starts_with('-') || trimmed.ends_with('.') {
        return Err(WorktreeError::InvalidInput(
            "worktree name cannot start with `.` or `-`, or end with `.`".to_string(),
        ));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
    {
        return Err(WorktreeError::InvalidInput(
            "worktree name may only contain ASCII letters, digits, `.`, `_`, and `-`".to_string(),
        ));
    }
    Ok(trimmed.to_ascii_lowercase())
}

/// Validate a Git branch name used when creating a managed worktree.
///
/// # Errors
///
/// Returns [`WorktreeError::InvalidInput`] if the branch name violates Git ref safety rules.
pub fn validate_branch_name(raw: &str) -> Result<String, WorktreeError> {
    let branch = raw.trim();
    if branch.is_empty() || branch.len() > 200 {
        return Err(WorktreeError::InvalidInput(
            "branch name must be between 1 and 200 characters".to_string(),
        ));
    }
    if branch.starts_with('-')
        || branch.starts_with('/')
        || branch.ends_with('/')
        || branch.ends_with('.')
        || Path::new(branch)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("lock"))
        || branch.contains("..")
        || branch.contains("//")
        || branch.contains("@{")
        || branch.chars().any(|c| {
            c.is_control()
                || c.is_whitespace()
                || matches!(c, '~' | '^' | ':' | '?' | '*' | '[' | '\\')
        })
    {
        return Err(WorktreeError::InvalidInput(format!(
            "invalid git branch name `{branch}`"
        )));
    }
    if branch.split('/').any(|seg| {
        seg.is_empty()
            || seg == "."
            || seg == ".."
            || seg.starts_with('.')
            || Path::new(seg)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("lock"))
    }) {
        return Err(WorktreeError::InvalidInput(format!(
            "invalid git branch segment in `{branch}`"
        )));
    }
    Ok(branch.to_string())
}

fn canonical_or_lexical(path: &Path) -> PathBuf {
    real_path(path).unwrap_or_else(|| lexical_normalize(path))
}

fn paths_equal(lhs: &Path, rhs: &Path) -> bool {
    let left = canonical_or_lexical(lhs);
    let right = canonical_or_lexical(rhs);
    path_inside(&left, &right) && path_inside(&right, &left)
}

fn is_strictly_inside(root: &Path, candidate: &Path) -> bool {
    really_inside(root, candidate) && !paths_equal(root, candidate)
}

fn project_worktree_folder_name(main_root: &Path) -> String {
    let normalized = canonical_or_lexical(main_root);
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    let key = normalized.to_string_lossy().to_ascii_lowercase();
    for byte in key.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    let short_hash = u32::try_from(hash & 0xffff_ffff).unwrap_or(0);
    let base = normalized
        .file_name()
        .map_or_else(|| "repo".to_string(), |s| s.to_string_lossy().into_owned());
    let sanitized: String = base
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    let trimmed = sanitized.trim_matches('-');
    let prefix = if trimmed.is_empty() { "repo" } else { trimmed };
    format!("{prefix}-{short_hash:08x}")
}

/// Resolve the managed worktrees root directory for a repository.
///
/// Uses `cfg.directory` (expanded with `~`, resolved relative to `agent_dir` when relative)
/// or defaults to `<agent_dir>/worktrees`, and scopes each repository into a deterministic
/// `<name>-<8hex>` child directory.
///
/// # Errors
///
/// Returns [`WorktreeError::InvalidInput`] if a configured directory string is empty or contains NUL bytes.
pub fn resolve_managed_worktrees_root(
    main_root: &Path,
    agent_dir: &Path,
    cfg: Option<&WorktreeConfig>,
) -> Result<PathBuf, WorktreeError> {
    let base = match cfg.and_then(|c| c.directory.as_deref()) {
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.contains('\0') {
                return Err(WorktreeError::InvalidInput(
                    "configured worktree directory cannot be empty or contain NUL bytes"
                        .to_string(),
                ));
            }
            let expanded = expand_user_path(trimmed);
            if expanded.is_absolute() {
                expanded
            } else {
                agent_dir.join(expanded)
            }
        }
        None => agent_dir.join("worktrees"),
    };
    let normalized_base = canonical_or_lexical(&base);
    Ok(normalized_base.join(project_worktree_folder_name(main_root)))
}

#[derive(Default)]
struct RawWorktreeStanza {
    path: Option<PathBuf>,
    head: Option<String>,
    branch: Option<String>,
    locked: bool,
    prunable: bool,
}

fn finalize_stanza(
    stanza: RawWorktreeStanza,
    index: usize,
    managed_root: &Path,
    out: &mut Vec<WorktreeInfo>,
) {
    let Some(raw_path) = stanza.path else {
        return;
    };
    let resolved_path = canonical_or_lexical(&raw_path);
    let is_main = index == 0;
    let is_managed = !is_main && is_strictly_inside(managed_root, &resolved_path);
    let name = resolved_path.file_name().map_or_else(
        || format!("worktree-{index}"),
        |s| s.to_string_lossy().into_owned(),
    );
    out.push(WorktreeInfo {
        name,
        path: resolved_path,
        branch: stanza.branch,
        head: stanza.head,
        is_main,
        is_managed,
        locked: stanza.locked,
        prunable: stanza.prunable,
    });
}

fn parse_porcelain_worktrees(raw: &[u8], managed_root: &Path) -> Vec<WorktreeInfo> {
    let mut entries = Vec::new();
    let mut current = RawWorktreeStanza::default();
    let mut has_fields = false;

    for record in raw.split(|&b| b == 0) {
        let line = String::from_utf8_lossy(record);
        if line.is_empty() {
            if has_fields {
                let idx = entries.len();
                finalize_stanza(
                    std::mem::take(&mut current),
                    idx,
                    managed_root,
                    &mut entries,
                );
                has_fields = false;
            }
            continue;
        }
        has_fields = true;
        if let Some(path) = line.strip_prefix("worktree ") {
            current.path = Some(PathBuf::from(path));
        } else if let Some(head) = line.strip_prefix("HEAD ") {
            current.head = Some(head.trim().to_string());
        } else if let Some(branch) = line.strip_prefix("branch ") {
            let clean = branch
                .trim()
                .strip_prefix("refs/heads/")
                .unwrap_or_else(|| branch.trim())
                .to_string();
            current.branch = Some(clean);
        } else if line == "locked" || line.starts_with("locked ") {
            current.locked = true;
        } else if line == "prunable" || line.starts_with("prunable ") {
            current.prunable = true;
        }
    }

    if has_fields {
        let idx = entries.len();
        finalize_stanza(current, idx, managed_root, &mut entries);
    }

    entries
}

async fn resolve_main_root(repo_cwd: &Path) -> Result<PathBuf, WorktreeError> {
    let info = vcs_info(repo_cwd).await?;
    let Some(root) = info.root else {
        return Err(WorktreeError::NotAGitRepo(repo_cwd.to_path_buf()));
    };
    let raw = run_git_command(&["worktree", "list", "--porcelain", "-z"], &root).await?;
    for record in raw.split(|&b| b == 0) {
        let line = String::from_utf8_lossy(record);
        if let Some(path) = line.strip_prefix("worktree ") {
            return Ok(canonical_or_lexical(Path::new(path)));
        }
    }
    Ok(canonical_or_lexical(&root))
}

/// List all worktrees belonging to `repo_cwd`'s repository.
///
/// # Errors
///
/// Returns [`WorktreeError`] if `repo_cwd` is not a Git repository or `git worktree list` fails.
pub async fn list_worktrees(
    repo_cwd: &Path,
    agent_dir: &Path,
    cfg: Option<&WorktreeConfig>,
) -> Result<Vec<WorktreeInfo>, WorktreeError> {
    let main_root = resolve_main_root(repo_cwd).await?;
    let managed_root = resolve_managed_worktrees_root(&main_root, agent_dir, cfg)?;
    let raw = run_git_command(&["worktree", "list", "--porcelain", "-z"], &main_root).await?;
    Ok(parse_porcelain_worktrees(&raw, &managed_root))
}

async fn run_start_command(
    worktree_path: &Path,
    command: &str,
) -> Result<Option<i32>, WorktreeError> {
    let cmd = command.trim().to_string();
    let cwd = worktree_path.to_path_buf();
    let output = tokio::task::spawn_blocking(move || {
        #[cfg(windows)]
        let builder = Process::new("cmd").args(["/C", &cmd]);
        #[cfg(not(windows))]
        let builder = Process::new("sh").args(["-lc", &cmd]);
        builder
            .cwd(&cwd)
            .stdin(StdinMode::Closed)
            .timeout(START_COMMAND_TIMEOUT)
            .stdout_cap(START_COMMAND_STDOUT_CAP)
            .stderr_cap(START_COMMAND_STDERR_CAP)
            .label("worktree start command")
            .run()
    })
    .await
    .map_err(|err| WorktreeError::CommandFailed(format!("start command join failed: {err}")))?
    .map_err(|err| WorktreeError::CommandFailed(err.to_string()))?;

    Ok(output.code)
}

/// Create a new managed worktree inside the repository's managed worktrees root.
///
/// # Errors
///
/// Returns [`WorktreeError`] on invalid name/branch, non-git workspace, collision, or `git` failure.
pub async fn create_worktree(
    repo_cwd: &Path,
    agent_dir: &Path,
    cfg: Option<&WorktreeConfig>,
    opts: &CreateWorktreeOptions,
) -> Result<CreateWorktreeResult, WorktreeError> {
    let slug = sanitize_worktree_slug(&opts.name)?;
    let branch = match opts.branch.as_deref() {
        Some(raw) => validate_branch_name(raw)?,
        None => format!("resec/{slug}"),
    };

    let main_root = resolve_main_root(repo_cwd).await?;
    let managed_root = resolve_managed_worktrees_root(&main_root, agent_dir, cfg)?;
    std::fs::create_dir_all(&managed_root)?;

    let target_path = managed_root.join(&slug);
    if !is_strictly_inside(&managed_root, &target_path) {
        return Err(WorktreeError::UnmanagedTarget(target_path));
    }
    if target_path.exists() {
        return Err(WorktreeError::AlreadyExists(target_path));
    }

    let existing = list_worktrees(&main_root, agent_dir, cfg).await?;
    if existing
        .iter()
        .any(|wt| paths_equal(&wt.path, &target_path))
    {
        return Err(WorktreeError::AlreadyExists(target_path));
    }

    let full_ref = format!("refs/heads/{branch}");
    let branch_exists =
        run_git_command(&["show-ref", "--verify", "--quiet", &full_ref], &main_root)
            .await
            .is_ok();
    let target_str = target_path.to_string_lossy().into_owned();
    if branch_exists {
        run_git_command(&["worktree", "add", &target_str, &branch], &main_root).await?;
    } else {
        run_git_command(&["worktree", "add", "-b", &branch, &target_str], &main_root).await?;
    }

    let refreshed = list_worktrees(&main_root, agent_dir, cfg).await?;
    let worktree = refreshed
        .into_iter()
        .find(|wt| paths_equal(&wt.path, &target_path))
        .ok_or_else(|| WorktreeError::NotFound(target_path.clone()))?;

    let start_command_exit_code = match opts.start_command.as_deref() {
        Some(cmd) if !cmd.trim().is_empty() => run_start_command(&worktree.path, cmd).await?,
        _ => None,
    };

    Ok(CreateWorktreeResult {
        worktree,
        start_command_exit_code,
    })
}

async fn validate_managed_target(
    repo_cwd: &Path,
    agent_dir: &Path,
    cfg: Option<&WorktreeConfig>,
    target: &Path,
) -> Result<(PathBuf, WorktreeInfo), WorktreeError> {
    if target.as_os_str().is_empty() {
        return Err(WorktreeError::InvalidInput(
            "target worktree path cannot be empty".to_string(),
        ));
    }

    let main_root = resolve_main_root(repo_cwd).await?;
    let managed_root = resolve_managed_worktrees_root(&main_root, agent_dir, cfg)?;
    let candidate = if target.is_absolute() {
        target.to_path_buf()
    } else {
        managed_root.join(target)
    };
    let resolved_candidate = canonical_or_lexical(&candidate);

    if paths_equal(&resolved_candidate, &main_root) {
        return Err(WorktreeError::CannotModifyMainWorktree(resolved_candidate));
    }
    if !is_strictly_inside(&managed_root, &resolved_candidate) {
        return Err(WorktreeError::UnmanagedTarget(resolved_candidate));
    }

    let existing = list_worktrees(&main_root, agent_dir, cfg).await?;
    let Some(entry) = existing
        .into_iter()
        .find(|wt| paths_equal(&wt.path, &resolved_candidate))
    else {
        return Err(WorktreeError::NotFound(resolved_candidate));
    };
    if entry.is_main {
        return Err(WorktreeError::CannotModifyMainWorktree(entry.path));
    }
    Ok((main_root, entry))
}

/// Remove a managed worktree (refusing main worktrees and any path outside the managed directory).
///
/// # Errors
///
/// Returns [`WorktreeError`] on containment violation, missing worktree, or `git worktree remove` failure.
pub async fn remove_worktree(
    repo_cwd: &Path,
    agent_dir: &Path,
    cfg: Option<&WorktreeConfig>,
    target: &Path,
    force: bool,
) -> Result<(), WorktreeError> {
    let (main_root, entry) = validate_managed_target(repo_cwd, agent_dir, cfg, target).await?;
    let target_str = entry.path.to_string_lossy().into_owned();
    if force {
        run_git_command(&["worktree", "remove", "--force", &target_str], &main_root).await?;
    } else {
        run_git_command(&["worktree", "remove", &target_str], &main_root).await?;
    }
    run_git_command(&["worktree", "prune"], &main_root).await?;
    Ok(())
}

/// Reset a managed worktree to `HEAD` (`git reset --hard HEAD` + `git clean -fd`).
///
/// # Errors
///
/// Returns [`WorktreeError`] on containment violation, missing worktree, or `git` failure.
pub async fn reset_worktree(
    repo_cwd: &Path,
    agent_dir: &Path,
    cfg: Option<&WorktreeConfig>,
    target: &Path,
) -> Result<WorktreeInfo, WorktreeError> {
    let (main_root, entry) = validate_managed_target(repo_cwd, agent_dir, cfg, target).await?;
    run_git_command(&["reset", "--hard", "HEAD"], &entry.path).await?;
    run_git_command(&["clean", "-fd"], &entry.path).await?;
    let refreshed = list_worktrees(&main_root, agent_dir, cfg).await?;
    refreshed
        .into_iter()
        .find(|wt| paths_equal(&wt.path, &entry.path))
        .ok_or(WorktreeError::NotFound(entry.path))
}
