//! Git repository inspection via `resec_sandbox::process::Process`.

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use resec_sandbox::process::{Process, StdinMode};

const GIT_TIMEOUT: Duration = Duration::from_secs(15);
const GIT_STDOUT_CAP: usize = 8 * 1024 * 1024;
const GIT_STDERR_CAP: usize = 256 * 1024;

const GIT_SELECTION_VARS: [&str; 7] = [
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_NAMESPACE",
];

/// Failures raised while inspecting a repository with `git`.
#[derive(Debug, thiserror::Error)]
pub enum VcsError {
    #[error("not a git repository: {0}")]
    NotAGitRepo(PathBuf),
    #[error("invalid VCS input: {0}")]
    InvalidInput(String),
    #[error("git command failed: {0}")]
    CommandFailed(String),
    #[error("VCS I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Summary metadata about a working directory's Git repository state.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VcsInfo {
    pub is_git: bool,
    pub root: Option<PathBuf>,
    pub common_dir: Option<PathBuf>,
    pub branch: Option<String>,
    pub head: Option<String>,
    pub detached: bool,
}

impl VcsInfo {
    #[must_use]
    pub const fn non_git() -> Self {
        Self {
            is_git: false,
            root: None,
            common_dir: None,
            branch: None,
            head: None,
            detached: false,
        }
    }
}

/// Single entry returned by `git status --porcelain=v1 -z -uall`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VcsFileStatus {
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub orig_path: Option<String>,
    pub index_status: String,
    pub worktree_status: String,
    pub untracked: bool,
}

/// Combined repository info and working-tree file statuses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VcsSnapshot {
    #[serde(flatten)]
    pub info: VcsInfo,
    pub status: Vec<VcsFileStatus>,
}

pub(crate) async fn run_git_command(args: &[&str], cwd: &Path) -> Result<Vec<u8>, VcsError> {
    let owned_args: Vec<String> = std::iter::once("--no-optional-locks".to_string())
        .chain(args.iter().map(|s| (*s).to_string()))
        .collect();
    let cwd_buf = cwd.to_path_buf();
    let label = args.first().copied().unwrap_or("git").to_string();

    let output = tokio::task::spawn_blocking(move || {
        let mut proc_builder = Process::new("git")
            .args(&owned_args)
            .cwd(&cwd_buf)
            .stdin(StdinMode::Closed)
            .env("GIT_TERMINAL_PROMPT", "0")
            .timeout(GIT_TIMEOUT)
            .stdout_cap(GIT_STDOUT_CAP)
            .stderr_cap(GIT_STDERR_CAP)
            .label(format!("git {label}"));
        for var in GIT_SELECTION_VARS {
            proc_builder = proc_builder.env_remove(var);
        }
        proc_builder.run()
    })
    .await
    .map_err(|err| VcsError::CommandFailed(format!("git task join failed: {err}")))?
    .map_err(|err| VcsError::CommandFailed(err.to_string()))?;

    if !output.success {
        let stderr = output.stderr_text();
        let trimmed = stderr.trim();
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("not a git repository") || lower.contains("must be run in a work tree") {
            return Err(VcsError::NotAGitRepo(cwd.to_path_buf()));
        }
        let detail = if trimmed.is_empty() {
            let stdout = output.stdout_text();
            let out_trimmed = stdout.trim();
            if out_trimmed.is_empty() {
                format!("git exited with status {:?}", output.code)
            } else {
                out_trimmed.to_string()
            }
        } else {
            trimmed.to_string()
        };
        return Err(VcsError::CommandFailed(detail));
    }

    if output.stdout_truncated || output.stderr_truncated {
        return Err(VcsError::CommandFailed(format!(
            "git {} output exceeded its cap",
            args.join(" ")
        )));
    }

    Ok(output.stdout)
}

fn resolve_git_path(cwd: &Path, raw: &str) -> PathBuf {
    let candidate = Path::new(raw);
    let joined = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else {
        cwd.join(candidate)
    };
    resec_perm::real_path(&joined).unwrap_or_else(|| resec_perm::lexical_normalize(&joined))
}

/// Inspect repository metadata for `cwd`. Returns `is_git = false` outside Git repos.
///
/// # Errors
///
/// Returns [`VcsError`] if `cwd` is missing, `git` cannot execute, or git fails unexpectedly.
pub async fn vcs_info(cwd: &Path) -> Result<VcsInfo, VcsError> {
    if !cwd.exists() {
        return Err(VcsError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("working directory does not exist: {}", cwd.display()),
        )));
    }

    let rev_out =
        match run_git_command(&["rev-parse", "--show-toplevel", "--git-common-dir"], cwd).await {
            Ok(bytes) => bytes,
            Err(VcsError::NotAGitRepo(_)) => return Ok(VcsInfo::non_git()),
            Err(err) => return Err(err),
        };

    let rev_text = String::from_utf8_lossy(&rev_out);
    let mut lines = rev_text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty());
    let Some(raw_root) = lines.next() else {
        return Ok(VcsInfo::non_git());
    };
    let root = resolve_git_path(cwd, raw_root);
    let common_dir = lines.next().map(|raw| resolve_git_path(cwd, raw));

    let head = match run_git_command(&["rev-parse", "--verify", "--quiet", "HEAD"], &root).await {
        Ok(bytes) => {
            let sha = String::from_utf8_lossy(&bytes).trim().to_string();
            if sha.is_empty() {
                None
            } else {
                Some(sha)
            }
        }
        Err(_) => None,
    };

    let (branch, detached) =
        match run_git_command(&["symbolic-ref", "--quiet", "--short", "HEAD"], &root).await {
            Ok(bytes) => {
                let name = String::from_utf8_lossy(&bytes).trim().to_string();
                if name.is_empty() {
                    (None, head.is_some())
                } else {
                    (Some(name), false)
                }
            }
            Err(_) => (None, head.is_some()),
        };

    Ok(VcsInfo {
        is_git: true,
        root: Some(root),
        common_dir,
        branch,
        head,
        detached,
    })
}

pub(crate) fn parse_porcelain_status(raw: &[u8]) -> Result<Vec<VcsFileStatus>, VcsError> {
    let mut entries = Vec::new();
    let mut parts = raw.split(|&byte| byte == 0);
    while let Some(record) = parts.next() {
        if record.is_empty() {
            continue;
        }
        if record.len() < 4 || record[2] != b' ' {
            return Err(VcsError::CommandFailed(format!(
                "malformed git status record: {}",
                String::from_utf8_lossy(record)
            )));
        }
        let x = char::from(record[0]);
        let y = char::from(record[1]);
        let path = String::from_utf8_lossy(&record[3..]).into_owned();
        let orig_path = if matches!(x, 'R' | 'C') || matches!(y, 'R' | 'C') {
            parts
                .next()
                .filter(|bytes| !bytes.is_empty())
                .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
        } else {
            None
        };
        entries.push(VcsFileStatus {
            path,
            orig_path,
            index_status: x.to_string(),
            worktree_status: y.to_string(),
            untracked: x == '?' && y == '?',
        });
    }
    Ok(entries)
}

/// List working-tree file statuses via `git status --porcelain=v1 -z -uall`.
///
/// # Errors
///
/// Returns [`VcsError::NotAGitRepo`] outside a repository or [`VcsError::CommandFailed`] on error.
pub async fn vcs_status(cwd: &Path) -> Result<Vec<VcsFileStatus>, VcsError> {
    let info = vcs_info(cwd).await?;
    let Some(root) = info.root else {
        return Err(VcsError::NotAGitRepo(cwd.to_path_buf()));
    };
    let raw = run_git_command(&["status", "--porcelain=v1", "-z", "-uall"], &root).await?;
    parse_porcelain_status(&raw)
}

/// Fetch combined repository metadata and working-tree statuses for `cwd`.
///
/// # Errors
///
/// Returns [`VcsError`] if `cwd` does not exist or `git` fails unexpectedly.
pub async fn vcs_snapshot(cwd: &Path) -> Result<VcsSnapshot, VcsError> {
    let info = vcs_info(cwd).await?;
    let status = if let Some(root) = info.root.as_deref() {
        let raw = run_git_command(&["status", "--porcelain=v1", "-z", "-uall"], root).await?;
        parse_porcelain_status(&raw)?
    } else {
        Vec::new()
    };
    Ok(VcsSnapshot { info, status })
}

/// Return the unified diff text (`git diff --no-color` or `--cached` when `staged`).
///
/// # Errors
///
/// Returns [`VcsError::NotAGitRepo`] outside a repository or [`VcsError::CommandFailed`] on error.
pub async fn vcs_diff(cwd: &Path, staged: bool) -> Result<String, VcsError> {
    let info = vcs_info(cwd).await?;
    let Some(root) = info.root else {
        return Err(VcsError::NotAGitRepo(cwd.to_path_buf()));
    };
    let args: &[&str] = if staged {
        &["diff", "--no-color", "--cached"]
    } else {
        &["diff", "--no-color"]
    };
    let raw = run_git_command(args, &root).await?;
    Ok(String::from_utf8_lossy(&raw).into_owned())
}

/// Initialize a new Git repository at `cwd`, optionally specifying the initial branch name.
///
/// # Errors
///
/// Returns [`VcsError`] if `cwd` does not exist or `git init` fails.
pub async fn vcs_init(cwd: &Path, branch: Option<&str>) -> Result<VcsInfo, VcsError> {
    if !cwd.exists() {
        return Err(VcsError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("directory does not exist: {}", cwd.display()),
        )));
    }
    match branch.map(str::trim).filter(|b| !b.is_empty()) {
        Some(name) => {
            run_git_command(&["init", "-b", name], cwd).await?;
        }
        None => {
            run_git_command(&["init"], cwd).await?;
        }
    }
    vcs_info(cwd).await
}

/// Stage all changes under `cwd` and record a commit without mutating repository git config.
///
/// # Errors
///
/// Returns [`VcsError`] if `cwd` is not a repository, inputs are invalid, or `git` fails.
pub async fn vcs_commit_all(
    cwd: &Path,
    message: &str,
    author_name: &str,
    author_email: &str,
) -> Result<String, VcsError> {
    let trimmed_msg = message.trim();
    if trimmed_msg.is_empty() || author_name.trim().is_empty() || author_email.trim().is_empty() {
        return Err(VcsError::InvalidInput(
            "commit message, author name, and author email must be non-empty".to_string(),
        ));
    }
    let info = vcs_info(cwd).await?;
    let Some(root) = info.root else {
        return Err(VcsError::NotAGitRepo(cwd.to_path_buf()));
    };
    run_git_command(&["add", "-A"], &root).await?;
    let name_cfg = format!("user.name={}", author_name.trim());
    let email_cfg = format!("user.email={}", author_email.trim());
    run_git_command(
        &[
            "-c",
            &name_cfg,
            "-c",
            &email_cfg,
            "commit",
            "-m",
            trimmed_msg,
        ],
        &root,
    )
    .await?;
    let head = run_git_command(&["rev-parse", "HEAD"], &root).await?;
    Ok(String::from_utf8_lossy(&head).trim().to_string())
}
