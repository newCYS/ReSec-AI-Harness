//! OpenCode-parity `patch` tool for multi-file envelope patches.
//!
//! Parses and applies the `*** Begin Patch` grammar supporting `Add File`,
//! `Delete File`, and `Update File` (with optional `Move to`) operations.
//! Guarantees atomic application with rollback across multiple files,
//! per-file mutation queue serialization, and Myers diff generation.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::diff::{create_unified_diff, join_bom, split_bom, trim_diff, DiffStatus, FileDiff};
use crate::error::{ErrorCode, ToolError};
use crate::mutation_queue::with_files_mutation_queue;
use crate::tool_def::{schema_of, Tool, ToolContext, ToolFuture, ToolOutput};

fn bad_input(msg: impl Into<String>) -> ToolError {
    ToolError::invalid(msg)
}

fn file_error(msg: impl Into<String>) -> ToolError {
    ToolError::new(ErrorCode::FileError, msg)
}

/// Canonical tool description from `OpenCode` specification.
const PATCH_DESCRIPTION: &str = r#"Use the `patch` tool to edit files. Your patch language is a stripped-down, file-oriented diff format designed to be easy to parse and safe to apply. You can think of it as a high-level envelope:

*** Begin Patch
[ one or more file sections ]
*** End Patch

Within that envelope, you get a sequence of file operations.
You MUST include a header to specify the action you are taking.
Each operation starts with one of three headers:

*** Add File: <path> - create a new file. Every following line is a + line (the initial contents).
*** Delete File: <path> - remove an existing file. Nothing follows.
*** Update File: <path> - patch an existing file in place (optionally with a rename).

Example patch:

*** Begin Patch
*** Add File: hello.txt
+Hello world
*** Update File: src/app.py
*** Move to: src/main.py
@@ def greet():
-print("Hi")
+print("Hello, world!")
*** Delete File: obsolete.txt
*** End Patch

It is important to remember:

- You must include a header with your intended action (Add/Delete/Update)
- You must prefix new lines with `+` even when creating a new file"#;

/// Arguments for the `patch` tool.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct PatchParams {
    /// The full patch text describing add, update, and delete operations.
    #[serde(rename = "patchText", alias = "patch_text", alias = "patch")]
    #[schemars(description = "The full patch text describing add, update, and delete operations")]
    pub patch_text: String,
}

/// An individual hunk within a patch envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Hunk {
    /// Create a new file with the specified contents.
    Add { path: String, contents: String },
    /// Remove an existing file.
    Delete { path: String },
    /// Update an existing file, optionally renaming/moving it.
    Update {
        path: String,
        move_path: Option<String>,
        chunks: Vec<UpdateChunk>,
    },
}

impl Hunk {
    /// Return the primary target path for this hunk.
    #[must_use]
    pub fn path(&self) -> &str {
        match self {
            Self::Add { path, .. } | Self::Delete { path } | Self::Update { path, .. } => path,
        }
    }
}

/// A chunk within an update hunk describing context and replacement lines.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UpdateChunk {
    /// Context and removed lines expected in the original file.
    pub old_lines: Vec<String>,
    /// Context and added lines to place in the updated file.
    pub new_lines: Vec<String>,
    /// Optional symbol or header context line to seek before applying this chunk.
    pub change_context: Option<String>,
    /// Whether this chunk must anchor at the end of the file.
    pub end_of_file: bool,
}

/// Result of deriving an updated file from chunks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileUpdate {
    /// Derived file content.
    pub content: String,
    /// Whether a UTF-8 BOM should be preserved.
    pub bom: bool,
}

/// OpenCode-parity `patch` tool.
#[derive(Debug, Default, Clone)]
pub struct PatchTool;

impl PatchTool {
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl Tool for PatchTool {
    fn id(&self) -> &'static str {
        "patch"
    }

    fn description(&self) -> &'static str {
        PATCH_DESCRIPTION
    }

    fn parameters_schema(&self) -> Value {
        schema_of::<PatchParams>()
    }

    #[allow(clippy::too_many_lines)]
    fn run<'a>(&'a self, ctx: &'a ToolContext, input: Value) -> ToolFuture<'a> {
        Box::pin(async move {
            ctx.cancel.check().map_err(ToolError::from)?;
            let params: PatchParams = serde_json::from_value(input)
                .map_err(|e| bad_input(format!("Invalid parameters for patch: {e}")))?;

            if params.patch_text.trim().is_empty() {
                return Err(bad_input("patchText is required"));
            }

            let hunks = parse_patch(&params.patch_text)?;
            if hunks.is_empty() {
                return Err(bad_input("patch rejected: empty patch"));
            }

            // Preparation Phase: in-memory shadow updates and validation.
            let mut updates: HashMap<PathBuf, Option<String>> = HashMap::new();
            let mut prepared_hunks: Vec<PreparedHunk> = Vec::with_capacity(hunks.len());

            for hunk in hunks {
                let target_path = resolve_target_path(&ctx.cwd, hunk.path());
                let display_path = to_forward_slashes(hunk.path());

                match hunk {
                    Hunk::Add { path: _, contents } => {
                        let content = if !contents.ends_with('\n') && !contents.is_empty() {
                            format!("{contents}\n")
                        } else {
                            contents
                        };
                        let (_, after_text) = split_bom(&content);
                        let after = after_text.to_string();
                        updates.insert(target_path.clone(), Some(content.clone()));
                        prepared_hunks.push(PreparedHunk {
                            kind: PreparedKind::Add { content },
                            target_path,
                            display_path,
                            before: String::new(),
                            after,
                            move_target_path: None,
                            move_display_path: None,
                        });
                    }
                    Hunk::Delete { path: _ } => {
                        let before = match updates.get(&target_path) {
                            Some(None) => {
                                return Err(file_error(format!(
                                "patch verification failed: Failed to delete {display_path}: file does not exist"
                            )));
                            }
                            Some(Some(prev)) => {
                                let (_, text) = split_bom(prev);
                                text.to_string()
                            }
                            None => match std::fs::read_to_string(&target_path) {
                                Ok(content) => {
                                    let (_, text) = split_bom(&content);
                                    text.to_string()
                                }
                                Err(_) => {
                                    return Err(file_error(format!(
                                    "patch verification failed: Failed to delete {display_path}: file does not exist"
                                )));
                                }
                            },
                        };
                        updates.insert(target_path.clone(), None);
                        prepared_hunks.push(PreparedHunk {
                            kind: PreparedKind::Delete,
                            target_path,
                            display_path,
                            before,
                            after: String::new(),
                            move_target_path: None,
                            move_display_path: None,
                        });
                    }
                    Hunk::Update {
                        path: _,
                        move_path,
                        chunks,
                    } => {
                        let original = match updates.get(&target_path) {
                            Some(None) => {
                                return Err(file_error(format!(
                                "patch verification failed: Failed to read file to update {}: file does not exist",
                                target_path.display()
                            )));
                            }
                            Some(Some(prev)) => prev.clone(),
                            None => {
                                if target_path.is_dir() {
                                    return Err(file_error(format!(
                                    "patch verification failed: Failed to read file to update {}: path is a directory",
                                    target_path.display()
                                )));
                                }
                                match std::fs::read_to_string(&target_path) {
                                    Ok(content) => content,
                                    Err(e) => {
                                        let reason = if e.kind() == std::io::ErrorKind::NotFound {
                                            "file does not exist"
                                        } else {
                                            "failed to read"
                                        };
                                        return Err(file_error(format!(
                                        "patch verification failed: Failed to read file to update {}: {reason}",
                                        target_path.display()
                                    )));
                                    }
                                }
                            }
                        };

                        let (orig_bom, before_text) = split_bom(&original);
                        let before = before_text.to_string();
                        let update_res = derive_update(&display_path, &chunks, &original)?;
                        let after = update_res.content;
                        let next = join_bom(&after, orig_bom || update_res.bom);

                        let (move_target_path, move_display_path) =
                            if let Some(ref m_path) = move_path {
                                let m_target = resolve_target_path(&ctx.cwd, m_path);
                                let m_disp = to_forward_slashes(m_path);
                                (Some(m_target), Some(m_disp))
                            } else {
                                (None, None)
                            };

                        if let Some(ref m_target) = move_target_path {
                            updates.insert(target_path.clone(), None);
                            updates.insert(m_target.clone(), Some(next.clone()));
                        } else {
                            updates.insert(target_path.clone(), Some(next.clone()));
                        }

                        prepared_hunks.push(PreparedHunk {
                            kind: PreparedKind::Update { content: next },
                            target_path,
                            display_path,
                            before,
                            after,
                            move_target_path,
                            move_display_path,
                        });
                    }
                }
            }

            // Collect all affected paths for atomic concurrency locking.
            let mut affected_paths: Vec<PathBuf> = Vec::new();
            for prep in &prepared_hunks {
                affected_paths.push(prep.target_path.clone());
                if let Some(ref m_target) = prep.move_target_path {
                    affected_paths.push(m_target.clone());
                }
            }

            // Execute atomic disk application inside mutation queue locks.
            with_files_mutation_queue(&affected_paths, || async {
                // Backup initial states on disk for rollback guarantee.
                let mut backups: HashMap<PathBuf, FileBackup> = HashMap::new();
                for path in &affected_paths {
                    if !backups.contains_key(path) {
                        let existed = path.exists();
                        let bytes = if existed {
                            std::fs::read(path).ok()
                        } else {
                            None
                        };
                        backups.insert(
                            path.clone(),
                            FileBackup {
                                path: path.clone(),
                                existed,
                                bytes,
                            },
                        );
                    }
                }

                let rollback = || {
                    for backup in backups.values() {
                        if backup.existed {
                            if let Some(ref b) = backup.bytes {
                                if let Some(parent) = backup.path.parent() {
                                    let _ = std::fs::create_dir_all(parent);
                                }
                                let _ = std::fs::write(&backup.path, b);
                            }
                        } else if backup.path.exists() {
                            let _ = std::fs::remove_file(&backup.path);
                        }
                    }
                };

                let mut completed: Vec<String> = Vec::new();

                for prep in &prepared_hunks {
                    match &prep.kind {
                        PreparedKind::Add { content } => {
                            if let Some(parent) = prep.target_path.parent() {
                                if let Err(e) = std::fs::create_dir_all(parent) {
                                    rollback();
                                    return Err(file_error(format!(
                                        "Failed to write {}: {e}{}",
                                        prep.display_path,
                                        completed_suffix(&completed)
                                    )));
                                }
                            }
                            if let Err(e) = std::fs::write(&prep.target_path, content.as_bytes()) {
                                rollback();
                                return Err(file_error(format!(
                                    "Failed to write {}: {e}{}",
                                    prep.display_path,
                                    completed_suffix(&completed)
                                )));
                            }
                            completed.push(prep.display_path.clone());
                        }
                        PreparedKind::Delete => {
                            if prep.target_path.exists() {
                                if let Err(e) = std::fs::remove_file(&prep.target_path) {
                                    rollback();
                                    return Err(file_error(format!(
                                        "Failed to delete {}: {e}{}",
                                        prep.display_path,
                                        completed_suffix(&completed)
                                    )));
                                }
                            }
                            completed.push(prep.display_path.clone());
                        }
                        PreparedKind::Update { content } => {
                            if let Some(ref move_target) = prep.move_target_path {
                                let move_display = prep
                                    .move_display_path
                                    .as_deref()
                                    .unwrap_or(&prep.display_path);
                                let recased = move_target.to_string_lossy().to_lowercase()
                                    == prep.target_path.to_string_lossy().to_lowercase();
                                if recased {
                                    if let Err(e) =
                                        std::fs::write(&prep.target_path, content.as_bytes())
                                    {
                                        rollback();
                                        return Err(file_error(format!(
                                            "Failed to write {}: {e}{}",
                                            prep.display_path,
                                            completed_suffix(&completed)
                                        )));
                                    }
                                    if let Err(e) = std::fs::rename(&prep.target_path, move_target)
                                    {
                                        rollback();
                                        return Err(file_error(format!(
                                            "Failed to rename {}: {e}{}",
                                            prep.display_path,
                                            completed_suffix(&completed)
                                        )));
                                    }
                                } else {
                                    if let Some(parent) = move_target.parent() {
                                        if let Err(e) = std::fs::create_dir_all(parent) {
                                            rollback();
                                            return Err(file_error(format!(
                                                "Failed to write {}: {e}{}",
                                                move_display,
                                                completed_suffix(&completed)
                                            )));
                                        }
                                    }
                                    if let Err(e) = std::fs::write(move_target, content.as_bytes())
                                    {
                                        rollback();
                                        return Err(file_error(format!(
                                            "Failed to write {}: {e}{}",
                                            move_display,
                                            completed_suffix(&completed)
                                        )));
                                    }
                                    if prep.target_path.exists() {
                                        if let Err(e) = std::fs::remove_file(&prep.target_path) {
                                            rollback();
                                            return Err(file_error(format!(
                                                "Wrote {} but failed to remove {}: {e}{}",
                                                move_display,
                                                prep.display_path,
                                                completed_suffix(&completed)
                                            )));
                                        }
                                    }
                                }
                                completed.push(move_display.to_string());
                            } else {
                                if let Some(parent) = prep.target_path.parent() {
                                    if let Err(e) = std::fs::create_dir_all(parent) {
                                        rollback();
                                        return Err(file_error(format!(
                                            "Failed to write {}: {e}{}",
                                            prep.display_path,
                                            completed_suffix(&completed)
                                        )));
                                    }
                                }
                                if let Err(e) =
                                    std::fs::write(&prep.target_path, content.as_bytes())
                                {
                                    rollback();
                                    return Err(file_error(format!(
                                        "Failed to write {}: {e}{}",
                                        prep.display_path,
                                        completed_suffix(&completed)
                                    )));
                                }
                                completed.push(prep.display_path.clone());
                            }
                        }
                    }
                }

                // Build structured outputs and diffs.
                let mut summary_lines: Vec<String> = Vec::with_capacity(prepared_hunks.len());
                let mut files_diff: Vec<FileDiff> = Vec::with_capacity(prepared_hunks.len());

                for prep in &prepared_hunks {
                    let (display_file, status) = match prep.kind {
                        PreparedKind::Add { .. } => (prep.display_path.clone(), DiffStatus::Added),
                        PreparedKind::Delete => (prep.display_path.clone(), DiffStatus::Deleted),
                        PreparedKind::Update { .. } => {
                            let file = prep
                                .move_display_path
                                .clone()
                                .unwrap_or_else(|| prep.display_path.clone());
                            (file, DiffStatus::Modified)
                        }
                    };

                    let diff =
                        create_unified_diff(&display_file, &prep.before, &prep.after, status);
                    let trimmed_patch = trim_diff(&diff.patch);
                    files_diff.push(FileDiff {
                        file: display_file.clone(),
                        patch: trimmed_patch,
                        additions: diff.additions,
                        deletions: diff.deletions,
                        status,
                    });

                    let status_letter = match status {
                        DiffStatus::Added => "A",
                        DiffStatus::Deleted => "D",
                        DiffStatus::Modified => "M",
                    };
                    summary_lines.push(format!("{status_letter} {display_file}"));
                }

                let content = format!(
                    "Success. Updated the following files:\n{}",
                    summary_lines.join("\n")
                );

                Ok(ToolOutput::text(content).with_details(json!({ "files": files_diff })))
            })
            .await
        })
    }
}

/// Internal prepared hunk representation.
struct PreparedHunk {
    kind: PreparedKind,
    target_path: PathBuf,
    display_path: String,
    before: String,
    after: String,
    move_target_path: Option<PathBuf>,
    move_display_path: Option<String>,
}

enum PreparedKind {
    Add { content: String },
    Delete,
    Update { content: String },
}

struct FileBackup {
    path: PathBuf,
    existed: bool,
    bytes: Option<Vec<u8>>,
}

fn completed_suffix(completed: &[String]) -> String {
    if completed.is_empty() {
        String::new()
    } else {
        format!(". Completed before failure: {}", completed.join(", "))
    }
}

/// Normalizes path string to use forward slashes on all platforms.
#[must_use]
pub fn to_forward_slashes(path_str: &str) -> String {
    path_str.replace('\\', "/")
}

/// Resolve a potentially relative path against `cwd`.
fn resolve_target_path(cwd: &Path, raw_path: &str) -> PathBuf {
    let p = Path::new(raw_path);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        cwd.join(p)
    }
}

/// Parse a raw patch string into a vector of hunks.
///
/// Strips optional heredoc wrappers (`<<'EOF' ... EOF`), checks boundary markers
/// (`*** Begin Patch` / `*** End Patch`), and parses `Add File`, `Delete File`, and
/// `Update File` sections.
///
/// # Errors
///
/// Returns `ToolError` if the patch boundary markers are missing, if any hunk header
/// or line is malformed, or if an update hunk contains invalid context markers.
#[allow(clippy::too_many_lines)]
pub fn parse_patch(patch_text: &str) -> Result<Vec<Hunk>, ToolError> {
    let stripped = strip_heredoc(patch_text.trim());
    let lines: Vec<&str> = stripped
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();

    let begin = if lines.first().is_some_and(|l| l.trim() == "*** Begin Patch") {
        0usize
    } else {
        return Err(bad_input(
            "patch verification failed: The first line of the patch must be '*** Begin Patch'",
        ));
    };

    let end = if lines.last().is_some_and(|l| l.trim() == "*** End Patch") {
        lines.len().saturating_sub(1)
    } else {
        return Err(bad_input(
            "patch verification failed: The last line of the patch must be '*** End Patch'",
        ));
    };

    if begin >= end {
        return Err(bad_input(
            "patch verification failed: The last line of the patch must be '*** End Patch'",
        ));
    }

    let mut hunks = Vec::new();
    let mut index = begin + 1;

    while index < end {
        let line = lines[index];
        let header = line.trim();

        if index == begin + 1
            && header.starts_with("*** Environment ID:")
            && !header["*** Environment ID:".len()..].trim().is_empty()
        {
            index += 1;
            continue;
        }

        if let Some(stripped) = header.strip_prefix("*** Add File: ") {
            let path = stripped.trim();
            if path.is_empty() {
                return Err(invalid_hunk_header(index + 1, header));
            }

            let mut content_lines = Vec::new();
            let mut cur = index + 1;
            while cur < end && !is_boundary(lines[cur].trim()) {
                let l = lines[cur];
                if !l.starts_with('+') {
                    let trimmed = l.trim();
                    return Err(bad_input(format!(
                        "patch verification failed: Invalid hunk at line {}: Invalid Add File line for '{path}': expected a line starting with '+', got '{trimmed}'",
                        cur + 1
                    )));
                }
                content_lines.push(&l[1..]);
                cur += 1;
            }

            let mut content = content_lines.join("\n");
            if !content.is_empty() && !content.ends_with('\n') {
                content.push('\n');
            }

            hunks.push(Hunk::Add {
                path: path.to_string(),
                contents: content,
            });
            index = cur;
            continue;
        }

        if let Some(stripped) = header.strip_prefix("*** Delete File: ") {
            let path = stripped.trim();
            if path.is_empty() {
                return Err(invalid_hunk_header(index + 1, header));
            }

            if index + 1 < end {
                let next_line = lines[index + 1].trim();
                if !is_boundary(next_line) {
                    if next_line.starts_with("*** ") {
                        return Err(invalid_hunk_header(index + 2, next_line));
                    }
                    return Err(bad_input(format!(
                        "patch verification failed: Invalid hunk at line {}: Unexpected line after Delete File '{path}': '{next_line}'. Delete hunks do not contain body lines",
                        index + 2
                    )));
                }
            }

            hunks.push(Hunk::Delete {
                path: path.to_string(),
            });
            index += 1;
            continue;
        }

        if let Some(stripped) = header.strip_prefix("*** Update File: ") {
            let path = stripped.trim();
            if path.is_empty() {
                return Err(invalid_hunk_header(index + 1, header));
            }

            let mut next = index + 1;
            while next < end && lines[next].trim_end() == "*** End of File" {
                next += 1;
            }

            let mut move_path = None;
            if next < end {
                let move_candidate = lines[next].trim_end();
                if move_candidate == "*** Move to:" || move_candidate.starts_with("*** Move to: ") {
                    let dest = move_candidate["*** Move to:".len()..].trim();
                    if dest.is_empty() {
                        return Err(bad_input(format!(
                            "patch verification failed: Invalid hunk at line {}: Move destination for '{path}' must not be empty",
                            next + 1
                        )));
                    }
                    move_path = Some(dest.to_string());
                    next += 1;
                }
            }

            let (chunks, next_idx) = parse_update(&lines, next, end, path, index)?;
            hunks.push(Hunk::Update {
                path: path.to_string(),
                move_path,
                chunks,
            });
            index = next_idx;
            continue;
        }

        return Err(invalid_hunk_header(index + 1, header));
    }

    Ok(hunks)
}

#[allow(clippy::too_many_lines)]
fn parse_update(
    lines: &[&str],
    start: usize,
    end: usize,
    path: &str,
    hunk_idx: usize,
) -> Result<(Vec<UpdateChunk>, usize), ToolError> {
    let mut chunks: Vec<UpdateChunk> = Vec::new();
    let mut index = start;
    let mut after_end_of_file = false;

    while index < end {
        let line = lines[index];
        let update_line = line.trim_end();

        if after_end_of_file {
            if update_line.is_empty() {
                index += 1;
                continue;
            }
            if update_line == "@@" || update_line.starts_with("@@ ") {
                after_end_of_file = false;
            } else if is_boundary(update_line) {
                break;
            } else {
                return Err(bad_input(format!(
                    "patch verification failed: Invalid hunk at line {}: Expected update hunk to start with a @@ context marker, got: '{line}'",
                    index + 1
                )));
            }
        }

        if update_line == "*** End of File" {
            if let Some(chunk) = chunks.last_mut() {
                if chunk.old_lines.is_empty() && chunk.new_lines.is_empty() {
                    return Err(bad_input(format!(
                        "patch verification failed: Invalid hunk at line {}: Update hunk does not contain any lines",
                        index + 1
                    )));
                }
                chunk.end_of_file = true;
                after_end_of_file = true;
            }
            index += 1;
            continue;
        }

        if is_boundary(update_line) {
            break;
        }

        if update_line == "@@" || update_line.starts_with("@@ ") {
            if let Some(prev) = chunks.last() {
                if prev.old_lines.is_empty() && prev.new_lines.is_empty() {
                    return Err(bad_input(format!(
                        "patch verification failed: Invalid hunk at line {}: Unexpected line found in update hunk: '{line}'. Every line should start with ' ' (context line), '+' (added line), or '-' (removed line)",
                        index + 1
                    )));
                }
            }
            let change_context = if update_line == "@@" {
                None
            } else {
                Some(update_line["@@ ".len()..].to_string())
            };
            chunks.push(UpdateChunk {
                old_lines: Vec::new(),
                new_lines: Vec::new(),
                change_context,
                end_of_file: false,
            });
            index += 1;
            continue;
        }

        if chunks.is_empty() {
            chunks.push(UpdateChunk::default());
        }

        let Some(chunk) = chunks.last_mut() else {
            return Err(bad_input(format!(
                "patch verification failed: Invalid hunk at line {}: Internal chunk error",
                index + 1
            )));
        };

        if line.is_empty() {
            chunk.old_lines.push(String::new());
            chunk.new_lines.push(String::new());
            index += 1;
            continue;
        }
        if let Some(rest) = line.strip_prefix(' ') {
            chunk.old_lines.push(rest.to_string());
            chunk.new_lines.push(rest.to_string());
            index += 1;
            continue;
        }
        if let Some(rest) = line.strip_prefix('-') {
            chunk.old_lines.push(rest.to_string());
            index += 1;
            continue;
        }
        if let Some(rest) = line.strip_prefix('+') {
            chunk.new_lines.push(rest.to_string());
            index += 1;
            continue;
        }

        let populated = !chunk.old_lines.is_empty() || !chunk.new_lines.is_empty();
        let reason = if populated {
            format!("Expected update hunk to start with a @@ context marker, got: '{line}'")
        } else {
            format!("Unexpected line found in update hunk: '{line}'. Every line should start with ' ' (context line), '+' (added line), or '-' (removed line)")
        };
        return Err(bad_input(format!(
            "patch verification failed: Invalid hunk at line {}: {reason}",
            index + 1
        )));
    }

    if chunks.is_empty() {
        return Err(bad_input(format!(
            "patch verification failed: Invalid hunk at line {}: Update file hunk for path '{path}' is empty",
            hunk_idx + 1
        )));
    }

    let Some(last) = chunks.last() else {
        return Err(bad_input(format!(
            "patch verification failed: Invalid hunk at line {}: Update file hunk for path '{path}' is empty",
            hunk_idx + 1
        )));
    };

    if last.old_lines.is_empty() && last.new_lines.is_empty() {
        let line_at = lines.get(index).map_or("", |s| s.trim());
        let reason = if line_at == "*** End Patch" {
            "Update hunk does not contain any lines".to_string()
        } else {
            format!("Unexpected line found in update hunk: '{line_at}'. Every line should start with ' ' (context line), '+' (added line), or '-' (removed line)")
        };
        return Err(bad_input(format!(
            "patch verification failed: Invalid hunk at line {}: {reason}",
            index + 1
        )));
    }

    Ok((chunks, index))
}

fn invalid_hunk_header(line_number: usize, line: &str) -> ToolError {
    bad_input(format!(
        "patch verification failed: Invalid hunk at line {line_number}: '{line}' is not a valid hunk header. Valid hunk headers: '*** Add File: {{path}}', '*** Delete File: {{path}}', '*** Update File: {{path}}'"
    ))
}

fn is_boundary(line: &str) -> bool {
    line == "*** End Patch"
        || line.starts_with("*** Add File: ")
        || line.starts_with("*** Delete File: ")
        || line.starts_with("*** Update File: ")
}

/// Derive updated text and BOM retention from an original string and chunks.
///
/// # Errors
///
/// Returns `ToolError` if context lines or expected replacement lines are not found in the original file.
pub fn derive_update(
    path: &str,
    chunks: &[UpdateChunk],
    original: &str,
) -> Result<FileUpdate, ToolError> {
    let (bom, text) = split_bom(original);
    let mut lines: Vec<String> = text
        .split('\n')
        .map(|s| s.strip_suffix('\r').unwrap_or(s).to_string())
        .collect();
    if lines.last().is_some_and(String::is_empty) {
        lines.pop();
    }

    let mut replacements = compute_replacements(&lines, path, chunks)?;
    replacements.sort_by_key(|r| r.0);

    for (start, remove, insert) in replacements.into_iter().rev() {
        let end_range = start.saturating_add(remove);
        let actual_end = end_range.min(lines.len());
        lines.splice(start..actual_end, insert);
    }

    if lines.last().is_none_or(|s| !s.is_empty()) {
        lines.push(String::new());
    }

    let joined = lines.join("\n");
    let (next_bom, next_text) = split_bom(&joined);

    Ok(FileUpdate {
        content: next_text.to_string(),
        bom: bom || next_bom,
    })
}

fn compute_replacements(
    lines: &[String],
    path: &str,
    chunks: &[UpdateChunk],
) -> Result<Vec<(usize, usize, Vec<String>)>, ToolError> {
    let mut replacements = Vec::new();
    let mut line_index = 0usize;

    for chunk in chunks {
        if let Some(ref change_context) = chunk.change_context {
            let pattern = [change_context.clone()];
            let context_pos = seek(lines, &pattern, line_index, false);
            if context_pos < 0 {
                return Err(bad_input(format!(
                    "patch verification failed: Failed to find context '{change_context}' in {path}"
                )));
            }
            if let Ok(u_pos) = usize::try_from(context_pos) {
                line_index = u_pos.saturating_add(1);
            }
        }

        if chunk.old_lines.is_empty() {
            replacements.push((lines.len(), 0, chunk.new_lines.clone()));
            continue;
        }

        let mut old_lines = chunk.old_lines.clone();
        let mut new_lines = chunk.new_lines.clone();
        let mut found = seek(lines, &old_lines, line_index, chunk.end_of_file);

        if found < 0 && old_lines.last().is_some_and(String::is_empty) {
            old_lines.pop();
            if new_lines.last().is_some_and(String::is_empty) {
                new_lines.pop();
            }
            found = seek(lines, &old_lines, line_index, chunk.end_of_file);
        }

        if found < 0 && chunk.old_lines.iter().all(String::is_empty) {
            let expected = if chunk.old_lines.len() == 1 {
                "an expected blank line".to_string()
            } else {
                format!("{} consecutive blank lines", chunk.old_lines.len())
            };
            return Err(bad_input(format!(
                "patch verification failed: Failed to find {expected} in {path}"
            )));
        }

        if found < 0 {
            return Err(bad_input(format!(
                "patch verification failed: Failed to find expected lines in {path}:\n{}",
                chunk.old_lines.join("\n")
            )));
        }

        let found_pos = usize::try_from(found).unwrap_or(0);
        let remove_count = old_lines.len();
        replacements.push((found_pos, remove_count, new_lines));
        line_index = found_pos.saturating_add(remove_count);
    }

    Ok(replacements)
}

fn seek(lines: &[String], pattern: &[String], start: usize, eof: bool) -> isize {
    if pattern.is_empty() {
        return -1;
    }
    if eof {
        if lines.len() < pattern.len() || lines.len() - pattern.len() < start {
            return -1;
        }
        let offset = lines.len() - pattern.len();
        for tier in 0..4 {
            if matches_at(lines, pattern, offset, tier) {
                return isize::try_from(offset).unwrap_or(-1);
            }
        }
        return -1;
    }

    for tier in 0..4 {
        if lines.len() >= pattern.len() {
            let max_offset = lines.len() - pattern.len();
            for offset in start..=max_offset {
                if matches_at(lines, pattern, offset, tier) {
                    return isize::try_from(offset).unwrap_or(-1);
                }
            }
        }
    }

    -1
}

fn matches_at(lines: &[String], pattern: &[String], offset: usize, tier: u8) -> bool {
    pattern.iter().enumerate().all(|(i, pat)| {
        let line = &lines[offset + i];
        match tier {
            0 => line == pat,
            1 => line.trim_end() == pat.trim_end(),
            2 => line.trim() == pat.trim(),
            3 => normalize(line.trim()) == normalize(pat.trim()),
            _ => false,
        }
    })
}

fn normalize(val: &str) -> String {
    let mut res = String::with_capacity(val.len());
    for ch in val.chars() {
        match ch {
            '‘' | '’' | '‚' | '‛' => res.push('\''),
            '“' | '”' | '„' | '‟' => res.push('"'),
            '‐' | '‑' | '‒' | '–' | '—' | '―' | '−' => res.push('-'),
            '\u{00A0}' | '\u{2002}'..='\u{200A}' | '\u{202F}' | '\u{205F}' | '\u{3000}' => {
                res.push(' ');
            }
            other => res.push(other),
        }
    }
    res
}

/// Strip heredoc envelope (e.g. `cat <<'EOF' ... EOF` or `<<EOF ... EOF`).
fn strip_heredoc(input: &str) -> &str {
    let trimmed_start = input.trim_start();
    let after_cat = if let Some(stripped) = trimmed_start.strip_prefix("cat") {
        let after_spaces = stripped.trim_start();
        if after_spaces.starts_with("<<") {
            after_spaces
        } else {
            return input;
        }
    } else if trimmed_start.starts_with("<<") {
        trimmed_start
    } else {
        return input;
    };

    let after_marker = match after_cat.strip_prefix("<<") {
        Some(rest) => rest.trim_start(),
        None => return input,
    };

    let (quote, after_quote) = if let Some(rest) = after_marker.strip_prefix('\'') {
        (Some('\''), rest)
    } else if let Some(rest) = after_marker.strip_prefix('"') {
        (Some('"'), rest)
    } else {
        (None, after_marker)
    };

    let delim_len = after_quote
        .find(|c: char| !c.is_alphanumeric() && c != '_')
        .unwrap_or(after_quote.len());
    if delim_len == 0 {
        return input;
    }
    let delim = &after_quote[..delim_len];
    let after_delim = &after_quote[delim_len..];

    let after_closing_quote = if let Some(q) = quote {
        match after_delim.strip_prefix(q) {
            Some(rest) => rest,
            None => return input,
        }
    } else {
        after_delim
    };

    let Some(first_line_end) = after_closing_quote.find('\n') else {
        return input;
    };
    let between = after_closing_quote[..first_line_end].trim();
    if !between.is_empty() {
        return input;
    }

    let body_and_tail = &after_closing_quote[first_line_end + 1..];
    let trimmed_tail = body_and_tail.trim_end();
    if !trimmed_tail.ends_with(delim) {
        return input;
    }
    let before_delim = &trimmed_tail[..trimmed_tail.len() - delim.len()];
    let body = if let Some(b) = before_delim.strip_suffix("\r\n") {
        b
    } else if let Some(b) = before_delim.strip_suffix('\n') {
        b
    } else {
        return input;
    };

    body
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_empty_patch() {
        let hunks = parse_patch("*** Begin Patch\n*** End Patch").expect("parse");
        assert!(hunks.is_empty());
    }

    #[test]
    fn ignores_environment_id_preamble() {
        let hunks = parse_patch(
            "*** Begin Patch\n*** Environment ID: remote\n*** Add File: file.txt\n+content\n*** End Patch",
        )
        .expect("parse");
        assert_eq!(
            hunks,
            vec![Hunk::Add {
                path: "file.txt".to_string(),
                contents: "content\n".to_string(),
            }]
        );
    }

    #[test]
    fn parses_add_update_delete_and_move() {
        let patch = r"*** Begin Patch
*** Add File: nested/new.txt
+created
*** Update File: update.txt
*** Move to: nested/moved.txt
@@
-before
+after
*** Delete File: remove.txt
*** End Patch";
        let hunks = parse_patch(patch).expect("parse");
        assert_eq!(hunks.len(), 3);
        assert_eq!(
            hunks[0],
            Hunk::Add {
                path: "nested/new.txt".to_string(),
                contents: "created\n".to_string(),
            }
        );
        match &hunks[1] {
            Hunk::Update {
                path,
                move_path,
                chunks,
            } => {
                assert_eq!(path, "update.txt");
                assert_eq!(move_path.as_deref(), Some("nested/moved.txt"));
                assert_eq!(chunks.len(), 1);
                assert_eq!(chunks[0].old_lines, vec!["before"]);
                assert_eq!(chunks[0].new_lines, vec!["after"]);
            }
            _ => panic!("expected update hunk"),
        }
        assert_eq!(
            hunks[2],
            Hunk::Delete {
                path: "remove.txt".to_string()
            }
        );
    }

    #[test]
    fn boundary_check_errors() {
        let err1 = parse_patch("invalid patch").unwrap_err();
        assert!(err1
            .to_string()
            .contains("The first line of the patch must be '*** Begin Patch'"));

        let err2 = parse_patch("*** Begin Patch\n*** Add File: foo\n+bar").unwrap_err();
        assert!(err2
            .to_string()
            .contains("The last line of the patch must be '*** End Patch'"));
    }

    #[test]
    fn strips_heredoc_variants() {
        let p = "*** Begin Patch\n*** Add File: a.txt\n+hello\n*** End Patch";
        let with_cat = format!("cat <<'EOF'\n{p}\nEOF");
        assert_eq!(parse_patch(&with_cat).expect("cat heredoc").len(), 1);

        let without_cat = format!("<<EOF\n{p}\nEOF");
        assert_eq!(parse_patch(&without_cat).expect("bare heredoc").len(), 1);

        let double_quotes = format!("<<\"MY_DELIM\"\n{p}\nMY_DELIM");
        assert_eq!(
            parse_patch(&double_quotes)
                .expect("double quote heredoc")
                .len(),
            1
        );
    }

    #[test]
    fn derives_fuzzy_whitespace_and_unicode() {
        let original = "\u{FEFF}line 1\n  line − 2  \nline 3\n";
        let chunks = vec![UpdateChunk {
            old_lines: vec!["line - 2".to_string()],
            new_lines: vec!["line - 2 modified".to_string()],
            change_context: None,
            end_of_file: false,
        }];
        let update = derive_update("test.txt", &chunks, original).expect("derive");
        assert!(update.bom);
        assert_eq!(update.content, "line 1\nline - 2 modified\nline 3\n");
    }

    #[test]
    fn prefers_later_exact_match_over_earlier_normalized() {
        let original = "He said “hello”\nmiddle\nHe said \"hello\"\n";
        let chunks = vec![UpdateChunk {
            old_lines: vec!["He said \"hello\"".to_string()],
            new_lines: vec!["He said \"goodbye\"".to_string()],
            change_context: None,
            end_of_file: false,
        }];
        let update = derive_update("quotes.txt", &chunks, original).expect("derive");
        assert_eq!(
            update.content,
            "He said “hello”\nmiddle\nHe said \"goodbye\"\n"
        );
    }

    #[tokio::test]
    async fn runs_atomic_multi_file_patch_with_rollback() {
        let dir = tempfile::tempdir().expect("tempdir");
        let update_file = dir.path().join("update.txt");
        let remove_file = dir.path().join("remove.txt");

        std::fs::write(&update_file, "before\n").expect("write update");
        std::fs::write(&remove_file, "to be deleted\n").expect("write remove");

        let patch_text = r"*** Begin Patch
*** Add File: new.txt
+created
*** Update File: update.txt
@@
-before
+after
*** Delete File: remove.txt
*** End Patch";

        let tool = PatchTool;
        let ctx = ToolContext::new(dir.path());
        let output = tool
            .run(&ctx, json!({ "patchText": patch_text }))
            .await
            .expect("patch run");

        let text = output.all_text();
        assert!(text.contains("A new.txt"));
        assert!(text.contains("M update.txt"));
        assert!(text.contains("D remove.txt"));

        assert_eq!(
            std::fs::read_to_string(dir.path().join("new.txt")).expect("read new"),
            "created\n"
        );
        assert_eq!(
            std::fs::read_to_string(&update_file).expect("read update"),
            "after\n"
        );
        assert!(!remove_file.exists());
    }

    #[tokio::test]
    async fn rolls_back_on_failed_update_preparation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let update_file = dir.path().join("update.txt");
        std::fs::write(&update_file, "initial\n").expect("write update");

        // Hunk 2 targets missing file without creating it
        let patch_text = r"*** Begin Patch
*** Update File: update.txt
@@
-initial
+modified
*** Update File: missing.txt
@@
-nonexistent
+something
*** End Patch";

        let tool = PatchTool;
        let ctx = ToolContext::new(dir.path());
        let err = tool
            .run(&ctx, json!({ "patchText": patch_text }))
            .await
            .unwrap_err();

        assert!(err.to_string().contains("patch verification failed"));
        // update.txt must remain untouched
        assert_eq!(
            std::fs::read_to_string(&update_file).expect("read update"),
            "initial\n"
        );
    }

    #[test]
    fn crlf_stripping_and_preservation() {
        let patch = "*** Begin Patch\r\n*** Update File: file.txt\r\n@@\r\n-old\r\r\n+new\r\n*** End Patch\r\n";
        let hunks = parse_patch(patch).expect("parse CRLF");
        assert_eq!(hunks.len(), 1);
        match &hunks[0] {
            Hunk::Update { chunks, .. } => {
                assert_eq!(chunks[0].old_lines, vec!["old\r"]);
                assert_eq!(chunks[0].new_lines, vec!["new"]);
            }
            _ => panic!("expected update hunk"),
        }
    }

    #[test]
    fn pure_addition_and_deletion_chunks() {
        let orig = "line 1\nline 2\n";
        let add_chunk = vec![UpdateChunk {
            old_lines: vec![],
            new_lines: vec!["added 1".to_string(), "added 2".to_string()],
            change_context: None,
            end_of_file: false,
        }];
        let updated = derive_update("f.txt", &add_chunk, orig).expect("append");
        assert_eq!(updated.content, "line 1\nline 2\nadded 1\nadded 2\n");

        let del_chunk = vec![UpdateChunk {
            old_lines: vec!["line 2".to_string()],
            new_lines: vec![],
            change_context: None,
            end_of_file: false,
        }];
        let deleted = derive_update("f.txt", &del_chunk, orig).expect("delete");
        assert_eq!(deleted.content, "line 1\n");
    }

    #[test]
    fn end_of_file_anchor() {
        let orig = "marker\nmiddle\nmarker\nend\n";
        let chunk = vec![UpdateChunk {
            old_lines: vec!["marker".to_string(), "end".to_string()],
            new_lines: vec!["marker changed".to_string(), "end".to_string()],
            change_context: None,
            end_of_file: true,
        }];
        let updated = derive_update("f.txt", &chunk, orig).expect("eof match");
        assert_eq!(updated.content, "marker\nmiddle\nmarker changed\nend\n");

        let bad_orig = "marker\nend\nmiddle\n";
        let err = derive_update("f.txt", &chunk, bad_orig).unwrap_err();
        assert!(err.to_string().contains("Failed to find expected lines"));
    }

    #[test]
    fn missing_blank_line_error() {
        let chunk = vec![UpdateChunk {
            old_lines: vec![String::new()],
            new_lines: vec!["added".to_string()],
            change_context: None,
            end_of_file: false,
        }];
        let err = derive_update("test.txt", &chunk, "content\n").unwrap_err();
        assert!(err
            .to_string()
            .contains("Failed to find an expected blank line in test.txt"));
    }

    #[test]
    fn unicode_minus_and_spaces() {
        let chunk = vec![UpdateChunk {
            old_lines: vec!["value - 1".to_string()],
            new_lines: vec!["value - 2".to_string()],
            change_context: None,
            end_of_file: false,
        }];
        let updated = derive_update("minus.txt", &chunk, "value − 1\n").expect("minus");
        assert_eq!(updated.content, "value - 2\n");

        let spaces = [
            "\u{00A0}", "\u{2002}", "\u{2003}", "\u{2004}", "\u{2005}", "\u{2006}", "\u{2007}",
            "\u{2008}", "\u{2009}", "\u{200A}", "\u{202F}", "\u{205F}", "\u{3000}",
        ];
        for sp in spaces {
            let orig = format!("hello{sp}world\n");
            let space_chunk = vec![UpdateChunk {
                old_lines: vec!["hello world".to_string()],
                new_lines: vec!["hello there".to_string()],
                change_context: None,
                end_of_file: false,
            }];
            let res = derive_update("spaces.txt", &space_chunk, &orig).expect("space");
            assert_eq!(res.content, "hello there\n");
        }
    }

    #[test]
    fn ellipsis_not_normalized() {
        let chunk = vec![UpdateChunk {
            old_lines: vec!["wait...".to_string()],
            new_lines: vec!["done".to_string()],
            change_context: None,
            end_of_file: false,
        }];
        let err = derive_update("ellipsis.txt", &chunk, "wait…\n").unwrap_err();
        assert!(err.to_string().contains("Failed to find expected lines"));
    }

    #[tokio::test]
    async fn replaces_file_with_directory() {
        let dir = tempfile::tempdir().expect("tempdir");
        let parent = dir.path().join("parent");
        std::fs::write(&parent, "before\n").expect("write");

        let patch_text = r"*** Begin Patch
*** Delete File: parent
*** Add File: parent/child.txt
+after
*** End Patch";

        let tool = PatchTool;
        let ctx = ToolContext::new(dir.path());
        let output = tool
            .run(&ctx, json!({ "patchText": patch_text }))
            .await
            .expect("patch run");

        let text = output.all_text();
        assert!(text.contains("D parent"));
        assert!(text.contains("A parent/child.txt"));
        assert_eq!(
            std::fs::read_to_string(dir.path().join("parent/child.txt")).expect("read"),
            "after\n"
        );
    }

    #[tokio::test]
    async fn case_only_rename() {
        let dir = tempfile::tempdir().expect("tempdir");
        let old_file = dir.path().join("same.txt");
        std::fs::write(&old_file, "before\n").expect("write");

        let patch_text = r"*** Begin Patch
*** Update File: same.txt
*** Move to: Same.txt
@@
-before
+after
*** End Patch";

        let tool = PatchTool;
        let ctx = ToolContext::new(dir.path());
        let output = tool
            .run(&ctx, json!({ "patchText": patch_text }))
            .await
            .expect("patch run");

        let text = output.all_text();
        assert!(text.contains("M Same.txt"));
        assert_eq!(
            std::fs::read_to_string(dir.path().join("Same.txt")).expect("read"),
            "after\n"
        );
    }

    #[test]
    fn syntax_error_validations() {
        assert!(parse_patch("*** Begin Patch\n*** End Patch")
            .expect("empty")
            .is_empty());

        let err_bad_hunk =
            parse_patch("*** Begin Patch\n*** Frobnicate: file.txt\n*** End Patch").unwrap_err();
        assert!(err_bad_hunk
            .to_string()
            .contains("is not a valid hunk header"));

        let err_del_body =
            parse_patch("*** Begin Patch\n*** Delete File: f.txt\nbad\n*** End Patch").unwrap_err();
        assert!(err_del_body
            .to_string()
            .contains("Unexpected line after Delete File 'f.txt'"));

        let err_empty_update =
            parse_patch("*** Begin Patch\n*** Update File: f.txt\n*** End Patch").unwrap_err();
        assert!(err_empty_update
            .to_string()
            .contains("Update file hunk for path 'f.txt' is empty"));

        let err_empty_chunk =
            parse_patch("*** Begin Patch\n*** Update File: f.txt\n@@\n*** End Patch").unwrap_err();
        assert!(err_empty_chunk
            .to_string()
            .contains("Update hunk does not contain any lines"));

        let err_empty_move = parse_patch(
            "*** Begin Patch\n*** Update File: f.txt\n*** Move to:\n@@\n-a\n+b\n*** End Patch",
        )
        .unwrap_err();
        assert!(err_empty_move
            .to_string()
            .contains("Move destination for 'f.txt' must not be empty"));
    }
}
