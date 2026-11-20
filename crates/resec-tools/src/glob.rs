//! Fast file globbing tool using `ignore` and `globset`.
//!
//! Adapted from `OpenCode` (`packages/core/src/tool/plugin/glob.ts`,
//! `packages/core/src/ripgrep.ts`).

use std::path::{Path, PathBuf};
use std::time::SystemTime;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::error::{ErrorCode, ToolError};
use crate::tool_def::{schema_of, Tool, ToolFuture, ToolOutput};
use crate::ToolContext;

pub const DEFAULT_GLOB_LIMIT: usize = 100;

/// Parameters for the `glob` tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GlobParams {
    /// Glob pattern to match files against (examples: "**/*.ts", "src/**/*.tsx").
    pub pattern: String,
    /// Directory to search. Defaults to the current working directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Include hidden files and directories (default: false).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hidden: Option<bool>,
    /// Maximum number of matching files to return (default: 100).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

/// An entry returned in the structured output of `glob`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GlobEntry {
    /// Path relative to the workspace root, formatted with forward slashes.
    pub path: String,
    /// Entry type (always "file" for glob).
    #[serde(rename = "type")]
    pub entry_type: String,
}

/// Fast file globbing tool matching `OpenCode` behavior.
#[derive(Debug, Clone, Default)]
pub struct GlobTool;

impl GlobTool {
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl Tool for GlobTool {
    fn id(&self) -> &'static str {
        "glob"
    }

    fn description(&self) -> &'static str {
        "Search file paths using a glob pattern (examples: \"**/*.ts\", \"src/**/*.tsx\")."
    }

    fn parameters_schema(&self) -> serde_json::Value {
        schema_of::<GlobParams>()
    }

    fn run<'a>(&'a self, ctx: &'a ToolContext, args: serde_json::Value) -> ToolFuture<'a> {
        Box::pin(async move { run_glob(ctx, args) })
    }
}

struct MatchCandidate {
    rel_cwd: String,
    abs_path: PathBuf,
    mtime: Option<SystemTime>,
}

#[allow(clippy::too_many_lines)]
fn run_glob(ctx: &ToolContext, args: serde_json::Value) -> Result<ToolOutput, ToolError> {
    ctx.cancel
        .check()
        .map_err(|e| ToolError::new(ErrorCode::Cancelled, e.to_string()))?;

    let params: GlobParams = serde_json::from_value(args)
        .map_err(|err| ToolError::invalid(format!("Invalid arguments for tool \"glob\": {err}")))?;

    let (target_dir, display_path) = match params.path.as_deref() {
        Some(p) if !p.is_empty() && p != "undefined" && p != "null" && p != "." => {
            let path_buf = PathBuf::from(p);
            let resolved = if path_buf.is_absolute() {
                path_buf
            } else {
                ctx.cwd.join(path_buf)
            };
            (resolved, p.to_string())
        }
        _ => (ctx.cwd.clone(), ".".to_string()),
    };

    if !target_dir.exists() {
        return Err(ToolError::new(
            ErrorCode::FileError,
            format!("Search path does not exist: {display_path}"),
        ));
    }
    if !target_dir.is_dir() {
        return Err(ToolError::new(
            ErrorCode::FileError,
            format!("Search path is not a directory: {display_path}"),
        ));
    }

    let normalized_pattern = params.pattern.replace('\\', "/");
    let clean_pattern = normalized_pattern
        .strip_prefix("./")
        .unwrap_or(&normalized_pattern);

    let has_slash = clean_pattern.contains('/');

    let matcher = globset::GlobBuilder::new(clean_pattern)
        .literal_separator(true)
        .build()
        .map_err(|err| {
            ToolError::invalid(format!(
                "Invalid glob in pattern '{}': {}",
                params.pattern, err
            ))
        })?
        .compile_matcher();

    // In globset, "**/X" might not match "X" at root level if literal_separator is true.
    // Also "a/**/b" might not match "a/b".
    // We create alternate collapsed matchers if "**/" is present.
    let collapsed_matcher = if clean_pattern.contains("**/") {
        let collapsed = clean_pattern.replace("**/", "");
        globset::GlobBuilder::new(&collapsed)
            .literal_separator(true)
            .build()
            .ok()
            .map(|g| g.compile_matcher())
    } else {
        None
    };

    let include_hidden = params.hidden.unwrap_or(false);
    let limit = params.limit.unwrap_or(DEFAULT_GLOB_LIMIT);

    let mut builder = ignore::WalkBuilder::new(&target_dir);
    builder.hidden(!include_hidden);
    builder.git_ignore(true);
    builder.git_global(true);
    builder.git_exclude(true);
    builder.follow_links(false);
    builder.filter_entry(|entry| entry.file_name() != ".git");

    let mut candidates = Vec::new();

    for entry_res in builder.build() {
        ctx.cancel
            .check()
            .map_err(|e| ToolError::new(ErrorCode::Cancelled, e.to_string()))?;

        let Ok(entry) = entry_res else { continue };

        if !entry.file_type().is_some_and(|ft| ft.is_file()) {
            continue;
        }

        let abs_path = entry.path().to_path_buf();
        let rel_target = abs_path.strip_prefix(&target_dir).unwrap_or(&abs_path);
        let rel_target_str = rel_target.to_string_lossy().replace('\\', "/");
        let file_name_str = entry.file_name().to_string_lossy();

        let is_match = if has_slash {
            matcher.is_match(&rel_target_str)
                || collapsed_matcher
                    .as_ref()
                    .is_some_and(|cm| cm.is_match(&rel_target_str))
        } else {
            matcher.is_match(&*file_name_str) || matcher.is_match(&rel_target_str)
        };

        if is_match {
            let rel_cwd = compute_relative_path(&abs_path, &ctx.cwd);
            let mtime = entry.metadata().ok().and_then(|m| m.modified().ok());
            candidates.push(MatchCandidate {
                rel_cwd,
                abs_path,
                mtime,
            });
        }
    }

    // Sort by mtime descending (newest first), tie-breaking by relative path ascending
    candidates.sort_by(|a, b| match (a.mtime, b.mtime) {
        (Some(ta), Some(tb)) => tb.cmp(&ta).then_with(|| a.rel_cwd.cmp(&b.rel_cwd)),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => a.rel_cwd.cmp(&b.rel_cwd),
    });

    let total_count = candidates.len();
    let truncated = total_count > limit;
    candidates.truncate(limit);

    let entries: Vec<GlobEntry> = candidates
        .iter()
        .map(|c| GlobEntry {
            path: c.rel_cwd.clone(),
            entry_type: "file".to_string(),
        })
        .collect();

    let content_lines = to_model_content(&candidates, truncated, limit);

    let details = serde_json::json!({
        "count": entries.len(),
        "truncated": truncated,
        "entries": entries,
    });

    Ok(ToolOutput::text(content_lines).with_details(details))
}

fn to_model_content(candidates: &[MatchCandidate], truncated: bool, limit: usize) -> String {
    if candidates.is_empty() {
        return "No files found".to_string();
    }

    let mut lines: Vec<String> = candidates
        .iter()
        .map(|c| c.abs_path.display().to_string())
        .collect();

    if truncated {
        lines.push(String::new());
        lines.push(format!(
            "(Results are truncated: showing first {limit} results. Consider using a more specific path or pattern.)"
        ));
    }

    lines.join("\n")
}

/// Express `path` relative to `base` with forward slashes (`..` segments when outside).
pub(crate) fn compute_relative_path(path: &Path, base: &Path) -> String {
    if let Ok(rel) = path.strip_prefix(base) {
        return rel.to_string_lossy().replace('\\', "/");
    }

    let path_comps: Vec<_> = path.components().collect();
    let base_comps: Vec<_> = base.components().collect();

    let mut common = 0;
    while common < path_comps.len()
        && common < base_comps.len()
        && path_comps[common] == base_comps[common]
    {
        common += 1;
    }

    if common == 0 {
        return path.to_string_lossy().replace('\\', "/");
    }

    let mut result = PathBuf::new();
    for _ in common..base_comps.len() {
        result.push("..");
    }
    for comp in &path_comps[common..] {
        result.push(comp.as_os_str());
    }

    result.to_string_lossy().replace('\\', "/")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    fn make_ctx(cwd: PathBuf) -> ToolContext {
        ToolContext {
            cwd,
            cancel: resec_sandbox::CancelToken::new(),
            on_update: None,
            metadata: serde_json::Value::Null,
        }
    }

    #[tokio::test]
    async fn test_glob_matches_nested_and_root() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("src").join("sub")).unwrap();
        fs::write(root.join("root.ts"), "root\n").unwrap();
        fs::write(root.join("src").join("visible.ts"), "visible\n").unwrap();
        fs::write(root.join("src").join("sub").join("deep.ts"), "deep\n").unwrap();
        fs::write(root.join("src").join("ignored.txt"), "ignored\n").unwrap();

        let tool = GlobTool::new();
        let ctx = make_ctx(root.to_path_buf());

        let res = tool
            .run(
                &ctx,
                serde_json::json!({
                    "pattern": "**/*.ts"
                }),
            )
            .await
            .unwrap();

        assert!(!res.is_error);
        let details = res.details.unwrap();
        assert_eq!(details["count"], 3);
        assert_eq!(details["truncated"], false);

        let paths: Vec<&str> = details["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["path"].as_str().unwrap())
            .collect();

        assert!(paths.contains(&"root.ts"));
        assert!(paths.contains(&"src/visible.ts"));
        assert!(paths.contains(&"src/sub/deep.ts"));
        assert!(!paths.contains(&"src/ignored.txt"));
    }

    #[tokio::test]
    async fn test_glob_pattern_without_slash_matches_basename() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("a").join("b")).unwrap();
        fs::write(root.join("a").join("file.txt"), "a\n").unwrap();
        fs::write(root.join("a").join("b").join("file.txt"), "b\n").unwrap();
        fs::write(root.join("other.rs"), "other\n").unwrap();

        let tool = GlobTool::new();
        let ctx = make_ctx(root.to_path_buf());

        let res = tool
            .run(
                &ctx,
                serde_json::json!({
                    "pattern": "file.txt"
                }),
            )
            .await
            .unwrap();

        assert!(!res.is_error);
        let details = res.details.unwrap();
        assert_eq!(details["count"], 2);

        let paths: Vec<&str> = details["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["path"].as_str().unwrap())
            .collect();

        assert!(paths.contains(&"a/file.txt"));
        assert!(paths.contains(&"a/b/file.txt"));
    }

    #[tokio::test]
    async fn test_glob_honors_hidden_and_git_directory() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("src")).unwrap();
        fs::create_dir_all(root.join(".hidden_dir")).unwrap();
        fs::create_dir_all(root.join(".git")).unwrap();

        fs::write(root.join("src").join("visible.ts"), "vis\n").unwrap();
        fs::write(root.join(".hidden.ts"), "hid\n").unwrap();
        fs::write(root.join("src").join(".hidden_nested.ts"), "hid_nest\n").unwrap();
        fs::write(root.join(".hidden_dir").join("nested.ts"), "dir_nest\n").unwrap();
        fs::write(root.join(".git").join("config.ts"), "git\n").unwrap();

        let tool = GlobTool::new();
        let ctx = make_ctx(root.to_path_buf());

        // Default hidden = false
        let res_default = tool
            .run(
                &ctx,
                serde_json::json!({
                    "pattern": "**/*.ts"
                }),
            )
            .await
            .unwrap();

        let details = res_default.details.unwrap();
        assert_eq!(details["count"], 1);
        let entries = details["entries"].as_array().unwrap();
        assert_eq!(entries[0]["path"], "src/visible.ts");

        // hidden = true: includes hidden files/dirs but excludes .git
        let res_hidden = tool
            .run(
                &ctx,
                serde_json::json!({
                    "pattern": "**/*.ts",
                    "hidden": true
                }),
            )
            .await
            .unwrap();

        let details_h = res_hidden.details.unwrap();
        assert_eq!(details_h["count"], 4);
        let paths: Vec<&str> = details_h["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["path"].as_str().unwrap())
            .collect();

        assert!(paths.contains(&"src/visible.ts"));
        assert!(paths.contains(&".hidden.ts"));
        assert!(paths.contains(&"src/.hidden_nested.ts"));
        assert!(paths.contains(&".hidden_dir/nested.ts"));
        assert!(!paths.contains(&".git/config.ts"));
    }

    #[tokio::test]
    async fn test_glob_truncation_limit_and_footer() {
        let dir = tempdir().unwrap();
        let root = dir.path();

        for i in 0..15 {
            fs::write(root.join(format!("{i:02}.txt")), "content\n").unwrap();
        }

        let tool = GlobTool::new();
        let ctx = make_ctx(root.to_path_buf());

        let res = tool
            .run(
                &ctx,
                serde_json::json!({
                    "pattern": "*.txt",
                    "limit": 10
                }),
            )
            .await
            .unwrap();

        let details = res.details.unwrap();
        assert_eq!(details["count"], 10);
        assert_eq!(details["truncated"], true);

        let text = res.content[0].as_text().unwrap();
        let lines: Vec<&str> = text.split('\n').collect();
        assert_eq!(lines.len(), 12); // 10 results + blank line + footer
        assert_eq!(lines[10], "");
        assert_eq!(
            lines[11],
            "(Results are truncated: showing first 10 results. Consider using a more specific path or pattern.)"
        );
    }

    #[tokio::test]
    async fn test_glob_no_files_found() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::write(root.join("visible.rs"), "code\n").unwrap();

        let tool = GlobTool::new();
        let ctx = make_ctx(root.to_path_buf());

        let res = tool
            .run(
                &ctx,
                serde_json::json!({
                    "pattern": "*.py"
                }),
            )
            .await
            .unwrap();

        let details = res.details.unwrap();
        assert_eq!(details["count"], 0);
        assert_eq!(details["truncated"], false);
        assert_eq!(res.content[0].as_text().unwrap(), "No files found");
    }

    #[tokio::test]
    async fn test_glob_missing_or_invalid_directory() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::write(root.join("file.txt"), "hello\n").unwrap();

        let tool = GlobTool::new();
        let ctx = make_ctx(root.to_path_buf());

        let err_missing = tool
            .run(
                &ctx,
                serde_json::json!({
                    "path": "missing_dir",
                    "pattern": "*"
                }),
            )
            .await
            .unwrap_err();

        assert_eq!(
            err_missing.message,
            "Search path does not exist: missing_dir"
        );

        let err_not_dir = tool
            .run(
                &ctx,
                serde_json::json!({
                    "path": "file.txt",
                    "pattern": "*"
                }),
            )
            .await
            .unwrap_err();

        assert_eq!(
            err_not_dir.message,
            "Search path is not a directory: file.txt"
        );
    }

    #[tokio::test]
    async fn test_glob_invalid_pattern_syntax() {
        let dir = tempdir().unwrap();
        let root = dir.path();

        let tool = GlobTool::new();
        let ctx = make_ctx(root.to_path_buf());

        let err = tool
            .run(
                &ctx,
                serde_json::json!({
                    "pattern": "["
                }),
            )
            .await
            .unwrap_err();

        assert!(err.message.starts_with("Invalid glob in pattern '[':"));
    }

    #[tokio::test]
    async fn test_glob_mtime_sorting_descending() {
        use std::time::Duration;

        let dir = tempdir().unwrap();
        let root = dir.path();

        let p1 = root.join("older.txt");
        let p2 = root.join("newer.txt");

        fs::write(&p1, "old\n").unwrap();
        fs::write(&p2, "new\n").unwrap();

        let now = SystemTime::now();
        let old_time = now - Duration::from_secs(100);
        let new_time = now;

        let f1 = fs::OpenOptions::new().write(true).open(&p1).unwrap();
        f1.set_times(fs::FileTimes::new().set_modified(old_time))
            .unwrap();
        drop(f1);

        let f2 = fs::OpenOptions::new().write(true).open(&p2).unwrap();
        f2.set_times(fs::FileTimes::new().set_modified(new_time))
            .unwrap();
        drop(f2);

        let tool = GlobTool::new();
        let ctx = make_ctx(root.to_path_buf());

        let res = tool
            .run(
                &ctx,
                serde_json::json!({
                    "pattern": "*.txt"
                }),
            )
            .await
            .unwrap();

        let details = res.details.unwrap();
        let entries = details["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 2);
        // newer.txt must come first because of mtime descending sort
        assert_eq!(entries[0]["path"], "newer.txt");
        assert_eq!(entries[1]["path"], "older.txt");
    }

    #[tokio::test]
    async fn test_glob_subpath_and_placeholders() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("src").join("pkg")).unwrap();
        fs::write(
            root.join("src").join("pkg").join("lib.rs"),
            "pub fn a() {}\n",
        )
        .unwrap();
        fs::write(root.join("root.rs"), "// root\n").unwrap();

        let tool = GlobTool::new();
        let ctx = make_ctx(root.to_path_buf());

        // Searching within "src"
        let res = tool
            .run(
                &ctx,
                serde_json::json!({
                    "path": "src",
                    "pattern": "**/*.rs"
                }),
            )
            .await
            .unwrap();

        let details = res.details.unwrap();
        assert_eq!(details["count"], 1);
        let entries = details["entries"].as_array().unwrap();
        assert_eq!(entries[0]["path"], "src/pkg/lib.rs");

        // "undefined" placeholder defaults to cwd
        let res_undef = tool
            .run(
                &ctx,
                serde_json::json!({
                    "path": "undefined",
                    "pattern": "root.rs"
                }),
            )
            .await
            .unwrap();

        assert_eq!(res_undef.details.unwrap()["count"], 1);
    }

    #[tokio::test]
    async fn test_glob_cancellation() {
        let dir = tempdir().unwrap();
        let root = dir.path();

        let tool = GlobTool::new();
        let ctx = make_ctx(root.to_path_buf());
        ctx.cancel.cancel();

        let err = tool
            .run(
                &ctx,
                serde_json::json!({
                    "pattern": "*"
                }),
            )
            .await
            .unwrap_err();

        assert_eq!(err.code, ErrorCode::Cancelled);
    }
}
