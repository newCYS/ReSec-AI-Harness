//! In-process content search tool built on the ripgrep engine crates.
//!
//! Behaviour spec: `OpenCode` (`packages/core/src/tool/plugin/grep.ts`,
//! `packages/core/src/ripgrep.ts`). No external `rg` binary is required: the
//! search runs through `grep-searcher` / `grep-regex` and walks with `ignore`.

use std::path::{Path, PathBuf};

use grep_matcher::Matcher;
use grep_regex::{RegexMatcher, RegexMatcherBuilder};
use grep_searcher::{BinaryDetection, Searcher, SearcherBuilder, Sink, SinkMatch};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::error::ToolError;
use crate::glob::{compute_relative_path, GlobEntry};
use crate::tool_def::{schema_of, Tool, ToolContext, ToolFuture, ToolOutput};

/// Default maximum number of matching lines returned.
pub const DEFAULT_GREP_LIMIT: usize = 100;
/// Matched line text longer than this many characters is clipped with `...`.
pub const MAX_GREP_LINE_CHARS: usize = 2_000;
/// Maximum submatches recorded per matching line.
pub const MAX_GREP_SUBMATCHES: usize = 100;

const TRUNCATION_FOOTER_TAIL: &str = "results. Consider using a more specific path or pattern.)";

/// Parameters for the `grep` tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct GrepParams {
    /// Regular expression or literal text to match in file contents.
    pub pattern: String,
    /// File or directory to search. Defaults to the current working directory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Glob pattern to filter files (for example, "*.js" or "*.{ts,tsx}").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include: Option<String>,
    /// Treat `pattern` as exact text instead of a regular expression (default: false).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub literal: Option<bool>,
    /// Use case-sensitive matching (default: true).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case_sensitive: Option<bool>,
    /// Maximum number of matching lines to return (default: 100).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<usize>,
}

/// One submatch inside a matching line (byte offsets into the line).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GrepSubmatch {
    pub text: String,
    pub start: usize,
    pub end: usize,
}

/// One matching line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct GrepMatch {
    /// File containing the match, relative to the working directory.
    pub entry: GlobEntry,
    /// 1-based line number.
    pub line: u64,
    /// Absolute byte offset of the start of the line within the file.
    pub offset: u64,
    /// Line text including its terminator (clipped at 2000 chars).
    pub text: String,
    pub submatches: Vec<GrepSubmatch>,
}

/// The `grep` tool.
#[derive(Debug, Clone, Default)]
pub struct GrepTool;

impl GrepTool {
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl Tool for GrepTool {
    fn id(&self) -> &'static str {
        "grep"
    }

    fn description(&self) -> &'static str {
        "Search file contents using ripgrep's regular expression syntax or literal text matching. Use it to locate specific code, symbols, or text patterns, and narrow searches with `path` or `include`. Returns matching file paths, line numbers, and line previews."
    }

    fn parameters_schema(&self) -> serde_json::Value {
        schema_of::<GrepParams>()
    }

    fn run<'a>(&'a self, ctx: &'a ToolContext, args: serde_json::Value) -> ToolFuture<'a> {
        Box::pin(async move { run_grep(ctx, args) })
    }
}

/// A located match before relative-path rendering.
struct Found {
    abs_path: PathBuf,
    item: GrepMatch,
}

/// Include-glob filter with ripgrep semantics: slash-free globs match the basename.
struct IncludeFilter {
    matcher: globset::GlobMatcher,
    match_basename: bool,
}

impl IncludeFilter {
    fn build(raw: &str) -> Result<Self, ToolError> {
        let normalized = raw.replace('\\', "/");
        let clean = normalized.strip_prefix("./").unwrap_or(&normalized);
        let glob = globset::GlobBuilder::new(clean)
            .literal_separator(true)
            .build()
            .map_err(|err| {
                ToolError::invalid(format!("Invalid glob in include '{raw}': {}", err.kind()))
            })?;
        Ok(Self {
            matcher: glob.compile_matcher(),
            match_basename: !clean.contains('/'),
        })
    }

    fn accepts(&self, rel_to_root: &str, file_name: &str) -> bool {
        if self.match_basename {
            self.matcher.is_match(file_name)
        } else {
            self.matcher.is_match(rel_to_root)
        }
    }
}

/// Sink that records matching lines up to `cap` and stops early.
struct Collector<'a> {
    matcher: &'a RegexMatcher,
    abs_path: &'a Path,
    rel_path: &'a str,
    out: &'a mut Vec<Found>,
    cap: usize,
    cancel: &'a resec_sandbox::CancelToken,
    cancelled: bool,
}

impl Sink for Collector<'_> {
    type Error = std::io::Error;

    fn matched(&mut self, _searcher: &Searcher, mat: &SinkMatch<'_>) -> Result<bool, Self::Error> {
        if self.cancel.is_cancelled() {
            self.cancelled = true;
            return Ok(false);
        }
        let bytes = mat.bytes();
        let mut submatches = Vec::new();
        self.matcher
            .find_iter(bytes, |m| {
                let slice = bytes.get(m.start()..m.end()).unwrap_or_default();
                submatches.push(GrepSubmatch {
                    text: String::from_utf8_lossy(slice).into_owned(),
                    start: m.start(),
                    end: m.end(),
                });
                submatches.len() < MAX_GREP_SUBMATCHES
            })
            .map_err(std::io::Error::other)?;

        self.out.push(Found {
            abs_path: self.abs_path.to_path_buf(),
            item: GrepMatch {
                entry: GlobEntry {
                    path: self.rel_path.to_string(),
                    entry_type: "file".to_string(),
                },
                line: mat.line_number().unwrap_or_default(),
                offset: mat.absolute_byte_offset(),
                text: clip_line(&String::from_utf8_lossy(bytes)),
                submatches,
            },
        });
        Ok(self.out.len() < self.cap)
    }
}

fn clip_line(text: &str) -> String {
    if text.chars().count() <= MAX_GREP_LINE_CHARS {
        return text.to_string();
    }
    let prefix: String = text.chars().take(MAX_GREP_LINE_CHARS).collect();
    format!("{prefix}...")
}

fn resolve_search_path(ctx: &ToolContext, raw: Option<&str>) -> (PathBuf, String) {
    match raw {
        Some(p) if !p.is_empty() && p != "undefined" && p != "null" => {
            let candidate = PathBuf::from(p);
            let resolved = if candidate.is_absolute() {
                candidate
            } else {
                ctx.cwd.join(candidate)
            };
            (resolved, p.to_string())
        }
        _ => (ctx.cwd.clone(), ".".to_string()),
    }
}

/// Search one file; returns `true` when the caller should stop (cap reached or cancelled).
fn search_file(
    searcher: &mut Searcher,
    matcher: &RegexMatcher,
    ctx: &ToolContext,
    abs_path: &Path,
    out: &mut Vec<Found>,
    cap: usize,
) -> Result<bool, ToolError> {
    let rel_path = compute_relative_path(abs_path, &ctx.cwd);
    let mut sink = Collector {
        matcher,
        abs_path,
        rel_path: &rel_path,
        out,
        cap,
        cancel: &ctx.cancel,
        cancelled: false,
    };
    // Unreadable files are skipped silently, matching `rg --no-messages`.
    if let Err(err) = searcher.search_path(matcher, abs_path, &mut sink) {
        tracing::debug!(path = %abs_path.display(), error = %err, "grep skipped unreadable file");
    }
    if sink.cancelled {
        return Err(ToolError::cancelled());
    }
    Ok(sink.out.len() >= cap)
}

fn run_grep(ctx: &ToolContext, args: serde_json::Value) -> Result<ToolOutput, ToolError> {
    if ctx.cancel.is_cancelled() {
        return Err(ToolError::cancelled());
    }

    let params: GrepParams = serde_json::from_value(args)
        .map_err(|err| ToolError::invalid(format!("Invalid arguments for tool \"grep\": {err}")))?;

    if params.pattern.is_empty() {
        return Err(ToolError::invalid("Pattern must not be empty"));
    }
    let limit = params.limit.unwrap_or(DEFAULT_GREP_LIMIT);
    if limit == 0 {
        return Err(ToolError::invalid("Limit must be a positive integer"));
    }

    let (target, display) = resolve_search_path(ctx, params.path.as_deref());
    let meta = std::fs::metadata(&target)
        .map_err(|_| ToolError::not_found(format!("Search path does not exist: {display}")))?;

    let matcher = RegexMatcherBuilder::new()
        .case_insensitive(!params.case_sensitive.unwrap_or(true))
        .fixed_strings(params.literal.unwrap_or(false))
        .line_terminator(Some(b'\n'))
        .build(&params.pattern)
        .map_err(|err| ToolError::invalid(format!("Invalid regex pattern: {err}")))?;

    let include = params
        .include
        .as_deref()
        .filter(|s| !s.is_empty())
        .map(IncludeFilter::build)
        .transpose()?;

    let mut searcher = SearcherBuilder::new()
        .binary_detection(BinaryDetection::quit(0))
        .line_number(true)
        .build();

    // Fetch one past the limit so truncation is known without a second pass.
    let cap = limit.saturating_add(1);
    let mut found: Vec<Found> = Vec::new();

    if meta.is_file() {
        search_file(&mut searcher, &matcher, ctx, &target, &mut found, cap)?;
    } else {
        let mut builder = ignore::WalkBuilder::new(&target);
        builder
            .hidden(false)
            .git_ignore(true)
            .git_global(true)
            .git_exclude(true)
            .follow_links(false)
            .sort_by_file_name(std::cmp::Ord::cmp)
            .filter_entry(|entry| entry.file_name() != ".git");

        for entry in builder.build() {
            if ctx.cancel.is_cancelled() {
                return Err(ToolError::cancelled());
            }
            let Ok(entry) = entry else { continue };
            if !entry.file_type().is_some_and(|ft| ft.is_file()) {
                continue;
            }
            if let Some(filter) = &include {
                let rel_root = entry
                    .path()
                    .strip_prefix(&target)
                    .unwrap_or_else(|_| entry.path())
                    .to_string_lossy()
                    .replace('\\', "/");
                let name = entry.file_name().to_string_lossy();
                if !filter.accepts(&rel_root, &name) {
                    continue;
                }
            }
            if search_file(&mut searcher, &matcher, ctx, entry.path(), &mut found, cap)? {
                break;
            }
        }
    }

    let truncated = found.len() > limit;
    found.truncate(limit);

    let content = to_model_content(&found, truncated);
    let results: Vec<&GrepMatch> = found.iter().map(|f| &f.item).collect();
    let details = serde_json::json!({
        "matches": found.len(),
        "truncated": truncated,
        "results": results,
    });
    Ok(ToolOutput::text(content).with_details(details))
}

/// Group matches per file: `Found N matches`, `<abs path>:`, `  Line L: text`.
fn to_model_content(found: &[Found], truncated: bool) -> String {
    let mut lines = if found.is_empty() {
        vec!["No matches found".to_string()]
    } else {
        vec![format!("Found {} matches", found.len())]
    };
    let mut current: Option<&Path> = None;
    for f in found {
        if current != Some(f.abs_path.as_path()) {
            if current.is_some() {
                lines.push(String::new());
            }
            current = Some(f.abs_path.as_path());
            lines.push(format!("{}:", f.abs_path.display()));
        }
        let text = f.item.text.trim_end_matches(['\n', '\r']);
        lines.push(format!("  Line {}: {text}", f.item.line));
    }
    if truncated {
        lines.push(String::new());
        lines.push(format!(
            "(Results are truncated: showing first {} {TRUNCATION_FOOTER_TAIL}",
            found.len()
        ));
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorCode;
    use std::fs;
    use tempfile::tempdir;

    fn ctx(cwd: &Path) -> ToolContext {
        ToolContext {
            cwd: cwd.to_path_buf(),
            cancel: resec_sandbox::CancelToken::new(),
            on_update: None,
            metadata: serde_json::Value::Null,
        }
    }

    async fn grep(cwd: &Path, args: serde_json::Value) -> Result<ToolOutput, ToolError> {
        GrepTool::new().run(&ctx(cwd), args).await
    }

    fn result_paths(out: &ToolOutput) -> Vec<String> {
        out.details.as_ref().unwrap()["results"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["entry"]["path"].as_str().unwrap().to_string())
            .collect()
    }

    #[tokio::test]
    async fn finds_matches_with_line_offset_and_submatches() {
        let dir = tempdir().unwrap();
        fs::write(dir.path().join("a.txt"), "hay\nneedle here needle\n").unwrap();

        let out = grep(dir.path(), serde_json::json!({ "pattern": "needle" }))
            .await
            .unwrap();
        let d = out.details.as_ref().unwrap();
        assert_eq!(d["matches"], 1);
        assert_eq!(d["truncated"], false);
        let r = &d["results"][0];
        assert_eq!(r["entry"]["path"], "a.txt");
        assert_eq!(r["entry"]["type"], "file");
        assert_eq!(r["line"], 2);
        assert_eq!(r["offset"], 4);
        assert_eq!(r["text"], "needle here needle\n");
        assert_eq!(r["submatches"].as_array().unwrap().len(), 2);
        assert_eq!(r["submatches"][1]["start"], 12);
        assert_eq!(r["submatches"][1]["end"], 18);

        let text = out.first_text().unwrap();
        assert!(text.starts_with("Found 1 matches\n"));
        assert!(text.ends_with("  Line 2: needle here needle"));
    }

    #[tokio::test]
    async fn reports_no_matches() {
        let dir = tempdir().unwrap();
        fs::write(dir.path().join("file.txt"), "haystack\n").unwrap();
        let out = grep(dir.path(), serde_json::json!({ "pattern": "needle" }))
            .await
            .unwrap();
        assert_eq!(out.first_text().unwrap(), "No matches found");
        assert_eq!(out.details.unwrap()["matches"], 0);
    }

    #[tokio::test]
    async fn rejects_empty_pattern_and_invalid_regex() {
        let dir = tempdir().unwrap();
        let err = grep(dir.path(), serde_json::json!({ "pattern": "" }))
            .await
            .unwrap_err();
        assert_eq!(err.message, "Pattern must not be empty");
        assert_eq!(err.code, ErrorCode::BadInput);

        let err = grep(dir.path(), serde_json::json!({ "pattern": "[" }))
            .await
            .unwrap_err();
        assert!(err.message.starts_with("Invalid regex pattern:"));
        assert!(err.message.contains("unclosed character class"));
    }

    #[tokio::test]
    async fn invalid_include_glob_reports_reason() {
        let dir = tempdir().unwrap();
        fs::write(dir.path().join("visible.ts"), "needle\n").unwrap();
        let err = grep(
            dir.path(),
            serde_json::json!({ "pattern": "needle", "include": "[" }),
        )
        .await
        .unwrap_err();
        assert_eq!(
            err.message,
            "Invalid glob in include '[': unclosed character class; missing ']'"
        );

        let out = grep(
            dir.path(),
            serde_json::json!({ "pattern": "needle", "include": "*.txt" }),
        )
        .await
        .unwrap();
        assert_eq!(out.details.unwrap()["matches"], 0);
    }

    #[tokio::test]
    async fn include_filters_by_basename_and_braces() {
        let dir = tempdir().unwrap();
        fs::create_dir_all(dir.path().join("src/deep")).unwrap();
        fs::write(dir.path().join("src/deep/a.ts"), "needle\n").unwrap();
        fs::write(dir.path().join("src/b.tsx"), "needle\n").unwrap();
        fs::write(dir.path().join("src/c.js"), "needle\n").unwrap();

        let out = grep(
            dir.path(),
            serde_json::json!({ "pattern": "needle", "include": "*.{ts,tsx}" }),
        )
        .await
        .unwrap();
        let mut paths = result_paths(&out);
        paths.sort();
        assert_eq!(paths, vec!["src/b.tsx", "src/deep/a.ts"]);
    }

    #[tokio::test]
    async fn explicit_file_and_directory_paths() {
        let dir = tempdir().unwrap();
        fs::write(dir.path().join("target.txt"), "needle\n").unwrap();
        fs::write(dir.path().join("other.txt"), "needle\n").unwrap();

        let file = grep(
            dir.path(),
            serde_json::json!({ "path": "target.txt", "pattern": "needle" }),
        )
        .await
        .unwrap();
        assert_eq!(result_paths(&file), vec!["target.txt"]);

        let all = grep(
            dir.path(),
            serde_json::json!({ "path": ".", "pattern": "needle" }),
        )
        .await
        .unwrap();
        let mut paths = result_paths(&all);
        paths.sort();
        assert_eq!(paths, vec!["other.txt", "target.txt"]);
    }

    #[tokio::test]
    async fn missing_search_path_errors() {
        let dir = tempdir().unwrap();
        let err = grep(
            dir.path(),
            serde_json::json!({ "path": "missing", "pattern": "needle" }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.message, "Search path does not exist: missing");
    }

    #[tokio::test]
    async fn literal_and_case_insensitive_modes() {
        let dir = tempdir().unwrap();
        fs::write(dir.path().join("f.txt"), "a.b\naXb\nNEEDLE\n").unwrap();

        let regex = grep(dir.path(), serde_json::json!({ "pattern": "a.b" }))
            .await
            .unwrap();
        assert_eq!(regex.details.unwrap()["matches"], 2);

        let literal = grep(
            dir.path(),
            serde_json::json!({ "pattern": "a.b", "literal": true }),
        )
        .await
        .unwrap();
        assert_eq!(literal.details.unwrap()["matches"], 1);

        let sensitive = grep(dir.path(), serde_json::json!({ "pattern": "needle" }))
            .await
            .unwrap();
        assert_eq!(sensitive.details.unwrap()["matches"], 0);

        let insensitive = grep(
            dir.path(),
            serde_json::json!({ "pattern": "needle", "caseSensitive": false }),
        )
        .await
        .unwrap();
        assert_eq!(insensitive.details.unwrap()["matches"], 1);
    }

    #[tokio::test]
    async fn default_limit_truncates_with_footer() {
        let dir = tempdir().unwrap();
        for i in 0..=DEFAULT_GREP_LIMIT {
            fs::write(dir.path().join(format!("{i:03}.txt")), "needle\n").unwrap();
        }
        let out = grep(dir.path(), serde_json::json!({ "pattern": "needle" }))
            .await
            .unwrap();
        let d = out.details.as_ref().unwrap();
        assert_eq!(d["matches"], DEFAULT_GREP_LIMIT);
        assert_eq!(d["truncated"], true);
        let text = out.first_text().unwrap();
        assert!(text.starts_with(&format!("Found {DEFAULT_GREP_LIMIT} matches\n")));
        assert!(text.ends_with(&format!(
            "(Results are truncated: showing first {DEFAULT_GREP_LIMIT} results. Consider using a more specific path or pattern.)"
        )));
    }

    #[tokio::test]
    async fn searches_hidden_respects_gitignore_skips_git_and_binary() {
        let dir = tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join(".git")).unwrap();
        fs::write(root.join(".git/config"), "needle\n").unwrap();
        fs::write(root.join(".gitignore"), "ignored.txt\n").unwrap();
        fs::write(root.join("ignored.txt"), "needle\n").unwrap();
        fs::write(root.join(".hidden.txt"), "needle\n").unwrap();
        fs::write(root.join("bin.dat"), b"needle\x00\x01\x02").unwrap();
        fs::write(root.join("visible.txt"), "needle\n").unwrap();

        let out = grep(root, serde_json::json!({ "pattern": "needle" }))
            .await
            .unwrap();
        let mut paths = result_paths(&out);
        paths.sort();
        assert_eq!(paths, vec![".hidden.txt", "visible.txt"]);
    }

    #[tokio::test]
    async fn clips_long_lines() {
        let dir = tempdir().unwrap();
        let long = format!("needle{}\n", "x".repeat(3_000));
        fs::write(dir.path().join("long.txt"), long).unwrap();
        let out = grep(dir.path(), serde_json::json!({ "pattern": "needle" }))
            .await
            .unwrap();
        let text = out.details.unwrap()["results"][0]["text"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(text.chars().count(), MAX_GREP_LINE_CHARS + 3);
        assert!(text.ends_with("..."));
    }

    #[tokio::test]
    async fn honours_cancellation() {
        let dir = tempdir().unwrap();
        let c = ctx(dir.path());
        c.cancel.cancel();
        let err = GrepTool::new()
            .run(&c, serde_json::json!({ "pattern": "x" }))
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::Cancelled);
    }

    #[tokio::test]
    async fn rejects_zero_limit() {
        let dir = tempdir().unwrap();
        let err = grep(
            dir.path(),
            serde_json::json!({ "pattern": "x", "limit": 0 }),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::BadInput);
    }
}
