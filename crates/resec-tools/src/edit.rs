//! `OpenCode`-parity `edit` tool for exact text replacement.
//!
//! Adapted from `OpenCode` (`packages/core/src/tool/plugin/edit.ts`).

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::diff::{create_unified_diff, has_bom_bytes, join_bom, split_bom, DiffStatus};
use crate::error::{ErrorCode, ToolError};
use crate::mutation_queue::with_file_mutation_queue;
use crate::tool_def::{schema_of, Tool, ToolContext, ToolFuture, ToolOutput};

/// Input parameters for the `edit` tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct EditParams {
    /// File to edit.
    #[schemars(description = "File to edit")]
    pub path: String,
    /// Exact text to find and replace.
    #[serde(
        rename = "oldString",
        alias = "old_string",
        alias = "oldText",
        alias = "old_text"
    )]
    #[schemars(description = "Exact text to find and replace")]
    pub old_string: String,
    /// Text to replace oldString with (must differ from oldString).
    #[serde(
        rename = "newString",
        alias = "new_string",
        alias = "newText",
        alias = "new_text"
    )]
    #[schemars(description = "Text to replace oldString with (must differ from oldString)")]
    pub new_string: String,
    /// Whether to replace every occurrence of oldString. When false, oldString must match exactly once. Defaults to false.
    #[serde(
        default,
        rename = "replaceAll",
        alias = "replace_all",
        skip_serializing_if = "Option::is_none"
    )]
    #[schemars(
        description = "Whether to replace every occurrence of oldString. When false, oldString must match exactly once. Defaults to false."
    )]
    pub replace_all: Option<bool>,
}

/// `OpenCode`-parity file edit tool (`edit`).
#[derive(Debug, Default, Clone, Copy)]
pub struct EditTool;

impl EditTool {
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl Tool for EditTool {
    fn id(&self) -> &'static str {
        "edit"
    }

    fn description(&self) -> &'static str {
        "Edit the contents of a file by finding and replacing exact text. When editing text from Read output, preserve the exact indentation (tabs or spaces) and omit the line-number prefix, such as `1: `. Never include the prefix in oldString or newString. Write line breaks as \\n; the file's existing CRLF or LF line endings are matched and preserved. To change line endings themselves, make oldString and newString differ only in \\r; that edit applies to the exact bytes. If there is no exact match, the edit retries while ignoring typographic quote, dash, and space variants, then trailing whitespace on each line. The edit fails if oldString is not found. By default, oldString must identify a UNIQUE location. Multiple matches FAIL unless replaceAll is true. Add more surrounding context to disambiguate, or set replaceAll to true to replace every occurrence. Use replaceAll when the change should apply to every occurrence, such as renaming a variable."
    }

    fn parameters_schema(&self) -> Value {
        schema_of::<EditParams>()
    }

    fn run<'a>(&'a self, ctx: &'a ToolContext, input: Value) -> ToolFuture<'a> {
        Box::pin(async move {
            ctx.cancel.check().map_err(ToolError::from)?;

            let params: EditParams = serde_json::from_value(input)
                .map_err(|e| ToolError::invalid(format!("Invalid edit parameters: {e}")))?;

            if params.path.trim().is_empty() {
                return Err(ToolError::invalid("Path cannot be empty"));
            }

            if params.old_string == params.new_string {
                return Err(ToolError::invalid(
                    "No changes to apply: oldString and newString are identical.",
                ));
            }

            if params.old_string.is_empty() {
                return Err(ToolError::invalid(
                    "oldString must not be empty. Use write to create or overwrite a file.",
                ));
            }

            let target = resolve_path(&ctx.cwd, &params.path);
            let display_path = params.path.replace('\\', "/");

            with_file_mutation_queue(&target, || async {
                ctx.cancel.check().map_err(ToolError::from)?;
                execute_edit(&target, &display_path, &params)
            })
            .await
        })
    }
}

fn resolve_path(cwd: &Path, requested: &str) -> PathBuf {
    let p = Path::new(requested);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        cwd.join(p)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct MatchSpan {
    start: usize,
    end: usize,
}

#[derive(Debug, Clone, Copy)]
struct ViewChar {
    ch: char,
    source_byte_start: usize,
    source_byte_end: usize,
}

fn map_typographic_char(ch: char) -> char {
    match ch {
        '‘' | '’' | '‚' | '‛' => '\'',
        '“' | '”' | '„' | '‟' => '"',
        '‐' | '‑' | '‒' | '–' | '—' | '―' | '−' => '-',
        '\u{00A0}' | '\u{202F}' | '\u{205F}' | '\u{3000}' => ' ',
        c if ('\u{2002}'..='\u{200A}').contains(&c) => ' ',
        c => c,
    }
}

fn normalize_for_match(value: &str) -> String {
    value.chars().map(map_typographic_char).collect()
}

fn build_view_chars(source: &str) -> Vec<ViewChar> {
    let mut view = Vec::new();
    let mut chars = source.char_indices().peekable();

    while let Some((byte_pos, ch)) = chars.next() {
        if ch == '\r' && chars.peek().is_some_and(|(_, next_ch)| *next_ch == '\n') {
            let (_, nl) = chars.next().unwrap_or((byte_pos + 1, '\n'));
            view.push(ViewChar {
                ch: nl,
                source_byte_start: byte_pos,
                source_byte_end: byte_pos + 2,
            });
        } else {
            view.push(ViewChar {
                ch,
                source_byte_start: byte_pos,
                source_byte_end: byte_pos + ch.len_utf8(),
            });
        }
    }

    view
}

fn find_char_occurrences(view: &[char], search: &[char]) -> Vec<MatchSpan> {
    if search.is_empty() || search.len() > view.len() {
        return Vec::new();
    }
    let mut results = Vec::new();
    let limit = view.len() - search.len();
    let mut idx = 0usize;
    while idx <= limit {
        if &view[idx..idx + search.len()] == search {
            results.push(MatchSpan {
                start: idx,
                end: idx + search.len(),
            });
            idx += search.len();
        } else {
            idx += 1;
        }
    }
    results
}

fn find_line_occurrences(view_chars: &[ViewChar], search: &str) -> Vec<MatchSpan> {
    let trailing_newline = search.ends_with('\n');
    let mut expected: Vec<&str> = search.split('\n').collect();
    if trailing_newline && expected.last() == Some(&"") {
        expected.pop();
    }

    // Split view_chars into lines
    let mut lines: Vec<(usize, usize, String, bool)> = Vec::new(); // (start_idx, end_idx, text, has_newline)
    let mut start_idx = 0usize;
    let mut line_buf = String::new();

    for (idx, vc) in view_chars.iter().enumerate() {
        if vc.ch == '\n' {
            lines.push((start_idx, idx + 1, std::mem::take(&mut line_buf), true));
            start_idx = idx + 1;
        } else {
            line_buf.push(vc.ch);
        }
    }
    if start_idx < view_chars.len() || !line_buf.is_empty() {
        lines.push((start_idx, view_chars.len(), line_buf, false));
    }

    let mut candidates = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        if i + expected.len() > lines.len() {
            break;
        }
        let actual = &lines[i..i + expected.len()];
        let matches = actual.iter().zip(&expected).all(|(act, exp)| {
            normalize_for_match(act.2.trim_end()) == normalize_for_match(exp.trim_end())
        });
        if matches {
            if let Some(last) = actual.last() {
                if !trailing_newline || last.3 {
                    let end_idx = if trailing_newline {
                        last.1
                    } else {
                        // End before the trailing newline if any
                        if last.3 && last.1 > 0 {
                            last.1 - 1
                        } else {
                            last.1
                        }
                    };
                    candidates.push(MatchSpan {
                        start: line.0,
                        end: end_idx,
                    });
                }
            }
        }
    }

    let mut filtered: Vec<MatchSpan> = Vec::new();
    for c in candidates {
        if !filtered.iter().any(|m| m.end > c.start && m.start < c.end) {
            filtered.push(c);
        }
    }
    filtered
}

fn detect_dominant_line_ending(text: &str, fallback: &str) -> &'static str {
    let crlf_count = text.matches("\r\n").count();
    let lf_count = text.matches('\n').count().saturating_sub(crlf_count);
    match crlf_count.cmp(&lf_count) {
        std::cmp::Ordering::Equal => {
            if fallback == "\r\n" {
                "\r\n"
            } else {
                "\n"
            }
        }
        std::cmp::Ordering::Greater => "\r\n",
        std::cmp::Ordering::Less => "\n",
    }
}

fn generate_miss_hint(source: &str, old_string: &str, new_string: &str) -> Option<String> {
    let view = source.replace("\r\n", "\n");
    let replacement = new_string.replace("\r\n", "\n");

    if replacement.trim().len() >= 20
        && normalize_for_match(&view).contains(&normalize_for_match(&replacement))
    {
        return Some(
            "newString is already in the file, so this edit may already be applied.".to_string(),
        );
    }

    let key = |line: &str| {
        let norm = normalize_for_match(line);
        let words = norm.split_whitespace().collect::<Vec<_>>();
        words.join(" ")
    };

    let distinct = |line: &str| line.chars().any(char::is_alphanumeric);

    let lines: Vec<&str> = view.split('\n').collect();
    let search_clean = old_string.replace("\r\n", "\n");
    let search: Vec<&str> = search_clean.split('\n').collect();

    let mut positions: HashMap<String, Vec<usize>> = HashMap::new();
    for (i, line) in lines.iter().enumerate() {
        let val = key(line);
        if distinct(&val) {
            positions.entry(val).or_default().push(i);
        }
    }

    let mut votes: HashMap<isize, usize> = HashMap::new();
    let mut wanted = 0usize;
    for (offset, line) in search.iter().enumerate() {
        let val = key(line);
        if distinct(&val) {
            wanted += 1;
            if let Some(indices) = positions.get(&val) {
                for &idx in indices {
                    let diff =
                        isize::try_from(idx).unwrap_or(0) - isize::try_from(offset).unwrap_or(0);
                    *votes.entry(diff).or_insert(0) += 1;
                }
            }
        }
    }

    let mut best_start = 0isize;
    let mut best_count = 0usize;
    for (&start, &count) in &votes {
        if count > best_count {
            best_count = count;
            best_start = start;
        }
    }

    if best_count == 0 || best_count * 2 < wanted {
        return None;
    }

    let mut matched = Vec::new();
    for (offset, line) in search.iter().enumerate() {
        let val = key(line);
        if !val.is_empty() {
            let target_idx = best_start + isize::try_from(offset).unwrap_or(0);
            if let Ok(uidx) = usize::try_from(target_idx) {
                if uidx < lines.len() && key(lines[uidx]) == val {
                    matched.push(uidx);
                }
            }
        }
    }

    if matched.is_empty() {
        return None;
    }

    let from = matched[0];
    let last = *matched.last().unwrap_or(&from);
    let to = (last + 1).min(from + 12);

    let mut hint_lines = vec!["The closest lines in the file:".to_string()];
    for (i, line) in lines[from..to].iter().enumerate() {
        let line_num = from + i + 1;
        let displayed = if line.len() > 200 {
            format!("{}…", &line[..200])
        } else {
            (*line).to_string()
        };
        hint_lines.push(format!("{line_num}: {displayed}"));
    }

    Some(hint_lines.join("\n"))
}

#[allow(clippy::too_many_lines)]
fn execute_edit(
    target: &Path,
    display_path: &str,
    params: &EditParams,
) -> Result<ToolOutput, ToolError> {
    if !target.exists() {
        return Err(ToolError::new(
            ErrorCode::NotFound,
            format!("File not found: {display_path}"),
        ));
    }

    if target.is_dir() {
        return Err(ToolError::new(
            ErrorCode::FileError,
            format!("Path is a directory, not a file: {display_path}"),
        ));
    }

    let raw_bytes = std::fs::read(target)
        .map_err(|e| ToolError::io(format!("Failed to read file {display_path}"), &e))?;
    let had_bom = has_bom_bytes(&raw_bytes);
    let raw_str = String::from_utf8_lossy(&raw_bytes);
    let (_, source_clean) = split_bom(&raw_str);
    let source = source_clean.to_string();

    let endings_only = params.old_string.replace('\r', "") == params.new_string.replace('\r', "");

    let (matches, replaced) = if endings_only {
        let mut found = Vec::new();
        let mut off = 0usize;
        while let Some(pos) = source[off..].find(&params.old_string) {
            let start = off + pos;
            let end = start + params.old_string.len();
            found.push(MatchSpan { start, end });
            off = end;
        }

        let count = found.len();
        let target_matches = if params.replace_all == Some(true) {
            found
        } else {
            found.into_iter().take(1).collect()
        };

        let mut res = source.clone();
        for m in target_matches.iter().rev() {
            res.replace_range(m.start..m.end, &params.new_string);
        }
        (count, res)
    } else {
        let view_chars = build_view_chars(&source);
        let raw_view_chars: Vec<char> = view_chars.iter().map(|vc| vc.ch).collect();

        let search_clean = params.old_string.replace("\r\n", "\n");
        let search_chars: Vec<char> = search_clean.chars().collect();
        let replacement_clean = params.new_string.replace("\r\n", "\n");

        let file_ending = detect_dominant_line_ending(&source, "\n");

        let exact = find_char_occurrences(&raw_view_chars, &search_chars);
        let candidates = if exact.is_empty() {
            let norm_view: Vec<char> = raw_view_chars
                .iter()
                .copied()
                .map(map_typographic_char)
                .collect();
            let norm_search: Vec<char> = search_chars
                .iter()
                .copied()
                .map(map_typographic_char)
                .collect();
            let unicode = find_char_occurrences(&norm_view, &norm_search);
            if unicode.is_empty() {
                find_line_occurrences(&view_chars, &search_clean)
            } else {
                unicode
            }
        } else {
            exact
        };

        let count = candidates.len();
        let target_matches: Vec<MatchSpan> = candidates
            .iter()
            .filter_map(|m| {
                if m.start < view_chars.len() && m.end <= view_chars.len() && m.start < m.end {
                    let source_byte_start = view_chars[m.start].source_byte_start;
                    let source_byte_end = view_chars[m.end - 1].source_byte_end;
                    Some(MatchSpan {
                        start: source_byte_start,
                        end: source_byte_end,
                    })
                } else {
                    None
                }
            })
            .collect();

        let applied = if params.replace_all == Some(true) {
            target_matches
        } else {
            target_matches.into_iter().take(1).collect()
        };

        let mut res = source.clone();
        for m in applied.iter().rev() {
            let region = &source[m.start..m.end];
            let ending = detect_dominant_line_ending(region, file_ending);
            let region_replacement = if ending == "\r\n" {
                replacement_clean.replace('\n', "\r\n")
            } else {
                replacement_clean.clone()
            };
            res.replace_range(m.start..m.end, &region_replacement);
        }
        (count, res)
    };

    if matches == 0 {
        let hint = generate_miss_hint(&source, &params.old_string, &params.new_string);
        let hint_suffix = hint.map(|h| format!("\n\n{h}")).unwrap_or_default();
        return Err(ToolError::invalid(format!(
            "Could not find oldString in {display_path}. It must match exactly, including whitespace and indentation.{hint_suffix}"
        )));
    }

    if matches > 1 && params.replace_all != Some(true) {
        return Err(ToolError::invalid(format!(
            "Found {matches} matches for oldString, but expected exactly one. Add more surrounding context to make oldString unique, or set replaceAll to true to replace every occurrence."
        )));
    }

    if replaced == source {
        let msg = if endings_only {
            format!("No changes to apply: {display_path} already has those line endings.")
        } else {
            format!("No changes to apply: the edit leaves {display_path} unchanged. Line endings follow the file; to change them, write \\r explicitly in oldString or newString.")
        };
        return Err(ToolError::invalid(msg));
    }

    let diff = create_unified_diff(display_path, &source, &replaced, DiffStatus::Modified);
    let final_bytes = join_bom(&replaced, had_bom);

    std::fs::write(target, final_bytes.as_bytes())
        .map_err(|e| ToolError::io(format!("Failed to write edited file {display_path}"), &e))?;

    let replacements = if params.replace_all == Some(true) {
        matches
    } else {
        1
    };
    let s_suffix = if replacements == 1 { "" } else { "s" };
    let message = format!("Edited {display_path} ({replacements} replacement{s_suffix})");
    let diff_json = serde_json::to_value(&diff).unwrap_or(Value::Null);

    Ok(ToolOutput::text(message).with_details(serde_json::json!({ "diff": diff_json })))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[tokio::test]
    async fn edits_single_exact_match() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("code.rs");
        std::fs::write(&path, "fn old_func() {\n    42\n}\n").expect("write");

        let tool = EditTool::new();
        let ctx = ToolContext::new(dir.path());

        let input = serde_json::json!({
            "path": "code.rs",
            "oldString": "fn old_func() {\n    42\n}",
            "newString": "fn new_func() {\n    100\n}"
        });

        let out = tool.run(&ctx, input).await.expect("edit");
        assert!(!out.is_error);
        assert_eq!(out.first_text(), Some("Edited code.rs (1 replacement)"));

        let content = std::fs::read_to_string(&path).expect("read");
        assert_eq!(content, "fn new_func() {\n    100\n}\n");

        let details = out.details.expect("details");
        let diff = &details["diff"];
        assert_eq!(diff["status"], "modified");
        assert_eq!(diff["additions"], 2);
        assert_eq!(diff["deletions"], 2);
    }

    #[tokio::test]
    async fn replaces_all_when_requested() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("vars.txt");
        std::fs::write(&path, "foo = 1;\nbar = foo + 2;\nreturn foo;\n").expect("write");

        let tool = EditTool::new();
        let ctx = ToolContext::new(dir.path());

        let input = serde_json::json!({
            "path": "vars.txt",
            "oldString": "foo",
            "newString": "baz",
            "replaceAll": true
        });

        let out = tool.run(&ctx, input).await.expect("edit");
        assert_eq!(out.first_text(), Some("Edited vars.txt (3 replacements)"));

        let content = std::fs::read_to_string(&path).expect("read");
        assert_eq!(content, "baz = 1;\nbar = baz + 2;\nreturn baz;\n");
    }

    #[tokio::test]
    async fn fails_on_multiple_matches_without_replace_all() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("dups.txt");
        std::fs::write(&path, "val\nval\n").expect("write");

        let tool = EditTool::new();
        let ctx = ToolContext::new(dir.path());

        let input = serde_json::json!({
            "path": "dups.txt",
            "oldString": "val",
            "newString": "unique"
        });

        let err = tool.run(&ctx, input).await.expect_err("should fail");
        assert!(err.message.contains("Found 2 matches for oldString"));
    }

    #[tokio::test]
    async fn fallback_typographic_quotes_and_spaces() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("quotes.txt");
        // Source has curly quotes
        std::fs::write(&path, "let title = “Hello World”;\n").expect("write");

        let tool = EditTool::new();
        let ctx = ToolContext::new(dir.path());

        // Model searched using plain straight quotes
        let input = serde_json::json!({
            "path": "quotes.txt",
            "oldString": "let title = \"Hello World\";",
            "newString": "let title = \"ReSec AI\";"
        });

        let out = tool.run(&ctx, input).await.expect("edit");
        assert_eq!(out.first_text(), Some("Edited quotes.txt (1 replacement)"));

        let content = std::fs::read_to_string(&path).expect("read");
        assert_eq!(content, "let title = \"ReSec AI\";\n");
    }

    #[tokio::test]
    async fn fallback_trailing_whitespace() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("trailing.txt");
        // Source has trailing spaces on line 1
        std::fs::write(&path, "line one   \nline two\n").expect("write");

        let tool = EditTool::new();
        let ctx = ToolContext::new(dir.path());

        // Model provided line without trailing spaces
        let input = serde_json::json!({
            "path": "trailing.txt",
            "oldString": "line one\nline two",
            "newString": "line one replaced\nline two"
        });

        let out = tool.run(&ctx, input).await.expect("edit");
        assert_eq!(
            out.first_text(),
            Some("Edited trailing.txt (1 replacement)")
        );

        let content = std::fs::read_to_string(&path).expect("read");
        assert_eq!(content, "line one replaced\nline two\n");
    }

    #[tokio::test]
    async fn miss_hint_identifies_already_applied_edit() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("already.txt");
        std::fs::write(&path, "const TARGET_VALUE = 42;\n").expect("write");

        let tool = EditTool::new();
        let ctx = ToolContext::new(dir.path());

        let input = serde_json::json!({
            "path": "already.txt",
            "oldString": "const OLD_VAL = 10;",
            "newString": "const TARGET_VALUE = 42;"
        });

        let err = tool.run(&ctx, input).await.expect_err("should fail");
        assert!(err.message.contains("newString is already in the file"));
    }
}
