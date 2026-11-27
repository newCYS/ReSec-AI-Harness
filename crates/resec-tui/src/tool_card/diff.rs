//! Structured unified-diff extraction and rendering for file-editing tool cards.

use std::fmt::Write as _;

use ratatui::style::Style;
use serde_json::Value;

use super::layout::RowOutput;
use super::ToolCallCard;
use crate::theme::{Theme, ThemeBg, ThemeColor};
use crate::{Line, Span};

/// Maximum diff lines shown per file block when the tool card is collapsed.
const DIFF_PREVIEW_LINES: usize = 8;

/// Maximum leading/trailing unchanged context lines kept when synthesizing an `edit` diff.
const SYNTHETIC_CONTEXT_LINES: usize = 2;

/// Structured diff payload for a single file affected by `edit`, `write`, or `patch`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffBlock {
    pub file: Option<String>,
    pub status: Option<String>,
    pub patch: String,
    pub additions: usize,
    pub deletions: usize,
}

/// Extract structured diff blocks from `card.result.details` or fall back to `card.args`.
#[must_use]
pub fn extract_diffs(card: &ToolCallCard) -> Vec<DiffBlock> {
    if let Some(result) = &card.result {
        let from_details = extract_diffs_from_details(&result.details);
        if !from_details.is_empty() {
            return from_details;
        }
    }
    extract_diffs_from_args(&card.name, &card.args)
}

fn extract_diffs_from_details(details: &Value) -> Vec<DiffBlock> {
    let mut blocks = Vec::new();
    match details.get("diff") {
        Some(Value::Object(obj)) => {
            if let Some(block) = parse_diff_object(obj) {
                blocks.push(block);
            }
        }
        Some(Value::String(patch)) if !patch.trim().is_empty() => {
            let (additions, deletions) = count_patch_changes(patch);
            blocks.push(DiffBlock {
                file: None,
                status: None,
                patch: patch.clone(),
                additions,
                deletions,
            });
        }
        _ => {}
    }
    if let Some(items) = details
        .get("diffs")
        .or_else(|| details.get("files"))
        .and_then(Value::as_array)
    {
        for item in items {
            if let Some(obj) = item.as_object() {
                if let Some(block) = parse_diff_object(obj) {
                    blocks.push(block);
                }
            }
        }
    }
    blocks
}

fn parse_diff_object(obj: &serde_json::Map<String, Value>) -> Option<DiffBlock> {
    let patch = obj
        .get("patch")
        .or_else(|| obj.get("diff"))
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let file = obj
        .get("file")
        .or_else(|| obj.get("path"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let status = obj
        .get("status")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let has_counts = obj.get("additions").is_some() || obj.get("deletions").is_some();
    if patch.trim().is_empty() && !has_counts && file.is_none() {
        return None;
    }
    let (counted_add, counted_del) = count_patch_changes(&patch);
    let additions = obj
        .get("additions")
        .and_then(Value::as_u64)
        .map_or(counted_add, |v| v as usize);
    let deletions = obj
        .get("deletions")
        .and_then(Value::as_u64)
        .map_or(counted_del, |v| v as usize);
    Some(DiffBlock {
        file,
        status,
        patch,
        additions,
        deletions,
    })
}

fn extract_diffs_from_args(tool_name: &str, args: &Value) -> Vec<DiffBlock> {
    let file = args_file_path(args);
    match tool_name {
        "edit" => {
            let old = args_str(args, &["oldString", "old_string", "oldText", "old_text"]);
            let new = args_str(args, &["newString", "new_string", "newText", "new_text"]);
            let (Some(old), Some(new)) = (old, new) else {
                return Vec::new();
            };
            let patch = synthesize_edit_patch(old, new);
            if patch.is_empty() {
                return Vec::new();
            }
            let (additions, deletions) = count_patch_changes(&patch);
            vec![DiffBlock {
                file,
                status: Some("modified".to_string()),
                patch,
                additions,
                deletions,
            }]
        }
        "write" => {
            let Some(content) = args.get("content").and_then(Value::as_str) else {
                return Vec::new();
            };
            let patch = synthesize_write_patch(content);
            if patch.is_empty() {
                return Vec::new();
            }
            let (additions, deletions) = count_patch_changes(&patch);
            vec![DiffBlock {
                file,
                status: Some("added".to_string()),
                patch,
                additions,
                deletions,
            }]
        }
        "patch" => {
            let Some(raw) = args_str(args, &["patchText", "patch"]) else {
                return Vec::new();
            };
            parse_envelope_patch_blocks(raw)
        }
        _ => Vec::new(),
    }
}

pub(crate) fn args_file_path(args: &Value) -> Option<String> {
    args_str(args, &["path", "filePath", "file_path"])
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

pub(crate) fn args_str<'a>(args: &'a Value, keys: &[&str]) -> Option<&'a str> {
    keys.iter()
        .find_map(|key| args.get(*key).and_then(Value::as_str))
}

fn synthesize_edit_patch(old: &str, new: &str) -> String {
    let old_lines: Vec<&str> = split_lines(old);
    let new_lines: Vec<&str> = split_lines(new);
    let mut prefix = 0usize;
    while prefix < old_lines.len()
        && prefix < new_lines.len()
        && old_lines[prefix] == new_lines[prefix]
    {
        prefix += 1;
    }
    let mut suffix = 0usize;
    while suffix + prefix < old_lines.len()
        && suffix + prefix < new_lines.len()
        && old_lines[old_lines.len() - 1 - suffix] == new_lines[new_lines.len() - 1 - suffix]
    {
        suffix += 1;
    }
    if prefix == old_lines.len() && prefix == new_lines.len() {
        return String::new();
    }
    let ctx_before_start = prefix.saturating_sub(SYNTHETIC_CONTEXT_LINES);
    let old_diff_end = old_lines.len().saturating_sub(suffix);
    let new_diff_end = new_lines.len().saturating_sub(suffix);
    let ctx_after_end = (new_diff_end + SYNTHETIC_CONTEXT_LINES).min(new_lines.len());

    let mut out = String::new();
    for line in &old_lines[ctx_before_start..prefix] {
        let _ = writeln!(out, " {line}");
    }
    for line in &old_lines[prefix..old_diff_end] {
        let _ = writeln!(out, "-{line}");
    }
    for line in &new_lines[prefix..new_diff_end] {
        let _ = writeln!(out, "+{line}");
    }
    for line in &new_lines[new_diff_end..ctx_after_end] {
        let _ = writeln!(out, " {line}");
    }
    out.trim_end_matches('\n').to_string()
}

fn synthesize_write_patch(content: &str) -> String {
    if content.is_empty() {
        return String::new();
    }
    let lines = split_lines(content);
    let mut out = String::new();
    for line in lines {
        let _ = writeln!(out, "+{line}");
    }
    out.trim_end_matches('\n').to_string()
}

fn parse_envelope_patch_blocks(raw: &str) -> Vec<DiffBlock> {
    let mut blocks = Vec::new();
    let mut cur_file: Option<String> = None;
    let mut cur_status: Option<String> = None;
    let mut cur_lines: Vec<String> = Vec::new();

    let flush = |blocks: &mut Vec<DiffBlock>,
                 file: &mut Option<String>,
                 status: &mut Option<String>,
                 lines: &mut Vec<String>| {
        if lines.is_empty() && file.is_none() {
            return;
        }
        let patch = lines.join("\n");
        let (additions, deletions) = count_patch_changes(&patch);
        blocks.push(DiffBlock {
            file: file.take(),
            status: status.take(),
            patch,
            additions,
            deletions,
        });
        lines.clear();
    };

    for raw_line in raw.lines() {
        let line = raw_line.trim_end_matches('\r');
        if matches!(
            line,
            "*** Begin Patch" | "*** End Patch" | "*** End of File"
        ) {
            continue;
        }
        if let Some(path) = line.strip_prefix("*** Add File: ") {
            flush(&mut blocks, &mut cur_file, &mut cur_status, &mut cur_lines);
            cur_file = Some(path.trim().to_string());
            cur_status = Some("added".to_string());
        } else if let Some(path) = line.strip_prefix("*** Delete File: ") {
            flush(&mut blocks, &mut cur_file, &mut cur_status, &mut cur_lines);
            cur_file = Some(path.trim().to_string());
            cur_status = Some("deleted".to_string());
        } else if let Some(path) = line.strip_prefix("*** Update File: ") {
            flush(&mut blocks, &mut cur_file, &mut cur_status, &mut cur_lines);
            cur_file = Some(path.trim().to_string());
            cur_status = Some("modified".to_string());
        } else if let Some(dest) = line.strip_prefix("*** Move to: ") {
            cur_file = Some(dest.trim().to_string());
            cur_lines.push(line.to_string());
        } else {
            cur_lines.push(line.to_string());
        }
    }
    flush(&mut blocks, &mut cur_file, &mut cur_status, &mut cur_lines);
    blocks
}

fn split_lines(text: &str) -> Vec<&str> {
    let trimmed = text.trim_end_matches('\n');
    if trimmed.is_empty() {
        return Vec::new();
    }
    trimmed
        .split('\n')
        .map(|line| line.trim_end_matches('\r'))
        .collect()
}

/// Count added and deleted lines in a unified diff or patch section, excluding headers.
#[must_use]
pub fn count_patch_changes(patch: &str) -> (usize, usize) {
    let mut additions = 0usize;
    let mut deletions = 0usize;
    for raw_line in patch.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.starts_with("+++") || line.starts_with("---") || line.starts_with("***") {
            continue;
        }
        if line.starts_with('+') {
            additions += 1;
        } else if line.starts_with('-') {
            deletions += 1;
        }
    }
    (additions, deletions)
}

/// Render `+N -M` diff statistics with semantic diff colors.
#[must_use]
pub fn render_diff_stats(additions: usize, deletions: usize, theme: &Theme) -> Vec<Span> {
    if additions == 0 && deletions == 0 {
        return vec![Span::styled(
            "+0".to_string(),
            theme.fg_style(ThemeColor::Dim),
        )];
    }
    let mut spans = Vec::new();
    if additions > 0 {
        spans.push(Span::styled(
            format!("+{additions}"),
            theme.fg_style(ThemeColor::ToolDiffAdded),
        ));
    }
    if additions > 0 && deletions > 0 {
        spans.push(Span::styled(
            " ".to_string(),
            theme.fg_style(ThemeColor::Dim),
        ));
    }
    if deletions > 0 {
        spans.push(Span::styled(
            format!("-{deletions}"),
            theme.fg_style(ThemeColor::ToolDiffRemoved),
        ));
    }
    spans
}

fn diff_line_style(line: &str, theme: &Theme) -> Style {
    if line.starts_with("+++") || line.starts_with("---") {
        theme.fg_style(ThemeColor::Dim)
    } else if line.starts_with('+') {
        theme
            .fg_style(ThemeColor::ToolDiffAdded)
            .patch(theme.bg_style(ThemeBg::ToolDiffAddedBg))
    } else if line.starts_with('-') {
        theme
            .fg_style(ThemeColor::ToolDiffRemoved)
            .patch(theme.bg_style(ThemeBg::ToolDiffRemovedBg))
    } else if line.starts_with("@@") || line.starts_with("*** ") {
        theme.fg_style(ThemeColor::Accent)
    } else {
        theme.fg_style(ThemeColor::ToolDiffContext)
    }
}

fn multi_file_header(block: &DiffBlock, theme: &Theme) -> Line {
    let mut line = Vec::new();
    let label = block.file.as_deref().unwrap_or("(file)");
    line.push(Span::styled(
        label.to_string(),
        theme.fg_style(ThemeColor::ToolOutput),
    ));
    if let Some(status) = &block.status {
        line.push(Span::styled(
            " \u{00b7} ".to_string(),
            theme.fg_style(ThemeColor::Dim),
        ));
        line.push(Span::styled(
            status.clone(),
            theme.fg_style(ThemeColor::Muted),
        ));
    }
    line.push(Span::styled(
        " \u{00b7} ".to_string(),
        theme.fg_style(ThemeColor::Dim),
    ));
    line.extend(render_diff_stats(block.additions, block.deletions, theme));
    line
}

/// Emit diff blocks into `rows` using `RowOutput` so painted and counted geometry stay identical.
pub(super) fn visit_diffs(
    diffs: &[DiffBlock],
    expanded: bool,
    theme: &Theme,
    content_width: usize,
    rows: &mut RowOutput,
) {
    let multi_file = diffs.len() > 1;
    for (idx, block) in diffs.iter().enumerate() {
        if multi_file {
            if idx > 0 {
                rows.blank();
            }
            rows.wrapped_line(&multi_file_header(block, theme), content_width);
        }
        let lines: Vec<&str> = split_lines(&block.patch);
        if lines.is_empty() {
            continue;
        }
        let visible = if expanded {
            &lines[..]
        } else {
            &lines[..lines.len().min(DIFF_PREVIEW_LINES)]
        };
        for raw_line in visible {
            let styled = vec![Span::styled(
                (*raw_line).to_string(),
                diff_line_style(raw_line, theme),
            )];
            rows.wrapped_line(&styled, content_width);
        }
        if !expanded && lines.len() > DIFF_PREVIEW_LINES {
            let remaining = lines.len() - DIFF_PREVIEW_LINES;
            rows.push(|| {
                vec![Span::styled(
                    format!("\u{2026} {remaining} more diff lines"),
                    theme.fg_style(ThemeColor::Dim),
                )]
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::ColorMode;
    use crate::tool_card::ToolResultView;
    use serde_json::json;

    fn theme() -> Theme {
        Theme::builtin("prime", ColorMode::TrueColor)
    }

    fn flat_text(lines: &[Line]) -> Vec<String> {
        lines
            .iter()
            .map(|row| row.iter().map(|s| s.content.as_str()).collect())
            .collect()
    }

    #[test]
    fn extracts_file_diff_from_details_and_styles_lines() {
        let card = ToolCallCard {
            id: "1".into(),
            name: "edit".into(),
            args: json!({ "path": "src/lib.rs", "oldString": "a", "newString": "b" }),
            started: true,
            result: Some(ToolResultView {
                content: vec![json!({ "type": "text", "text": "Edited src/lib.rs" })],
                details: json!({
                    "diff": {
                        "file": "src/lib.rs",
                        "patch": "--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,3 +1,3 @@\n fn f() {\n-    let a = 1;\n+    let b = 2;\n }",
                        "additions": 1,
                        "deletions": 1,
                        "status": "modified"
                    }
                }),
                is_error: false,
            }),
            ..Default::default()
        };
        let diffs = extract_diffs(&card);
        assert_eq!(diffs.len(), 1);
        assert_eq!(diffs[0].additions, 1);
        assert_eq!(diffs[0].deletions, 1);
        assert_eq!(diffs[0].file.as_deref(), Some("src/lib.rs"));

        let mut rows = RowOutput::paint();
        visit_diffs(&diffs, true, &theme(), 80, &mut rows);
        let lines = rows.into_lines();
        let flat = flat_text(&lines);
        assert!(flat.iter().any(|l| l == "-    let a = 1;"));
        assert!(flat.iter().any(|l| l == "+    let b = 2;"));
        let removed_row = lines
            .iter()
            .find(|row| row.iter().any(|s| s.content.starts_with("-    let a")))
            .expect("removed row");
        assert_eq!(
            removed_row[0].style.fg,
            theme().fg_style(ThemeColor::ToolDiffRemoved).fg
        );
        let added_row = lines
            .iter()
            .find(|row| row.iter().any(|s| s.content.starts_with("+    let b")))
            .expect("added row");
        assert_eq!(
            added_row[0].style.fg,
            theme().fg_style(ThemeColor::ToolDiffAdded).fg
        );
    }

    #[test]
    fn synthesizes_edit_write_and_multi_file_patch_diffs_from_args() {
        let edit_card = ToolCallCard {
            name: "edit".into(),
            args: json!({
                "path": "src/main.rs",
                "oldString": "line 1\nline 2\nline 3\nold line\nline 5",
                "newString": "line 1\nline 2\nline 3\nnew line\nline 5"
            }),
            ..Default::default()
        };
        let edit_diffs = extract_diffs(&edit_card);
        assert_eq!(edit_diffs.len(), 1);
        assert_eq!(edit_diffs[0].additions, 1);
        assert_eq!(edit_diffs[0].deletions, 1);
        assert!(edit_diffs[0].patch.contains("-old line"));
        assert!(edit_diffs[0].patch.contains("+new line"));
        assert!(!edit_diffs[0].patch.contains("line 1"));

        let write_card = ToolCallCard {
            name: "write".into(),
            args: json!({ "path": "new.txt", "content": "alpha\nbeta\n" }),
            ..Default::default()
        };
        let write_diffs = extract_diffs(&write_card);
        assert_eq!(write_diffs.len(), 1);
        assert_eq!(write_diffs[0].additions, 2);
        assert_eq!(write_diffs[0].deletions, 0);

        let patch_card = ToolCallCard {
            name: "patch".into(),
            args: json!({
                "patchText": "*** Begin Patch\n*** Add File: a.txt\n+one\n+two\n*** Update File: b.txt\n@@\n-old\n+new\n*** End Patch"
            }),
            ..Default::default()
        };
        let patch_diffs = extract_diffs(&patch_card);
        assert_eq!(patch_diffs.len(), 2);
        assert_eq!(patch_diffs[0].file.as_deref(), Some("a.txt"));
        assert_eq!(patch_diffs[0].additions, 2);
        assert_eq!(patch_diffs[1].file.as_deref(), Some("b.txt"));
        assert_eq!(patch_diffs[1].deletions, 1);
        assert_eq!(patch_diffs[1].additions, 1);
    }

    #[test]
    fn collapsed_diff_truncates_and_count_matches_paint_for_all_widths() {
        let mut patch_lines = Vec::new();
        for i in 0..14 {
            patch_lines.push(format!("+added line {i} with enough words to wrap"));
        }
        let card = ToolCallCard {
            name: "patch".into(),
            args: json!({}),
            started: true,
            result: Some(ToolResultView {
                content: vec![],
                details: json!({
                    "files": [
                        {
                            "file": "a.rs",
                            "status": "modified",
                            "patch": patch_lines.join("\n"),
                            "additions": 14,
                            "deletions": 0
                        },
                        {
                            "file": "b.rs",
                            "status": "added",
                            "patch": "+only one",
                            "additions": 1,
                            "deletions": 0
                        }
                    ]
                }),
                is_error: false,
            }),
            ..Default::default()
        };
        let diffs = extract_diffs(&card);
        let t = theme();

        let mut collapsed = RowOutput::paint();
        visit_diffs(&diffs, false, &t, 80, &mut collapsed);
        let collapsed_flat = flat_text(&collapsed.into_lines());
        assert!(collapsed_flat
            .iter()
            .any(|l| l.contains("6 more diff lines")));
        assert!(collapsed_flat.iter().any(|l| l.contains("a.rs")));
        assert!(collapsed_flat.iter().any(|l| l.contains("b.rs")));

        for expanded in [false, true] {
            for width in (0..40).chain(80..120) {
                let mut paint = RowOutput::paint();
                let mut count = RowOutput::count();
                visit_diffs(&diffs, expanded, &t, width.max(1), &mut paint);
                visit_diffs(&diffs, expanded, &t, width.max(1), &mut count);
                assert_eq!(
                    count.len(),
                    paint.into_lines().len(),
                    "width={width} expanded={expanded}"
                );
            }
        }
    }
}
