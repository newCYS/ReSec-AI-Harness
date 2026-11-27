//! OpenCode-parity compact tool cards (`read`, `write`, `edit`, `patch`, `glob`,
//! `grep`, `webfetch`, `websearch`, `todowrite`, `question`, `skill`, `subagent`,
//! and MCP resource tools) with aligned paint/count traversal.

use serde_json::Value;

use super::diff::{args_file_path, args_str, extract_diffs, render_diff_stats, visit_diffs};
use super::layout::{panel_content_width, RowOutput};
use super::ToolCallCard;
use crate::chat::Detail;
use crate::theme::{Theme, ThemeColor};
use crate::{Line, Span};

const READ_PREVIEW_LINES: usize = 5;
const LIST_PREVIEW_LINES: usize = 6;
const WEB_PREVIEW_LINES: usize = 5;
const DETAIL_PREVIEW_LINES: usize = 4;
const TODO_PREVIEW_ITEMS: usize = 6;

#[must_use]
pub fn render(
    card: &ToolCallCard,
    frame: usize,
    detail: Detail,
    theme: &Theme,
    width: usize,
    show_images: bool,
) -> Vec<Line> {
    let mut rows = RowOutput::paint();
    visit(card, detail, theme, width, show_images, &mut rows);
    rows.panel(card, frame, theme, width);
    rows.into_lines()
}

pub(crate) fn count(
    card: &ToolCallCard,
    frame: usize,
    detail: Detail,
    theme: &Theme,
    width: usize,
    show_images: bool,
) -> usize {
    let mut rows = RowOutput::count();
    visit(card, detail, theme, width, show_images, &mut rows);
    rows.panel(card, frame, theme, width);
    rows.len()
}

fn visit(
    card: &ToolCallCard,
    detail: Detail,
    theme: &Theme,
    width: usize,
    show_images: bool,
    rows: &mut RowOutput,
) {
    let content_width = panel_content_width(width);
    let expanded = detail.tool_output_expanded();
    match card.name.as_str() {
        "edit" | "write" | "patch" => {
            visit_diff_tool(card, expanded, theme, content_width, show_images, rows);
        }
        "read" => visit_read(card, expanded, theme, content_width, show_images, rows),
        "glob" => visit_glob(card, expanded, theme, content_width, show_images, rows),
        "grep" => visit_grep(card, expanded, theme, content_width, show_images, rows),
        "webfetch" => visit_webfetch(card, expanded, theme, content_width, show_images, rows),
        "websearch" => visit_websearch(card, expanded, theme, content_width, show_images, rows),
        "todowrite" => visit_todowrite(card, expanded, theme, content_width, show_images, rows),
        "question" => visit_question(card, expanded, theme, content_width, show_images, rows),
        "skill" => visit_skill(card, expanded, theme, content_width, show_images, rows),
        "subagent" => visit_subagent(card, expanded, theme, content_width, show_images, rows),
        "list_mcp_resources" | "read_mcp_resource" => {
            visit_mcp_resource(card, expanded, theme, content_width, show_images, rows);
        }
        _ => visit_text_summary_fallback(card, expanded, theme, content_width, show_images, rows),
    }
    rows.images(card.result.as_ref(), show_images, theme);
}

fn visit_diff_tool(
    card: &ToolCallCard,
    expanded: bool,
    theme: &Theme,
    content_width: usize,
    show_images: bool,
    rows: &mut RowOutput,
) {
    let diffs = extract_diffs(card);
    let mut header = Vec::new();
    if let Some(path) =
        args_file_path(&card.args).or_else(|| diffs.first().and_then(|d| d.file.clone()))
    {
        header.push(Span::styled(path, theme.fg_style(ThemeColor::ToolOutput)));
    } else if card.name == "patch" {
        header.push(Span::styled(
            format!("{} file(s)", diffs.len().max(1)),
            theme.fg_style(ThemeColor::ToolOutput),
        ));
    }
    if !diffs.is_empty() {
        let total_add: usize = diffs.iter().map(|d| d.additions).sum();
        let total_del: usize = diffs.iter().map(|d| d.deletions).sum();
        if !header.is_empty() {
            header.push(Span::styled(
                " \u{00b7} ".to_string(),
                theme.fg_style(ThemeColor::Dim),
            ));
        }
        header.extend(render_diff_stats(total_add, total_del, theme));
    }
    if !header.is_empty() {
        rows.wrapped_line(&header, content_width);
    }
    if !diffs.is_empty() {
        rows.blank();
        visit_diffs(&diffs, expanded, theme, content_width, rows);
    }
    let show_result_text = card
        .result
        .as_ref()
        .is_some_and(|res| res.is_error || diffs.is_empty());
    if show_result_text {
        emit_result_preview(
            card,
            DETAIL_PREVIEW_LINES,
            expanded,
            theme,
            content_width,
            show_images,
            rows,
        );
    }
}

fn visit_read(
    card: &ToolCallCard,
    expanded: bool,
    theme: &Theme,
    content_width: usize,
    show_images: bool,
    rows: &mut RowOutput,
) {
    let mut header = Vec::new();
    let path = args_file_path(&card.args).unwrap_or_else(|| "(no path)".to_string());
    header.push(Span::styled(path, theme.fg_style(ThemeColor::ToolOutput)));
    if let Some(range) = format_read_range(&card.args) {
        header.push(Span::styled(
            format!(" {range}"),
            theme.fg_style(ThemeColor::Dim),
        ));
    }
    rows.wrapped_line(&header, content_width);
    emit_result_preview(
        card,
        READ_PREVIEW_LINES,
        expanded,
        theme,
        content_width,
        show_images,
        rows,
    );
}

fn format_read_range(args: &Value) -> Option<String> {
    let offset = args.get("offset").and_then(Value::as_i64);
    let limit = args.get("limit").and_then(Value::as_u64);
    match (offset, limit) {
        (Some(off), _) if off < 0 => Some(format!("[tail {}]", off.unsigned_abs())),
        (Some(off), Some(lim)) if off >= 1 && lim > 0 => {
            let start = off as u64;
            let end = start.saturating_add(lim).saturating_sub(1);
            Some(format!("[L{start}..{end}]"))
        }
        (Some(off), None) => Some(format!("[L{off}..]")),
        (None, Some(lim)) => Some(format!("[L1..{lim}]")),
        _ => None,
    }
}

fn visit_glob(
    card: &ToolCallCard,
    expanded: bool,
    theme: &Theme,
    content_width: usize,
    show_images: bool,
    rows: &mut RowOutput,
) {
    let pattern = args_str(&card.args, &["pattern"]).unwrap_or("*");
    let mut header = vec![Span::styled(
        pattern.to_string(),
        theme.fg_style(ThemeColor::Accent),
    )];
    if let Some(path) = args_file_path(&card.args) {
        header.push(Span::styled(
            format!(" in {path}"),
            theme.fg_style(ThemeColor::Dim),
        ));
    }
    if let Some(count) = match_count_if_ok(card, show_images) {
        let noun = if count == 1 { "match" } else { "matches" };
        header.push(Span::styled(
            format!(" \u{00b7} {count} {noun}"),
            theme.fg_style(ThemeColor::Muted),
        ));
    }
    rows.wrapped_line(&header, content_width);
    emit_result_preview(
        card,
        LIST_PREVIEW_LINES,
        expanded,
        theme,
        content_width,
        show_images,
        rows,
    );
}

fn visit_grep(
    card: &ToolCallCard,
    expanded: bool,
    theme: &Theme,
    content_width: usize,
    show_images: bool,
    rows: &mut RowOutput,
) {
    let pattern = args_str(&card.args, &["pattern"]).unwrap_or_default();
    let mut header = vec![Span::styled(
        format!("/{pattern}/"),
        theme.fg_style(ThemeColor::Accent),
    )];
    if let Some(path) = args_file_path(&card.args) {
        header.push(Span::styled(
            format!(" in {path}"),
            theme.fg_style(ThemeColor::Dim),
        ));
    }
    if let Some(include) = args_str(&card.args, &["include"]).filter(|s| !s.is_empty()) {
        header.push(Span::styled(
            format!(" ({include})"),
            theme.fg_style(ThemeColor::Dim),
        ));
    }
    if let Some(count) = match_count_if_ok(card, show_images) {
        let noun = if count == 1 { "line" } else { "lines" };
        header.push(Span::styled(
            format!(" \u{00b7} {count} {noun}"),
            theme.fg_style(ThemeColor::Muted),
        ));
    }
    rows.wrapped_line(&header, content_width);
    emit_result_preview(
        card,
        LIST_PREVIEW_LINES,
        expanded,
        theme,
        content_width,
        show_images,
        rows,
    );
}

fn visit_webfetch(
    card: &ToolCallCard,
    expanded: bool,
    theme: &Theme,
    content_width: usize,
    show_images: bool,
    rows: &mut RowOutput,
) {
    let url = args_str(&card.args, &["url"]).unwrap_or("(no url)");
    let mut header = vec![Span::styled(
        url.to_string(),
        theme.fg_style(ThemeColor::MdLinkUrl),
    )];
    if let Some(fmt) = args_str(&card.args, &["format"]).filter(|s| !s.is_empty()) {
        header.push(Span::styled(
            format!(" ({fmt})"),
            theme.fg_style(ThemeColor::Dim),
        ));
    }
    rows.wrapped_line(&header, content_width);
    emit_result_preview(
        card,
        WEB_PREVIEW_LINES,
        expanded,
        theme,
        content_width,
        show_images,
        rows,
    );
}

fn visit_websearch(
    card: &ToolCallCard,
    expanded: bool,
    theme: &Theme,
    content_width: usize,
    show_images: bool,
    rows: &mut RowOutput,
) {
    let query = args_str(&card.args, &["query"]).unwrap_or_default();
    let mut header = vec![Span::styled(
        format!("\"{query}\""),
        theme.fg_style(ThemeColor::ToolOutput),
    )];
    if let Some(provider) =
        args_str(&card.args, &["providerID", "provider"]).filter(|s| !s.is_empty())
    {
        header.push(Span::styled(
            format!(" [{provider}]"),
            theme.fg_style(ThemeColor::Dim),
        ));
    }
    rows.wrapped_line(&header, content_width);
    emit_result_preview(
        card,
        WEB_PREVIEW_LINES,
        expanded,
        theme,
        content_width,
        show_images,
        rows,
    );
}

fn visit_todowrite(
    card: &ToolCallCard,
    expanded: bool,
    theme: &Theme,
    content_width: usize,
    show_images: bool,
    rows: &mut RowOutput,
) {
    let items = card
        .args
        .get("todos")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    let done = items
        .iter()
        .filter(|item| item.get("status").and_then(Value::as_str) == Some("completed"))
        .count();
    let active = items
        .iter()
        .filter(|item| item.get("status").and_then(Value::as_str) == Some("in_progress"))
        .count();
    let summary = format!(
        "{} {} \u{00b7} {done} done, {active} in progress",
        items.len(),
        if items.len() == 1 { "todo" } else { "todos" }
    );
    rows.wrapped_line(
        &vec![Span::styled(summary, theme.fg_style(ThemeColor::Muted))],
        content_width,
    );
    if !items.is_empty() {
        rows.blank();
        let visible = if expanded {
            items
        } else {
            &items[..items.len().min(TODO_PREVIEW_ITEMS)]
        };
        for item in visible {
            let line = render_todo_row(item, theme);
            rows.wrapped_line(&line, content_width);
        }
        if !expanded && items.len() > TODO_PREVIEW_ITEMS {
            let remaining = items.len() - TODO_PREVIEW_ITEMS;
            rows.push(|| {
                vec![Span::styled(
                    format!("\u{2026} {remaining} more todos"),
                    theme.fg_style(ThemeColor::Dim),
                )]
            });
        }
    }
    if card.result.as_ref().is_some_and(|r| r.is_error) {
        emit_result_preview(
            card,
            DETAIL_PREVIEW_LINES,
            expanded,
            theme,
            content_width,
            show_images,
            rows,
        );
    }
}

fn render_todo_row(item: &Value, theme: &Theme) -> Line {
    let status = item
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("pending");
    let content = item
        .get("content")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let (marker, marker_color, text_color) = match status {
        "completed" => ("[x] ", ThemeColor::Success, ThemeColor::Muted),
        "in_progress" => ("[~] ", ThemeColor::Accent, ThemeColor::ToolOutput),
        "cancelled" => ("[-] ", ThemeColor::Dim, ThemeColor::Dim),
        _ => ("[ ] ", ThemeColor::Dim, ThemeColor::ToolOutput),
    };
    vec![
        Span::styled(marker.to_string(), theme.fg_style(marker_color)),
        Span::styled(content.to_string(), theme.fg_style(text_color)),
    ]
}

fn visit_question(
    card: &ToolCallCard,
    expanded: bool,
    theme: &Theme,
    content_width: usize,
    show_images: bool,
    rows: &mut RowOutput,
) {
    let questions = card
        .args
        .get("questions")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or_default();
    let mut header = Vec::new();
    if let Some(first) = questions.first() {
        if let Some(tag) = first
            .get("header")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            header.push(Span::styled(
                format!("[{tag}] "),
                theme.fg_style(ThemeColor::Accent),
            ));
        }
        let prompt = first
            .get("question")
            .and_then(Value::as_str)
            .unwrap_or("Question");
        header.push(Span::styled(
            prompt.to_string(),
            theme.fg_style(ThemeColor::ToolOutput),
        ));
    } else {
        header.push(Span::styled(
            "Ask user".to_string(),
            theme.fg_style(ThemeColor::Muted),
        ));
    }
    if questions.len() > 1 {
        header.push(Span::styled(
            format!(" (+{} more)", questions.len() - 1),
            theme.fg_style(ThemeColor::Dim),
        ));
    }
    rows.wrapped_line(&header, content_width);
    emit_result_preview(
        card,
        DETAIL_PREVIEW_LINES,
        expanded,
        theme,
        content_width,
        show_images,
        rows,
    );
}

fn visit_skill(
    card: &ToolCallCard,
    expanded: bool,
    theme: &Theme,
    content_width: usize,
    show_images: bool,
    rows: &mut RowOutput,
) {
    let skill_id = args_str(&card.args, &["id", "name"]).unwrap_or("(skill)");
    rows.wrapped_line(
        &vec![Span::styled(
            skill_id.to_string(),
            theme.fg_style(ThemeColor::Accent),
        )],
        content_width,
    );
    let is_error = card.result.as_ref().is_some_and(|r| r.is_error);
    if expanded || is_error {
        emit_result_preview(
            card,
            DETAIL_PREVIEW_LINES,
            expanded,
            theme,
            content_width,
            show_images,
            rows,
        );
    }
}

fn visit_subagent(
    card: &ToolCallCard,
    expanded: bool,
    theme: &Theme,
    content_width: usize,
    show_images: bool,
    rows: &mut RowOutput,
) {
    let agent = args_str(&card.args, &["agent"]).unwrap_or("agent");
    let mut header = vec![Span::styled(
        format!("@{agent}"),
        theme.fg_style(ThemeColor::Accent),
    )];
    if let Some(desc) = args_str(&card.args, &["description"]).filter(|s| !s.is_empty()) {
        header.push(Span::styled(
            format!(" \u{00b7} {desc}"),
            theme.fg_style(ThemeColor::ToolOutput),
        ));
    }
    if let Some(sid) = args_str(&card.args, &["sessionID", "sessionId"]).filter(|s| !s.is_empty()) {
        header.push(Span::styled(
            format!(" ({sid})"),
            theme.fg_style(ThemeColor::Dim),
        ));
    }
    rows.wrapped_line(&header, content_width);
    emit_result_preview(
        card,
        DETAIL_PREVIEW_LINES,
        expanded,
        theme,
        content_width,
        show_images,
        rows,
    );
}

fn visit_mcp_resource(
    card: &ToolCallCard,
    expanded: bool,
    theme: &Theme,
    content_width: usize,
    show_images: bool,
    rows: &mut RowOutput,
) {
    let server = args_str(&card.args, &["server"])
        .filter(|s| !s.is_empty())
        .unwrap_or("all servers");
    let mut header = vec![Span::styled(
        server.to_string(),
        theme.fg_style(ThemeColor::Accent),
    )];
    if let Some(uri) = args_str(&card.args, &["uri"]).filter(|s| !s.is_empty()) {
        header.push(Span::styled(
            format!(" \u{00b7} {uri}"),
            theme.fg_style(ThemeColor::ToolOutput),
        ));
    }
    rows.wrapped_line(&header, content_width);
    emit_result_preview(
        card,
        READ_PREVIEW_LINES,
        expanded,
        theme,
        content_width,
        show_images,
        rows,
    );
}

fn visit_text_summary_fallback(
    card: &ToolCallCard,
    expanded: bool,
    theme: &Theme,
    content_width: usize,
    show_images: bool,
    rows: &mut RowOutput,
) {
    emit_result_preview(
        card,
        DETAIL_PREVIEW_LINES,
        expanded,
        theme,
        content_width,
        show_images,
        rows,
    );
}

fn match_count_if_ok(card: &ToolCallCard, show_images: bool) -> Option<usize> {
    let result = card.result.as_ref().filter(|r| !r.is_error)?;
    let text = result.text_output(show_images);
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Some(0);
    }
    let count = trimmed
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with("(Results are truncated"))
        .count();
    Some(count)
}

fn emit_result_preview(
    card: &ToolCallCard,
    preview_limit: usize,
    expanded: bool,
    theme: &Theme,
    content_width: usize,
    show_images: bool,
    rows: &mut RowOutput,
) {
    let Some(result) = &card.result else {
        return;
    };
    let output = result.text_output(show_images);
    let trimmed = output.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() {
        return;
    }
    if rows.len() > 0 {
        rows.blank();
    }
    let style = if result.is_error {
        theme.fg_style(ThemeColor::Error)
    } else {
        theme.fg_style(ThemeColor::ToolOutput)
    };
    let lines: Vec<&str> = trimmed
        .split('\n')
        .map(|l| l.trim_end_matches('\r'))
        .collect();
    let visible = if expanded {
        &lines[..]
    } else {
        &lines[..lines.len().min(preview_limit)]
    };
    for line in visible {
        rows.wrapped_text(line, style, content_width);
    }
    if !expanded && lines.len() > preview_limit {
        let remaining = lines.len() - preview_limit;
        rows.push(|| {
            vec![Span::styled(
                format!("\u{2026} {remaining} more lines"),
                theme.fg_style(ThemeColor::Dim),
            )]
        });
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
    fn renders_edit_read_glob_grep_and_todowrite_cards() {
        let t = theme();

        let edit = ToolCallCard {
            id: "e1".into(),
            name: "edit".into(),
            args: json!({ "path": "src/main.rs", "oldString": "a", "newString": "b\nc" }),
            started: true,
            result: Some(ToolResultView {
                content: vec![json!({ "type": "text", "text": "Edited src/main.rs" })],
                details: json!({
                    "diff": { "file": "src/main.rs", "patch": "-a\n+b\n+c", "additions": 2, "deletions": 1, "status": "modified" }
                }),
                is_error: false,
            }),
            ..Default::default()
        };
        let edit_text = flat_text(&render(&edit, 0, Detail::Details, &t, 100, true)).join("\n");
        assert!(edit_text.contains("edit · done"));
        assert!(edit_text.contains("src/main.rs · +2 -1"));
        assert!(edit_text.contains("-a"));
        assert!(edit_text.contains("+b"));

        let read = ToolCallCard {
            id: "r1".into(),
            name: "read".into(),
            args: json!({ "path": "Cargo.toml", "offset": 10, "limit": 20 }),
            started: true,
            result: Some(ToolResultView {
                content: vec![
                    json!({ "type": "text", "text": "10: [package]\n11: name = \"resec\"" }),
                ],
                ..Default::default()
            }),
            ..Default::default()
        };
        let read_text = flat_text(&render(&read, 0, Detail::Details, &t, 100, true)).join("\n");
        assert!(read_text.contains("Cargo.toml [L10..29]"));
        assert!(read_text.contains("name = \"resec\""));

        let glob = ToolCallCard {
            id: "g1".into(),
            name: "glob".into(),
            args: json!({ "pattern": "**/*.rs", "path": "src" }),
            started: true,
            result: Some(ToolResultView {
                content: vec![json!({ "type": "text", "text": "src/a.rs\nsrc/b.rs" })],
                ..Default::default()
            }),
            ..Default::default()
        };
        let glob_text = flat_text(&render(&glob, 0, Detail::Details, &t, 100, true)).join("\n");
        assert!(glob_text.contains("**/*.rs in src · 2 matches"));

        let grep = ToolCallCard {
            id: "gr1".into(),
            name: "grep".into(),
            args: json!({ "pattern": "fn main", "path": "src", "include": "*.rs" }),
            started: true,
            result: Some(ToolResultView {
                content: vec![json!({ "type": "text", "text": "src/main.rs:1:fn main() {}" })],
                ..Default::default()
            }),
            ..Default::default()
        };
        let grep_text = flat_text(&render(&grep, 0, Detail::Details, &t, 100, true)).join("\n");
        assert!(grep_text.contains("/fn main/ in src (*.rs) · 1 line"));

        let todo = ToolCallCard {
            id: "td1".into(),
            name: "todowrite".into(),
            args: json!({
                "todos": [
                    { "content": "Inspect code", "status": "completed" },
                    { "content": "Render diff", "status": "in_progress" },
                    { "content": "Verify", "status": "pending" }
                ]
            }),
            started: true,
            ..Default::default()
        };
        let todo_text = flat_text(&render(&todo, 0, Detail::Details, &t, 100, true)).join("\n");
        assert!(todo_text.contains("3 todos · 1 done, 1 in progress"));
        assert!(todo_text.contains("[x] Inspect code"));
        assert!(todo_text.contains("[~] Render diff"));
        assert!(todo_text.contains("[ ] Verify"));
    }

    #[test]
    fn handles_web_question_skill_subagent_mcp_and_malformed_args_safely() {
        let t = theme();
        let cases = [
            ToolCallCard {
                name: "webfetch".into(),
                args: json!({ "url": "https://example.com", "format": "markdown" }),
                started: true,
                result: Some(ToolResultView {
                    content: vec![json!({ "type": "text", "text": "# Title" })],
                    ..Default::default()
                }),
                ..Default::default()
            },
            ToolCallCard {
                name: "websearch".into(),
                args: json!({ "query": "rust ratatui", "providerID": "exa" }),
                started: true,
                ..Default::default()
            },
            ToolCallCard {
                name: "question".into(),
                args: json!({
                    "questions": [{ "header": "Mode", "question": "Which mode?", "options": [] }]
                }),
                started: true,
                ..Default::default()
            },
            ToolCallCard {
                name: "skill".into(),
                args: json!({ "id": "security-review" }),
                started: true,
                result: Some(ToolResultView {
                    content: vec![json!({ "type": "text", "text": "giant skill body" })],
                    ..Default::default()
                }),
                ..Default::default()
            },
            ToolCallCard {
                name: "subagent".into(),
                args: json!({ "agent": "explore", "description": "scan repo", "sessionID": "sub-1" }),
                started: true,
                ..Default::default()
            },
            ToolCallCard {
                name: "read_mcp_resource".into(),
                args: json!({ "server": "docs", "uri": "docs://index" }),
                started: true,
                ..Default::default()
            },
            ToolCallCard {
                name: "read".into(),
                args: json!({ "path": 42, "offset": "bad", "limit": null }),
                started: false,
                ..Default::default()
            },
        ];

        for card in cases {
            for detail in [Detail::Overview, Detail::Details, Detail::All] {
                for width in [0usize, 1, 15, 80] {
                    let rendered = render(&card, 0, detail, &t, width, true);
                    let counted = count(&card, 0, detail, &t, width, true);
                    assert_eq!(
                        counted,
                        rendered.len(),
                        "card={} width={width} detail={detail:?}",
                        card.name
                    );
                }
            }
        }
    }
}
