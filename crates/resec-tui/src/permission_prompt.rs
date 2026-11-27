//! Interactive permission approval prompt overlay: FIFO request queue,
//! keyboard/paste handling, and theme-consistent dock rendering.

use std::collections::VecDeque;

use serde_json::Value;

use crate::keybindings::KeybindingsManager;
use crate::menu_panel::{
    hint_row, key_hint, login_field_row, menu_row, rule_row, scrub_controls, MenuSegment,
};
use crate::theme::{Theme, ThemeColor};
use crate::width::{truncate_line, wrap_line};
use crate::{Line, Span};

/// One pending permission prompt delivered from the session event stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionPromptRequest {
    pub id: String,
    pub session_id: String,
    pub permission: String,
    pub patterns: Vec<String>,
    pub always: Vec<String>,
    pub metadata: Value,
    pub tool_call_id: Option<String>,
}

/// Wire reply kind chosen by the operator for a pending permission request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PermissionDecisionKind {
    Once,
    Always,
    Reject,
}

impl PermissionDecisionKind {
    /// Return the daemon wire string (`"once"`, `"always"`, or `"reject"`).
    #[must_use]
    pub fn as_wire_str(self) -> &'static str {
        match self {
            Self::Once => "once",
            Self::Always => "always",
            Self::Reject => "reject",
        }
    }
}

/// Outcome of handling one key press while the permission prompt owns the frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PermissionPromptAction {
    None,
    Reply {
        request_id: String,
        decision: PermissionDecisionKind,
        message: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PermissionOption {
    Once,
    Always,
    Reject,
    RejectWithFeedback,
}

/// Interactive FIFO queue of pending permission prompts rendered in the editor dock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionPromptPanel {
    queue: VecDeque<PermissionPromptRequest>,
    selected: usize,
    editing_feedback: bool,
    feedback: String,
}

impl PermissionPromptPanel {
    /// Construct a panel seeded with one initial permission request.
    #[must_use]
    pub fn new(request: PermissionPromptRequest) -> Self {
        let mut queue = VecDeque::new();
        queue.push_back(request);
        Self {
            queue,
            selected: 0,
            editing_feedback: false,
            feedback: String::new(),
        }
    }

    /// Append a request to the FIFO queue unless an entry with the same `id` is already queued.
    pub fn enqueue(&mut self, request: PermissionPromptRequest) {
        if self.queue.iter().any(|existing| existing.id == request.id) {
            return;
        }
        self.queue.push_back(request);
    }

    /// Remove a request by `id` (e.g. resolved by another client or timeout); resets selection
    /// state if the active front item was removed.
    pub fn resolve_by_id(&mut self, request_id: &str) -> bool {
        let Some(pos) = self.queue.iter().position(|req| req.id == request_id) else {
            return false;
        };
        self.queue.remove(pos);
        if pos == 0 {
            self.reset_active_state();
        }
        true
    }

    /// Whether no pending permission requests remain.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    /// Number of queued permission requests (including the active one).
    #[must_use]
    pub fn len(&self) -> usize {
        self.queue.len()
    }

    /// Active permission request currently displayed to the user.
    #[must_use]
    pub fn active(&self) -> Option<&PermissionPromptRequest> {
        self.queue.front()
    }

    /// Handle bracketed paste: sanitize control characters when typing rejection feedback, and
    /// consume silently otherwise so pasted text never leaks behind the overlay.
    pub fn paste(&mut self, text: &str) {
        if !self.editing_feedback {
            return;
        }
        let cleaned = sanitize_single_line(text);
        if !cleaned.is_empty() {
            self.feedback.push_str(&cleaned);
        }
    }

    /// Handle one key id while the permission prompt owns input focus.
    pub fn handle_key(&mut self, kb: &KeybindingsManager, id: &str) -> PermissionPromptAction {
        if self.queue.is_empty() {
            return PermissionPromptAction::None;
        }
        if id == "ctrl+c" {
            return self.pop_reply(PermissionDecisionKind::Reject, None);
        }
        if self.editing_feedback {
            return self.handle_feedback_key(kb, id);
        }
        let options = self.options();
        if options.is_empty() {
            return PermissionPromptAction::None;
        }
        if kb.matches(id, "tui.select.up") || id == "k" {
            self.selected = self.selected.saturating_sub(1);
            return PermissionPromptAction::None;
        }
        if kb.matches(id, "tui.select.down") || id == "j" {
            self.selected = (self.selected + 1).min(options.len().saturating_sub(1));
            return PermissionPromptAction::None;
        }
        if kb.matches(id, "tui.select.cancel") {
            return self.pop_reply(PermissionDecisionKind::Reject, None);
        }
        match id {
            "y" | "1" => self.pop_reply(PermissionDecisionKind::Once, None),
            "a" | "2" => {
                if options.contains(&PermissionOption::Always) {
                    self.pop_reply(PermissionDecisionKind::Always, None)
                } else {
                    PermissionPromptAction::None
                }
            }
            "n" => self.pop_reply(PermissionDecisionKind::Reject, None),
            "r" => {
                self.enter_feedback_mode(&options);
                PermissionPromptAction::None
            }
            _ if kb.matches(id, "tui.select.confirm") => {
                match options.get(self.selected).copied() {
                    Some(PermissionOption::Once) => {
                        self.pop_reply(PermissionDecisionKind::Once, None)
                    }
                    Some(PermissionOption::Always) => {
                        self.pop_reply(PermissionDecisionKind::Always, None)
                    }
                    Some(PermissionOption::Reject) => {
                        self.pop_reply(PermissionDecisionKind::Reject, None)
                    }
                    Some(PermissionOption::RejectWithFeedback) => {
                        self.editing_feedback = true;
                        PermissionPromptAction::None
                    }
                    None => PermissionPromptAction::None,
                }
            }
            _ => PermissionPromptAction::None,
        }
    }

    /// Render the active permission prompt for the given width.
    #[must_use]
    pub fn render(&self, theme: &Theme, width: usize, kb: &KeybindingsManager) -> Vec<Line> {
        let width = width.max(1);
        let Some(request) = self.queue.front() else {
            return Vec::new();
        };
        let mut lines = vec![rule_row(theme, width)];
        lines.push(render_header(request, self.queue.len(), theme, width));

        let inner_width = width.saturating_sub(4).max(1);
        for (label, value) in metadata_preview(&request.metadata) {
            push_wrapped_detail(&mut lines, &label, &value, theme, width, inner_width);
        }
        for pattern in &request.patterns {
            let clean = scrub_controls(pattern);
            if !clean.is_empty() {
                push_wrapped_detail(&mut lines, "target", &clean, theme, width, inner_width);
            }
        }
        lines.push(Vec::new());

        let always_hint = always_summary(&request.always);
        let options = self.options();
        for (index, option) in options.iter().enumerate() {
            let selected = index == self.selected;
            let (label, trailing) = match option {
                PermissionOption::Once => ("Allow once", vec![MenuSegment::muted("[y]")]),
                PermissionOption::Always => (
                    "Allow always",
                    vec![MenuSegment::muted(&always_hint), MenuSegment::muted("[a]")],
                ),
                PermissionOption::Reject => ("Reject", vec![MenuSegment::muted("[n]")]),
                PermissionOption::RejectWithFeedback => {
                    ("Reject with feedback", vec![MenuSegment::muted("[r]")])
                }
            };
            lines.push(menu_row(
                theme,
                width,
                vec![Span::raw(label)],
                &trailing,
                selected,
            ));
        }

        if self.editing_feedback {
            lines.push(Vec::new());
            lines.push(login_field_row(
                theme,
                width,
                &self.feedback,
                self.feedback.chars().count(),
                true,
                "Type feedback for rejection (Enter sends, Esc back)",
            ));
        }

        lines.push(Vec::new());
        let hint = if self.editing_feedback {
            "Enter submit feedback · Esc back to choices · Ctrl+C reject".to_string()
        } else {
            selection_hint(kb, options.contains(&PermissionOption::Always))
        };
        lines.push(hint_row(theme, width, &hint));
        lines.push(rule_row(theme, width));
        lines
    }

    fn options(&self) -> Vec<PermissionOption> {
        let Some(request) = self.queue.front() else {
            return Vec::new();
        };
        let mut opts = vec![PermissionOption::Once];
        // Security invariant (`never_unasked`): never offer persistent "Allow always" unless the
        // server explicitly supplied non-empty persistent approval patterns.
        if !request.always.is_empty() {
            opts.push(PermissionOption::Always);
        }
        opts.push(PermissionOption::Reject);
        opts.push(PermissionOption::RejectWithFeedback);
        opts
    }

    fn handle_feedback_key(&mut self, kb: &KeybindingsManager, id: &str) -> PermissionPromptAction {
        if id == "escape" || kb.matches(id, "tui.select.cancel") {
            self.editing_feedback = false;
            return PermissionPromptAction::None;
        }
        if id == "enter"
            || id == "return"
            || (id != "space" && kb.matches(id, "tui.select.confirm"))
        {
            let trimmed = self.feedback.trim().to_string();
            let message = (!trimmed.is_empty()).then_some(trimmed);
            return self.pop_reply(PermissionDecisionKind::Reject, message);
        }
        if id == "backspace" {
            self.feedback.pop();
            return PermissionPromptAction::None;
        }
        if id == "space" {
            self.feedback.push(' ');
            return PermissionPromptAction::None;
        }
        if let Some(text) = crate::editor::decode_printable(id) {
            self.feedback.push_str(&text);
        }
        PermissionPromptAction::None
    }

    fn enter_feedback_mode(&mut self, options: &[PermissionOption]) {
        self.editing_feedback = true;
        if let Some(pos) = options
            .iter()
            .position(|opt| *opt == PermissionOption::RejectWithFeedback)
        {
            self.selected = pos;
        }
    }

    fn pop_reply(
        &mut self,
        decision: PermissionDecisionKind,
        message: Option<String>,
    ) -> PermissionPromptAction {
        let Some(front) = self.queue.pop_front() else {
            return PermissionPromptAction::None;
        };
        self.reset_active_state();
        PermissionPromptAction::Reply {
            request_id: front.id,
            decision,
            message,
        }
    }

    fn reset_active_state(&mut self) {
        self.selected = 0;
        self.editing_feedback = false;
        self.feedback.clear();
    }
}

fn sanitize_single_line(text: &str) -> String {
    text.replace("\r\n", " ")
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect()
}

fn render_header(
    request: &PermissionPromptRequest,
    queue_len: usize,
    theme: &Theme,
    width: usize,
) -> Line {
    let permission = scrub_controls(if request.permission.trim().is_empty() {
        "action"
    } else {
        request.permission.trim()
    });
    let mut line = vec![
        Span::raw(" "),
        theme.fg_span(ThemeColor::Warning, "Permission required"),
        theme.fg_span(ThemeColor::Dim, " \u{00b7} "),
        theme.fg_span(ThemeColor::Accent, permission),
    ];
    if queue_len > 1 {
        line.push(theme.fg_span(ThemeColor::Muted, format!(" (1/{queue_len})")));
    }
    truncate_line(&line, width, "\u{2026}")
}

fn metadata_preview(metadata: &Value) -> Vec<(String, String)> {
    let Some(map) = metadata.as_object() else {
        return Vec::new();
    };
    let mut rows = Vec::new();
    for (key, label) in [
        ("command", "command"),
        ("filepath", "file"),
        ("filePath", "file"),
        ("path", "path"),
        ("description", "detail"),
    ] {
        if let Some(text) = map
            .get(key)
            .and_then(Value::as_str)
            .map(sanitize_single_line)
            .map(|text| text.trim().to_string())
            .filter(|text| !text.is_empty())
        {
            if !rows.iter().any(|(existing, _)| existing == label) {
                rows.push((label.to_string(), text));
            }
        }
    }
    rows
}

fn push_wrapped_detail(
    lines: &mut Vec<Line>,
    label: &str,
    value: &str,
    theme: &Theme,
    width: usize,
    inner_width: usize,
) {
    let styled = vec![
        theme.fg_span(ThemeColor::Dim, format!("{label}: ")),
        theme.fg_span(ThemeColor::Muted, value),
    ];
    for chunk in wrap_line(&styled, inner_width) {
        let mut row = vec![Span::raw("  ")];
        row.extend(chunk);
        lines.push(truncate_line(&row, width, "\u{2026}"));
    }
}

fn always_summary(always: &[String]) -> String {
    match always.first() {
        Some(first) if always.len() == 1 => scrub_controls(first),
        Some(first) => format!("{} (+{})", scrub_controls(first), always.len() - 1),
        None => String::new(),
    }
}

fn selection_hint(kb: &KeybindingsManager, allow_always: bool) -> String {
    let mut parts = Vec::new();
    if let Some(nav) = key_hint(kb, &["tui.select.up", "tui.select.down"], "move") {
        parts.push(nav);
    }
    if let Some(confirm) = key_hint(kb, &["tui.select.confirm"], "choose") {
        parts.push(confirm);
    }
    parts.push("y once".to_string());
    if allow_always {
        parts.push("a always".to_string());
    }
    parts.push("n reject".to_string());
    parts.push("r feedback".to_string());
    if let Some(cancel) = key_hint(kb, &["tui.select.cancel"], "reject") {
        parts.push(cancel);
    }
    parts.join(" \u{00b7} ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::ColorMode;
    use crate::width::spans_width;

    fn sample_request(id: &str, always: Vec<&str>) -> PermissionPromptRequest {
        PermissionPromptRequest {
            id: id.to_string(),
            session_id: "sess-1".to_string(),
            permission: "bash".to_string(),
            patterns: vec!["rm -rf /tmp/scratch".to_string()],
            always: always.into_iter().map(str::to_string).collect(),
            metadata: serde_json::json!({
                "command": "rm -rf /tmp/scratch",
                "description": "Clean scratch directory",
            }),
            tool_call_id: Some("call-1".to_string()),
        }
    }

    #[test]
    fn allow_once_always_reject_and_feedback_work() {
        let kb = KeybindingsManager::new();

        let mut panel = PermissionPromptPanel::new(sample_request("p1", vec!["rm *"]));
        assert_eq!(
            panel.handle_key(&kb, "y"),
            PermissionPromptAction::Reply {
                request_id: "p1".to_string(),
                decision: PermissionDecisionKind::Once,
                message: None,
            }
        );
        assert!(panel.is_empty());

        let mut panel = PermissionPromptPanel::new(sample_request("p2", vec!["rm *"]));
        assert_eq!(
            panel.handle_key(&kb, "a"),
            PermissionPromptAction::Reply {
                request_id: "p2".to_string(),
                decision: PermissionDecisionKind::Always,
                message: None,
            }
        );

        let mut panel = PermissionPromptPanel::new(sample_request("p3", vec!["rm *"]));
        assert_eq!(
            panel.handle_key(&kb, "n"),
            PermissionPromptAction::Reply {
                request_id: "p3".to_string(),
                decision: PermissionDecisionKind::Reject,
                message: None,
            }
        );

        let mut panel = PermissionPromptPanel::new(sample_request("p4", vec!["rm *"]));
        assert_eq!(panel.handle_key(&kb, "r"), PermissionPromptAction::None);
        panel.handle_key(&kb, "u");
        panel.handle_key(&kb, "s");
        panel.handle_key(&kb, "e");
        panel.handle_key(&kb, "space");
        panel.paste("safe\r\nflag");
        panel.handle_key(&kb, "z");
        panel.handle_key(&kb, "backspace");
        assert_eq!(
            panel.handle_key(&kb, "enter"),
            PermissionPromptAction::Reply {
                request_id: "p4".to_string(),
                decision: PermissionDecisionKind::Reject,
                message: Some("use safe flag".to_string()),
            }
        );
        assert!(panel.is_empty());
    }

    #[test]
    fn empty_always_list_never_offers_allow_always() {
        let kb = KeybindingsManager::new();
        let theme = Theme::builtin("prime", ColorMode::TrueColor);
        let mut panel = PermissionPromptPanel::new(sample_request("p1", Vec::new()));

        let rendered: String = panel
            .render(&theme, 80, &kb)
            .iter()
            .map(|row| row.iter().map(|s| s.content.as_str()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(!rendered.contains("Allow always"), "{rendered}");
        assert_eq!(panel.handle_key(&kb, "a"), PermissionPromptAction::None);
        assert_eq!(panel.handle_key(&kb, "2"), PermissionPromptAction::None);
        assert_eq!(panel.len(), 1);
    }

    #[test]
    fn fifo_queue_dedups_and_resolves_by_id() {
        let kb = KeybindingsManager::new();
        let mut panel = PermissionPromptPanel::new(sample_request("p1", vec!["git status"]));
        panel.enqueue(sample_request("p1", vec!["git status"]));
        panel.enqueue(sample_request("p2", vec!["git diff"]));
        panel.enqueue(sample_request("p3", Vec::new()));
        assert_eq!(panel.len(), 3);

        assert!(panel.resolve_by_id("p2"));
        assert!(!panel.resolve_by_id("missing"));
        assert_eq!(panel.len(), 2);
        assert_eq!(panel.active().map(|r| r.id.as_str()), Some("p1"));

        let reply = panel.handle_key(&kb, "escape");
        assert_eq!(
            reply,
            PermissionPromptAction::Reply {
                request_id: "p1".to_string(),
                decision: PermissionDecisionKind::Reject,
                message: None,
            }
        );
        assert_eq!(panel.active().map(|r| r.id.as_str()), Some("p3"));
    }

    #[test]
    fn render_respects_narrow_widths_and_cjk() {
        let kb = KeybindingsManager::new();
        let theme = Theme::builtin("prime", ColorMode::TrueColor);
        let mut req = sample_request("p-cjk", vec!["测试/*", "second"]);
        req.permission = "编辑文件\x1b[31m".to_string();
        req.patterns = vec!["crates/路径/文件_名称_很长_需要换行.rs".to_string()];
        let panel = PermissionPromptPanel::new(req);

        for width in [1, 10, 40, 120] {
            let rows = panel.render(&theme, width, &kb);
            assert!(!rows.is_empty());
            for row in rows {
                assert!(
                    spans_width(&row) <= width,
                    "width {width} exceeded: row width {}",
                    spans_width(&row)
                );
            }
        }
    }
}
