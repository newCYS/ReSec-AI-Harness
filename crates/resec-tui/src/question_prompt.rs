//! Interactive user-elicitation `question` overlay: single-select,
//! multi-select with checkboxes, custom free-text answers, multi-question tabs,
//! and a FIFO request queue.

use std::collections::VecDeque;

use crate::keybindings::KeybindingsManager;
use crate::menu_panel::{
    hint_row, key_hint, login_field_row, menu_row, rule_row, scrub_controls, MenuSegment,
};
use crate::theme::{Theme, ThemeColor};
use crate::width::{truncate_line, wrap_line};
use crate::{Line, Span};

const CUSTOM_OPTION_LABEL: &str = "Type your own answer";

/// One selectable answer option under a [`QuestionItem`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuestionOptionItem {
    pub label: String,
    pub description: String,
}

/// One interactive prompt item inside a [`QuestionPromptRequest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuestionItem {
    pub header: String,
    pub question: String,
    pub options: Vec<QuestionOptionItem>,
    pub multiple: bool,
}

/// One pending `question` request queued for user response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuestionPromptRequest {
    pub id: String,
    pub session_id: String,
    pub questions: Vec<QuestionItem>,
    pub tool_call_id: Option<String>,
}

/// Outcome of handling one key press while the question prompt owns the frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QuestionPromptAction {
    None,
    Answer {
        request_id: String,
        answers: Vec<Vec<String>>,
    },
    Cancel {
        request_id: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ActiveQuestionState {
    tab: usize,
    cursors: Vec<usize>,
    selections: Vec<Vec<String>>,
    custom_texts: Vec<String>,
    editing_custom: bool,
}

impl ActiveQuestionState {
    fn for_request(request: &QuestionPromptRequest) -> Self {
        let count = request.questions.len();
        Self {
            tab: 0,
            cursors: vec![0; count],
            selections: vec![Vec::new(); count],
            custom_texts: vec![String::new(); count],
            editing_custom: false,
        }
    }
}

/// Interactive FIFO queue of pending `question` tool prompts rendered in the dock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuestionPromptPanel {
    queue: VecDeque<QuestionPromptRequest>,
    active_state: Option<ActiveQuestionState>,
}

impl QuestionPromptPanel {
    /// Construct a panel seeded with one initial question request.
    #[must_use]
    pub fn new(request: QuestionPromptRequest) -> Self {
        let active_state = Some(ActiveQuestionState::for_request(&request));
        let mut queue = VecDeque::new();
        queue.push_back(request);
        Self {
            queue,
            active_state,
        }
    }

    /// Append a question request unless an entry with the same `id` is already queued.
    pub fn enqueue(&mut self, request: QuestionPromptRequest) {
        if self.queue.iter().any(|existing| existing.id == request.id) {
            return;
        }
        let was_empty = self.queue.is_empty();
        self.queue.push_back(request);
        if was_empty {
            self.sync_active_state();
        }
    }

    /// Remove a request by `id` (e.g. answered or aborted externally); resets active state when
    /// the front entry leaves.
    pub fn resolve_by_id(&mut self, request_id: &str) -> bool {
        let Some(pos) = self.queue.iter().position(|req| req.id == request_id) else {
            return false;
        };
        self.queue.remove(pos);
        if pos == 0 {
            self.sync_active_state();
        }
        true
    }

    /// Whether no pending question requests remain.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.queue.is_empty()
    }

    /// Number of queued question requests (including the active one).
    #[must_use]
    pub fn len(&self) -> usize {
        self.queue.len()
    }

    /// Active question request currently displayed to the user.
    #[must_use]
    pub fn active(&self) -> Option<&QuestionPromptRequest> {
        self.queue.front()
    }

    /// Handle bracketed paste: append sanitized single-line text while editing a custom answer, and
    /// consume silently otherwise so paste never reaches the editor behind.
    pub fn paste(&mut self, text: &str) {
        let Some(request) = self.queue.front() else {
            return;
        };
        let Some(state) = self.active_state.as_mut() else {
            return;
        };
        if !state.editing_custom || state.tab >= request.questions.len() {
            return;
        }
        let cleaned = sanitize_single_line(text);
        if !cleaned.is_empty() {
            state.custom_texts[state.tab].push_str(&cleaned);
        }
    }

    /// Handle one key id while the question prompt owns input focus.
    pub fn handle_key(&mut self, kb: &KeybindingsManager, id: &str) -> QuestionPromptAction {
        let Some(request) = self.queue.front().cloned() else {
            return QuestionPromptAction::None;
        };
        if self.active_state.is_none() {
            self.active_state = Some(ActiveQuestionState::for_request(&request));
        }

        if id == "ctrl+c" {
            return self.pop_cancel();
        }

        if request.questions.is_empty() {
            if id == "escape" || kb.matches(id, "tui.select.cancel") {
                return self.pop_cancel();
            }
            if id == "enter" || id == "return" || kb.matches(id, "tui.select.confirm") {
                return self.pop_answer(Vec::new());
            }
            return QuestionPromptAction::None;
        }

        let editing = self
            .active_state
            .as_ref()
            .is_some_and(|state| state.editing_custom);
        if editing {
            return self.handle_custom_input_key(&request, kb, id);
        }

        let multi_question = request.questions.len() > 1;
        let current_tab = self.active_state.as_ref().map_or(0, |state| state.tab);

        if multi_question {
            if id == "tab" || id == "right" {
                if let Some(state) = self.active_state.as_mut() {
                    state.tab = (state.tab + 1).min(request.questions.len());
                }
                return QuestionPromptAction::None;
            }
            if id == "shift+tab" || id == "left" {
                if let Some(state) = self.active_state.as_mut() {
                    state.tab = state.tab.saturating_sub(1);
                }
                return QuestionPromptAction::None;
            }
        }

        if id == "escape" || kb.matches(id, "tui.select.cancel") {
            return self.pop_cancel();
        }

        if current_tab >= request.questions.len() {
            if id == "enter" || id == "return" || kb.matches(id, "tui.select.confirm") {
                let answers = self.collect_answers(&request);
                return self.pop_answer(answers);
            }
            return QuestionPromptAction::None;
        }

        self.handle_question_tab_key(&request, current_tab, kb, id)
    }

    /// Render the active question prompt for the given width.
    #[must_use]
    pub fn render(&self, theme: &Theme, width: usize, kb: &KeybindingsManager) -> Vec<Line> {
        let width = width.max(1);
        let Some(request) = self.queue.front() else {
            return Vec::new();
        };
        let default_state;
        let state = if let Some(state) = self.active_state.as_ref() {
            state
        } else {
            default_state = ActiveQuestionState::for_request(request);
            &default_state
        };

        let mut lines = vec![rule_row(theme, width)];
        lines.push(render_title_row(self.queue.len(), theme, width));

        if request.questions.is_empty() {
            let empty_line = vec![
                Span::raw("  "),
                theme.fg_span(ThemeColor::Muted, "No questions provided"),
            ];
            lines.push(truncate_line(&empty_line, width, "\u{2026}"));
            lines.push(Vec::new());
            lines.push(hint_row(theme, width, &empty_question_hint(kb)));
            lines.push(rule_row(theme, width));
            return lines;
        }

        if request.questions.len() > 1 {
            lines.push(render_tab_strip(request, state, theme, width));
        }

        if state.tab >= request.questions.len() {
            render_confirm_body(
                request,
                &self.collect_answers(request),
                theme,
                width,
                &mut lines,
            );
            lines.push(Vec::new());
            lines.push(hint_row(theme, width, &confirm_hint(kb)));
            lines.push(rule_row(theme, width));
            return lines;
        }

        render_question_body(request, state, theme, width, &mut lines);
        let is_multiple = request.questions[state.tab].multiple;
        lines.push(Vec::new());
        let hint = if state.editing_custom {
            if is_multiple {
                "Enter save answer \u{00b7} Esc back \u{00b7} Ctrl+C cancel".to_string()
            } else {
                "Enter submit answer \u{00b7} Esc back \u{00b7} Ctrl+C cancel".to_string()
            }
        } else {
            question_hint(kb, is_multiple, request.questions.len() > 1)
        };
        lines.push(hint_row(theme, width, &hint));
        lines.push(rule_row(theme, width));
        lines
    }

    fn handle_question_tab_key(
        &mut self,
        request: &QuestionPromptRequest,
        tab: usize,
        kb: &KeybindingsManager,
        id: &str,
    ) -> QuestionPromptAction {
        let question = &request.questions[tab];
        let total_rows = question.options.len() + 1;
        let custom_index = question.options.len();

        if kb.matches(id, "tui.select.up") || id == "k" {
            if let Some(state) = self.active_state.as_mut() {
                state.cursors[tab] = state.cursors[tab].saturating_sub(1);
            }
            return QuestionPromptAction::None;
        }
        if kb.matches(id, "tui.select.down") || id == "j" {
            if let Some(state) = self.active_state.as_mut() {
                state.cursors[tab] = (state.cursors[tab] + 1).min(total_rows.saturating_sub(1));
            }
            return QuestionPromptAction::None;
        }

        let cursor = self
            .active_state
            .as_ref()
            .map_or(0, |state| state.cursors[tab])
            .min(custom_index);

        if id == "space" {
            if cursor == custom_index {
                if let Some(state) = self.active_state.as_mut() {
                    state.editing_custom = true;
                }
                return QuestionPromptAction::None;
            }
            if question.multiple {
                let label = question.options[cursor].label.clone();
                if let Some(state) = self.active_state.as_mut() {
                    toggle_selection(&mut state.selections[tab], &label);
                }
            }
            return QuestionPromptAction::None;
        }

        if id == "enter"
            || id == "return"
            || (id != "space" && kb.matches(id, "tui.select.confirm"))
        {
            if cursor == custom_index {
                let open_editor = if question.multiple {
                    self.active_state.as_ref().is_some_and(|state| {
                        state.custom_texts[tab].trim().is_empty()
                            && state.selections[tab].is_empty()
                    })
                } else {
                    true
                };
                if open_editor {
                    if let Some(state) = self.active_state.as_mut() {
                        state.editing_custom = true;
                    }
                    return QuestionPromptAction::None;
                }
            }
            if !question.multiple {
                let label = question.options[cursor].label.clone();
                if let Some(state) = self.active_state.as_mut() {
                    state.selections[tab] = vec![label];
                }
            }
            return self.advance_or_submit(request);
        }

        QuestionPromptAction::None
    }

    fn handle_custom_input_key(
        &mut self,
        request: &QuestionPromptRequest,
        kb: &KeybindingsManager,
        id: &str,
    ) -> QuestionPromptAction {
        let Some(tab) = self.active_state.as_ref().map(|state| state.tab) else {
            return QuestionPromptAction::None;
        };
        if tab >= request.questions.len() {
            if let Some(state) = self.active_state.as_mut() {
                state.editing_custom = false;
            }
            return QuestionPromptAction::None;
        }
        if id == "escape" || kb.matches(id, "tui.select.cancel") {
            if let Some(state) = self.active_state.as_mut() {
                state.editing_custom = false;
            }
            return QuestionPromptAction::None;
        }
        if id == "enter"
            || id == "return"
            || (id != "space" && kb.matches(id, "tui.select.confirm"))
        {
            let trimmed = self
                .active_state
                .as_ref()
                .map(|state| state.custom_texts[tab].trim().to_string())
                .unwrap_or_default();
            let multiple = request.questions[tab].multiple;
            if multiple {
                if let Some(state) = self.active_state.as_mut() {
                    state.editing_custom = false;
                }
                return QuestionPromptAction::None;
            }
            if trimmed.is_empty() {
                return QuestionPromptAction::None;
            }
            if let Some(state) = self.active_state.as_mut() {
                state.selections[tab] = vec![trimmed];
                state.editing_custom = false;
            }
            return self.advance_or_submit(request);
        }
        if id == "backspace" {
            if let Some(state) = self.active_state.as_mut() {
                state.custom_texts[tab].pop();
            }
            return QuestionPromptAction::None;
        }
        if id == "space" {
            if let Some(state) = self.active_state.as_mut() {
                state.custom_texts[tab].push(' ');
            }
            return QuestionPromptAction::None;
        }
        if let Some(text) = crate::editor::decode_printable(id) {
            if let Some(state) = self.active_state.as_mut() {
                state.custom_texts[tab].push_str(&text);
            }
        }
        QuestionPromptAction::None
    }

    fn advance_or_submit(&mut self, request: &QuestionPromptRequest) -> QuestionPromptAction {
        if request.questions.len() <= 1 {
            let answers = self.collect_answers(request);
            return self.pop_answer(answers);
        }
        if let Some(state) = self.active_state.as_mut() {
            state.tab = (state.tab + 1).min(request.questions.len());
        }
        QuestionPromptAction::None
    }

    fn collect_answers(&self, request: &QuestionPromptRequest) -> Vec<Vec<String>> {
        let Some(state) = self.active_state.as_ref() else {
            return vec![Vec::new(); request.questions.len()];
        };
        request
            .questions
            .iter()
            .enumerate()
            .map(|(idx, question)| {
                let mut answer = state.selections.get(idx).cloned().unwrap_or_default();
                if question.multiple {
                    let custom = state
                        .custom_texts
                        .get(idx)
                        .map(|text| text.trim())
                        .unwrap_or_default();
                    if !custom.is_empty() && !answer.iter().any(|existing| existing == custom) {
                        answer.push(custom.to_string());
                    }
                }
                answer
            })
            .collect()
    }

    fn pop_answer(&mut self, answers: Vec<Vec<String>>) -> QuestionPromptAction {
        let Some(front) = self.queue.pop_front() else {
            return QuestionPromptAction::None;
        };
        self.sync_active_state();
        QuestionPromptAction::Answer {
            request_id: front.id,
            answers,
        }
    }

    fn pop_cancel(&mut self) -> QuestionPromptAction {
        let Some(front) = self.queue.pop_front() else {
            return QuestionPromptAction::None;
        };
        self.sync_active_state();
        QuestionPromptAction::Cancel {
            request_id: front.id,
        }
    }

    fn sync_active_state(&mut self) {
        self.active_state = self.queue.front().map(ActiveQuestionState::for_request);
    }
}

fn toggle_selection(selections: &mut Vec<String>, label: &str) {
    if let Some(pos) = selections.iter().position(|item| item == label) {
        selections.remove(pos);
    } else {
        selections.push(label.to_string());
    }
}

fn sanitize_single_line(text: &str) -> String {
    text.replace("\r\n", " ")
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect()
}

fn render_title_row(queue_len: usize, theme: &Theme, width: usize) -> Line {
    let mut line = vec![
        Span::raw(" "),
        theme.fg_span(ThemeColor::Accent, "Questions"),
    ];
    if queue_len > 1 {
        line.push(theme.fg_span(ThemeColor::Muted, format!(" (1/{queue_len})")));
    }
    truncate_line(&line, width, "\u{2026}")
}

fn render_tab_strip(
    request: &QuestionPromptRequest,
    state: &ActiveQuestionState,
    theme: &Theme,
    width: usize,
) -> Line {
    let mut line: Line = vec![Span::raw(" ")];
    for (idx, question) in request.questions.iter().enumerate() {
        if idx > 0 {
            line.push(Span::raw(" "));
        }
        let header = scrub_controls(if question.header.trim().is_empty() {
            "Q"
        } else {
            question.header.trim()
        });
        let color = if state.tab == idx {
            ThemeColor::Accent
        } else {
            ThemeColor::Muted
        };
        line.push(theme.fg_span(color, format!("[{header}]")));
    }
    line.push(Span::raw(" "));
    let confirm_color = if state.tab >= request.questions.len() {
        ThemeColor::Accent
    } else {
        ThemeColor::Muted
    };
    line.push(theme.fg_span(confirm_color, "[Confirm]"));
    truncate_line(&line, width, "\u{2026}")
}

fn render_question_body(
    request: &QuestionPromptRequest,
    state: &ActiveQuestionState,
    theme: &Theme,
    width: usize,
    lines: &mut Vec<Line>,
) {
    let tab = state.tab;
    let question = &request.questions[tab];
    let inner_width = width.saturating_sub(4).max(1);
    let clean_question = vec![Span::raw(scrub_controls(&question.question))];
    for chunk in wrap_line(&clean_question, inner_width) {
        let mut row = vec![Span::raw("  ")];
        row.extend(chunk);
        lines.push(truncate_line(&row, width, "\u{2026}"));
    }
    lines.push(Vec::new());

    let cursor = state.cursors[tab].min(question.options.len());
    let selected_set = &state.selections[tab];

    for (idx, option) in question.options.iter().enumerate() {
        let is_selected = idx == cursor;
        let label = scrub_controls(&option.label);
        let description = scrub_controls(&option.description);
        let primary = if question.multiple {
            let checked = selected_set.iter().any(|item| item == &option.label);
            let marker = if checked { "[x] " } else { "[ ] " };
            vec![Span::raw(format!("{marker}{label}"))]
        } else {
            vec![Span::raw(label)]
        };
        let trailing = if description.is_empty() {
            Vec::new()
        } else {
            vec![MenuSegment::muted(&description)]
        };
        lines.push(menu_row(theme, width, primary, &trailing, is_selected));
    }

    let custom_cursor = cursor == question.options.len();
    let custom_text = state.custom_texts[tab].trim();
    let custom_primary = if question.multiple {
        let marker = if custom_text.is_empty() {
            "[ ] "
        } else {
            "[x] "
        };
        vec![Span::raw(format!("{marker}{CUSTOM_OPTION_LABEL}"))]
    } else {
        vec![Span::raw(CUSTOM_OPTION_LABEL)]
    };
    let custom_trailing = if custom_text.is_empty() {
        Vec::new()
    } else {
        vec![MenuSegment::themed(ThemeColor::Accent, custom_text)]
    };
    lines.push(menu_row(
        theme,
        width,
        custom_primary,
        &custom_trailing,
        custom_cursor,
    ));

    if state.editing_custom {
        lines.push(Vec::new());
        lines.push(login_field_row(
            theme,
            width,
            &state.custom_texts[tab],
            state.custom_texts[tab].chars().count(),
            true,
            "Type your own answer (Enter saves, Esc back)",
        ));
    }
}

fn render_confirm_body(
    request: &QuestionPromptRequest,
    answers: &[Vec<String>],
    theme: &Theme,
    width: usize,
    lines: &mut Vec<Line>,
) {
    lines.push(truncate_line(
        &vec![
            Span::raw("  "),
            theme.fg_span(ThemeColor::Muted, "Review answers"),
        ],
        width,
        "\u{2026}",
    ));
    lines.push(Vec::new());
    let inner_width = width.saturating_sub(4).max(1);
    for (idx, question) in request.questions.iter().enumerate() {
        let header = scrub_controls(if question.header.trim().is_empty() {
            &question.question
        } else {
            &question.header
        });
        let value = answers
            .get(idx)
            .filter(|choices| !choices.is_empty())
            .map_or_else(
                || "Unanswered".to_string(),
                |choices| {
                    choices
                        .iter()
                        .map(|c| scrub_controls(c))
                        .collect::<Vec<_>>()
                        .join(", ")
                },
            );
        let summary = vec![theme.fg_span(ThemeColor::Muted, format!("{header}: {value}"))];
        for chunk in wrap_line(&summary, inner_width) {
            let mut row = vec![Span::raw("  ")];
            row.extend(chunk);
            lines.push(truncate_line(&row, width, "\u{2026}"));
        }
    }
}

fn question_hint(kb: &KeybindingsManager, multiple: bool, multi_question: bool) -> String {
    let mut parts = Vec::new();
    if let Some(nav) = key_hint(kb, &["tui.select.up", "tui.select.down"], "move") {
        parts.push(nav);
    }
    if multiple {
        parts.push("Space toggle".to_string());
    }
    if let Some(confirm) = key_hint(
        kb,
        &["tui.select.confirm"],
        if multi_question { "next" } else { "submit" },
    ) {
        parts.push(confirm);
    }
    if multi_question {
        parts.push("Tab switch".to_string());
    }
    if let Some(cancel) = key_hint(kb, &["tui.select.cancel"], "cancel") {
        parts.push(cancel);
    }
    parts.join(" \u{00b7} ")
}

fn confirm_hint(kb: &KeybindingsManager) -> String {
    let mut parts = Vec::new();
    if let Some(confirm) = key_hint(kb, &["tui.select.confirm"], "submit answers") {
        parts.push(confirm);
    }
    parts.push("Shift+Tab edit".to_string());
    if let Some(cancel) = key_hint(kb, &["tui.select.cancel"], "cancel") {
        parts.push(cancel);
    }
    parts.join(" \u{00b7} ")
}

fn empty_question_hint(kb: &KeybindingsManager) -> String {
    let mut parts = Vec::new();
    if let Some(confirm) = key_hint(kb, &["tui.select.confirm"], "submit") {
        parts.push(confirm);
    }
    if let Some(cancel) = key_hint(kb, &["tui.select.cancel"], "cancel") {
        parts.push(cancel);
    }
    parts.join(" \u{00b7} ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::ColorMode;
    use crate::width::spans_width;

    fn option(label: &str, description: &str) -> QuestionOptionItem {
        QuestionOptionItem {
            label: label.to_string(),
            description: description.to_string(),
        }
    }

    fn single_request(id: &str) -> QuestionPromptRequest {
        QuestionPromptRequest {
            id: id.to_string(),
            session_id: "sess-1".to_string(),
            questions: vec![QuestionItem {
                header: "Database".to_string(),
                question: "Which database should we configure?".to_string(),
                options: vec![
                    option("PostgreSQL (Recommended)", "Relational DB"),
                    option("SQLite", "Embedded local file"),
                ],
                multiple: false,
            }],
            tool_call_id: Some("call-q1".to_string()),
        }
    }

    fn multi_question_request() -> QuestionPromptRequest {
        QuestionPromptRequest {
            id: "q-multi".to_string(),
            session_id: "sess-1".to_string(),
            questions: vec![
                QuestionItem {
                    header: "Stack".to_string(),
                    question: "Select target features".to_string(),
                    options: vec![
                        option("Auth", "Session auth"),
                        option("Metrics", "Prometheus"),
                    ],
                    multiple: true,
                },
                QuestionItem {
                    header: "Region".to_string(),
                    question: "Choose deployment region".to_string(),
                    options: vec![option("us-east", "Virginia"), option("eu-west", "Dublin")],
                    multiple: false,
                },
            ],
            tool_call_id: None,
        }
    }

    #[test]
    fn single_select_submits_option_or_custom_answer() {
        let kb = KeybindingsManager::new();
        let mut panel = QuestionPromptPanel::new(single_request("q1"));
        assert_eq!(panel.handle_key(&kb, "down"), QuestionPromptAction::None);
        assert_eq!(
            panel.handle_key(&kb, "enter"),
            QuestionPromptAction::Answer {
                request_id: "q1".to_string(),
                answers: vec![vec!["SQLite".to_string()]],
            }
        );
        assert!(panel.is_empty());

        let mut panel = QuestionPromptPanel::new(single_request("q2"));
        panel.handle_key(&kb, "down");
        panel.handle_key(&kb, "down");
        assert_eq!(panel.handle_key(&kb, "enter"), QuestionPromptAction::None);
        panel.handle_key(&kb, "d");
        panel.handle_key(&kb, "u");
        panel.paste("ck\r\ndb");
        assert_eq!(
            panel.handle_key(&kb, "enter"),
            QuestionPromptAction::Answer {
                request_id: "q2".to_string(),
                answers: vec![vec!["duck db".to_string()]],
            }
        );
    }

    #[test]
    fn multi_select_and_multi_question_tabs_confirm() {
        let kb = KeybindingsManager::new();
        let theme = Theme::builtin("prime", ColorMode::TrueColor);
        let mut panel = QuestionPromptPanel::new(multi_question_request());

        // Toggle Auth & Metrics + enter custom answer on Question 1.
        assert_eq!(panel.handle_key(&kb, "space"), QuestionPromptAction::None);
        panel.handle_key(&kb, "down");
        panel.handle_key(&kb, "space");
        panel.handle_key(&kb, "down");
        panel.handle_key(&kb, "space");
        panel.paste("Audit");
        panel.handle_key(&kb, "enter");

        // Advance from Q1 -> Q2.
        assert_eq!(panel.handle_key(&kb, "enter"), QuestionPromptAction::None);
        // Pick eu-west on Q2 -> Confirm tab.
        panel.handle_key(&kb, "down");
        assert_eq!(panel.handle_key(&kb, "enter"), QuestionPromptAction::None);

        let preview: String = panel
            .render(&theme, 80, &kb)
            .iter()
            .map(|row| row.iter().map(|s| s.content.as_str()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(preview.contains("Review answers"), "{preview}");
        assert!(preview.contains("eu-west"), "{preview}");

        // Navigate back and forth between tabs before submitting on Confirm.
        panel.handle_key(&kb, "shift+tab");
        panel.handle_key(&kb, "tab");
        assert_eq!(
            panel.handle_key(&kb, "enter"),
            QuestionPromptAction::Answer {
                request_id: "q-multi".to_string(),
                answers: vec![
                    vec![
                        "Auth".to_string(),
                        "Metrics".to_string(),
                        "Audit".to_string(),
                    ],
                    vec!["eu-west".to_string()],
                ],
            }
        );
        assert!(panel.is_empty());
    }

    #[test]
    fn cancel_fifo_queue_resolve_and_empty_questions_behave_safely() {
        let kb = KeybindingsManager::new();
        let theme = Theme::builtin("prime", ColorMode::TrueColor);
        let empty = QuestionPromptRequest {
            id: "q-empty".to_string(),
            session_id: "sess-1".to_string(),
            questions: Vec::new(),
            tool_call_id: None,
        };
        let mut panel = QuestionPromptPanel::new(empty);
        panel.enqueue(single_request("q-two"));
        panel.enqueue(single_request("q-two"));
        panel.enqueue(single_request("q-three"));
        assert_eq!(panel.len(), 3);

        for width in [1, 12, 48, 120] {
            for row in panel.render(&theme, width, &kb) {
                assert!(spans_width(&row) <= width);
            }
        }

        assert!(panel.resolve_by_id("q-three"));
        assert_eq!(
            panel.handle_key(&kb, "escape"),
            QuestionPromptAction::Cancel {
                request_id: "q-empty".to_string(),
            }
        );
        assert_eq!(panel.active().map(|r| r.id.as_str()), Some("q-two"));
        assert_eq!(
            panel.handle_key(&kb, "ctrl+c"),
            QuestionPromptAction::Cancel {
                request_id: "q-two".to_string(),
            }
        );
        assert!(panel.is_empty());
    }
}
