//! The inline single-choice picker the `/effort` command opens: one list
//! rendered through the inline-picker component
//! (TS `ThinkingSelectorComponent` reduced to this seam - list, select,
//! apply; Esc cancels). Enter applies the picked row through the caller,
//! which dispatches on the picker's purpose; the picker owns only list state.

use crate::config_selector::{ConfigSelector, SelectorAction, SelectorKind, SelectorRow};
use crate::effort_picker::level_description;
use crate::keybindings::KeybindingsManager;
use crate::theme::Theme;
use crate::Line;

/// What the picked row applies to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ChoicePurpose {
    /// `/effort`: the row key is a thinking level.
    Effort,
    /// `/agent`: the row key is an agent id.
    Agent,
    /// `/theme`: the row key is a theme name, remembering the original for cancel restore.
    Theme { original: String },
}

/// One key press while the picker is open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ChoicePickerAction {
    /// Enter or Space on a row: the caller applies its key.
    Apply { purpose: ChoicePurpose, key: String },
    /// Navigation moved selection in a live-preview theme picker.
    PreviewTheme { name: String },
    /// Esc or Ctrl+C: close without applying (optionally restoring a previewed theme).
    Cancel { restore_theme: Option<String> },
    /// Navigation or filter editing only.
    None,
}

/// One single-choice picker. Rows carry their key as the identity; the
/// selector owns filtering, navigation, and rendering.
#[derive(Debug)]
pub(crate) struct ChoicePicker {
    selector: ConfigSelector,
    purpose: ChoicePurpose,
    keys: Vec<String>,
}

impl ChoicePicker {
    /// The `/effort` picker: one row per level (label = level, description
    /// as the secondary filter field), the current level checked.
    #[must_use]
    pub fn effort(levels: &[String], current: Option<&str>) -> Self {
        let rows = levels
            .iter()
            .map(|level| {
                (
                    level.clone(),
                    level.clone(),
                    level_description(level).to_string(),
                )
            })
            .collect();
        Self::new(ChoicePurpose::Effort, rows, current)
    }

    /// The `/agent` picker: primary/available agents with descriptions.
    #[must_use]
    pub fn agent(agents: &[crate::agent_picker::AgentChoice], current: Option<&str>) -> Self {
        let rows = agents
            .iter()
            .map(|agent| {
                (
                    agent.id.clone(),
                    agent.label.clone(),
                    agent.description.clone(),
                )
            })
            .collect();
        Self::new(ChoicePurpose::Agent, rows, current)
    }

    /// The `/theme` picker: built-in and custom themes with live preview support.
    #[must_use]
    pub fn theme(themes: &[String], current: &str) -> Self {
        let rows = themes
            .iter()
            .map(|name| {
                let source = if resec_types::themes::BUILTIN_THEME_NAMES.contains(&name.as_str()) {
                    "built-in"
                } else {
                    "custom"
                };
                (name.clone(), name.clone(), source.to_string())
            })
            .collect();
        Self::new(
            ChoicePurpose::Theme {
                original: current.to_string(),
            },
            rows,
            Some(current),
        )
    }

    fn new(
        purpose: ChoicePurpose,
        rows: Vec<(String, String, String)>,
        current: Option<&str>,
    ) -> Self {
        let kind = match purpose {
            ChoicePurpose::Effort => SelectorKind::Effort,
            ChoicePurpose::Agent => SelectorKind::Agent,
            ChoicePurpose::Theme { .. } => SelectorKind::Theme,
        };
        let keys: Vec<String> = rows.iter().map(|(key, _, _)| key.clone()).collect();
        let rows = rows
            .into_iter()
            .map(|(key, label, description)| SelectorRow::Item {
                checked: current == Some(key.as_str()),
                key,
                label,
                type_label: description,
                path: String::new(),
            })
            .collect();
        let selector = ConfigSelector::with_kind(rows, kind);
        ChoicePicker {
            selector,
            purpose,
            keys,
        }
    }

    /// One bracketed paste into the search (the config selector's own
    /// paste path).
    pub fn paste(&mut self, text: &str) {
        self.selector.paste(text);
    }

    /// The checked state of one row.
    #[cfg(test)]
    #[must_use]
    pub fn checked(&self, key: &str) -> Option<bool> {
        self.selector.checked(key)
    }

    fn restore_theme(&self) -> Option<String> {
        match &self.purpose {
            ChoicePurpose::Theme { original } => Some(original.clone()),
            ChoicePurpose::Effort | ChoicePurpose::Agent => None,
        }
    }

    /// One key id. Cancel keys close without applying; Enter/Space apply
    /// the row at the selection (single-select).
    pub fn handle_key(&mut self, key: &str, kb: &KeybindingsManager) -> ChoicePickerAction {
        if key == "ctrl+c" {
            return ChoicePickerAction::Cancel {
                restore_theme: self.restore_theme(),
            };
        }
        let before = self.selector.selected_key().map(str::to_string);
        match self.selector.handle_key(key, kb) {
            Some(SelectorAction::Close | SelectorAction::Exit) => ChoicePickerAction::Cancel {
                restore_theme: self.restore_theme(),
            },
            Some(SelectorAction::Toggle { key, .. }) => {
                if self.keys.contains(&key) {
                    ChoicePickerAction::Apply {
                        purpose: self.purpose.clone(),
                        key,
                    }
                } else {
                    ChoicePickerAction::None
                }
            }
            None => {
                if matches!(self.purpose, ChoicePurpose::Theme { .. }) {
                    if let Some(after) = self.selector.selected_key() {
                        if before.as_deref() != Some(after) {
                            return ChoicePickerAction::PreviewTheme {
                                name: after.to_string(),
                            };
                        }
                    }
                }
                ChoicePickerAction::None
            }
        }
    }

    /// The picker's rendered frame (the shared menu-panel grammar).
    #[must_use]
    pub fn render(&self, theme: &Theme, width: usize, kb: &KeybindingsManager) -> Vec<Line> {
        self.selector.render(theme, width, kb)
    }

    /// The rows the picker's list window renders (the click surface's
    /// item-row span).
    #[must_use]
    pub fn visible_window(&self) -> (usize, usize) {
        self.selector.visible_window()
    }

    /// Move the selection to one filtered row (the click grammar's row
    /// select - the arrow keys' exact movement, no apply).
    pub fn select_position(&mut self, position: usize) {
        self.selector.select_position(position);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::{ColorMode, Theme};

    fn kb() -> KeybindingsManager {
        KeybindingsManager::new()
    }

    fn frame_text(picker: &ChoicePicker) -> Vec<String> {
        let theme = Theme::builtin("prime", ColorMode::TrueColor);
        picker
            .render(&theme, 60, &kb())
            .iter()
            .map(|line| line.iter().map(|span| span.content.as_str()).collect())
            .collect()
    }

    fn levels() -> Vec<String> {
        ["off", "low", "medium", "high"]
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    #[test]
    fn enter_applies_the_selected_level_and_escape_cancels() {
        let mut picker = ChoicePicker::effort(&levels(), None);
        assert_eq!(picker.handle_key("down", &kb()), ChoicePickerAction::None);
        assert_eq!(
            picker.handle_key("enter", &kb()),
            ChoicePickerAction::Apply {
                purpose: ChoicePurpose::Effort,
                key: "low".to_string()
            }
        );
        assert_eq!(
            picker.handle_key("escape", &kb()),
            ChoicePickerAction::Cancel {
                restore_theme: None
            }
        );
    }

    #[test]
    fn the_effort_frame_lists_levels_and_their_descriptions() {
        let text = frame_text(&ChoicePicker::effort(&levels(), None));
        assert!(text.iter().any(|row| row.contains("Thinking Level")));
        assert!(text.iter().any(|row| row.contains("Moderate reasoning")));
    }

    #[test]
    fn agent_picker_selects_and_cancels() {
        let agents = crate::agent_picker::builtin_primary_agents();
        let mut picker = ChoicePicker::agent(&agents, Some("build"));
        assert_eq!(picker.handle_key("down", &kb()), ChoicePickerAction::None);
        assert_eq!(
            picker.handle_key("enter", &kb()),
            ChoicePickerAction::Apply {
                purpose: ChoicePurpose::Agent,
                key: "plan".to_string(),
            }
        );
        assert_eq!(
            picker.handle_key("escape", &kb()),
            ChoicePickerAction::Cancel {
                restore_theme: None
            }
        );
    }

    #[test]
    fn theme_picker_previews_restores_on_cancel_and_applies_on_enter() {
        let themes = vec![
            "prime".to_string(),
            "dark".to_string(),
            "tokyo-night".to_string(),
        ];
        let mut picker = ChoicePicker::theme(&themes, "prime");
        assert_eq!(
            picker.handle_key("down", &kb()),
            ChoicePickerAction::PreviewTheme {
                name: "dark".to_string(),
            }
        );
        assert_eq!(
            picker.handle_key("down", &kb()),
            ChoicePickerAction::PreviewTheme {
                name: "tokyo-night".to_string(),
            }
        );
        assert_eq!(
            picker.handle_key("escape", &kb()),
            ChoicePickerAction::Cancel {
                restore_theme: Some("prime".to_string()),
            }
        );
        assert_eq!(
            picker.handle_key("enter", &kb()),
            ChoicePickerAction::Apply {
                purpose: ChoicePurpose::Theme {
                    original: "prime".to_string(),
                },
                key: "tokyo-night".to_string(),
            }
        );
    }
}
