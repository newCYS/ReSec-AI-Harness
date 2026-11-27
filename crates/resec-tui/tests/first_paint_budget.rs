//! Cross-platform P06 TUI parity and critical-path guard: verifies cold
//! first-paint latency, synchronous non-blocking key echo, large-transcript
//! rendering with `OpenCode` tool cards and unified diffs, all built-in themes,
//! and interactive permission/question prompt overlays.

use std::fmt::Write as _;
use std::time::{Duration, Instant};

use resec_tui::app::{load_theme, render_frame_text};
use resec_tui::permission_prompt::{PermissionPromptPanel, PermissionPromptRequest};
use resec_tui::question_prompt::{
    QuestionItem, QuestionOptionItem, QuestionPromptPanel, QuestionPromptRequest,
};
use resec_tui::session::{parse_jsonl, JsonlSessionStream, SessionEvent, SessionStream};
use resec_tui::theme::{ColorMode, Theme};
use resec_tui::view::AgentView;
use serde_json::json;

#[test]
fn cold_first_paint_and_key_echo_complete_within_budget() {
    let mut view = AgentView::new(Theme::builtin("prime", ColorMode::TrueColor));
    view.chrome.active_agent = Some("build".to_string());
    view.chrome.model_id = Some("test/model".to_string());

    let paint_start = Instant::now();
    let frame = render_frame_text(&mut view, 120, 36);
    let paint_elapsed = paint_start.elapsed();

    assert_eq!(frame.len(), 36);
    assert!(
        paint_elapsed < Duration::from_millis(2_000),
        "cold first paint exceeded debug budget: {paint_elapsed:?}"
    );
    let flat = frame.join("\n");
    assert!(
        flat.contains("build"),
        "tray must show active agent badge: {flat}"
    );
    assert!(
        flat.contains("test/model"),
        "tray must show model label: {flat}"
    );

    view.editor.handle_input("h");
    view.editor.handle_input("i");
    let echo_start = Instant::now();
    let next_frame = render_frame_text(&mut view, 120, 36);
    let echo_elapsed = echo_start.elapsed();

    assert_eq!(next_frame.len(), 36);
    assert!(
        echo_elapsed < Duration::from_millis(500),
        "key echo render exceeded budget: {echo_elapsed:?}"
    );
    assert!(
        next_frame.join("\n").contains("hi"),
        "keystrokes must echo on the next rendered frame"
    );
}

#[test]
fn large_transcript_first_paint_with_opencode_tools_and_diffs_stays_bounded() {
    let mut jsonl = String::new();
    let usage = json!({
        "input": 1,
        "output": 1,
        "cacheRead": 0,
        "cacheWrite": 0,
        "totalTokens": 2,
        "cost": { "input": 0, "output": 0, "cacheRead": 0, "cacheWrite": 0, "total": 0 }
    });
    for idx in 0..100 {
        let user = json!({
            "type": "message",
            "message": {
                "role": "user",
                "content": [{ "type": "text", "text": format!("turn {idx}: inspect src/mod_{idx}.rs") }],
                "timestamp": idx * 4 + 1
            }
        });
        let read_call = json!({
            "type": "message",
            "message": {
                "role": "assistant",
                "content": [{
                    "type": "toolCall",
                    "id": format!("read-{idx}"),
                    "name": "read",
                    "arguments": { "filePath": format!("src/mod_{idx}.rs"), "offset": 1, "limit": 20 }
                }],
                "api": "faux:1",
                "provider": "faux",
                "model": "faux-1",
                "usage": usage,
                "stopReason": "toolUse",
                "timestamp": idx * 4 + 2
            }
        });
        let edit_call = json!({
            "type": "message",
            "message": {
                "role": "assistant",
                "content": [{
                    "type": "toolCall",
                    "id": format!("edit-{idx}"),
                    "name": "edit",
                    "arguments": {
                        "filePath": format!("src/mod_{idx}.rs"),
                        "oldString": format!("let count_{idx} = 1;"),
                        "newString": format!("let count_{idx} = 2;")
                    }
                }],
                "api": "faux:1",
                "provider": "faux",
                "model": "faux-1",
                "usage": usage,
                "stopReason": "toolUse",
                "timestamp": idx * 4 + 3
            }
        });
        let edit_result = json!({
            "type": "message",
            "message": {
                "role": "toolResult",
                "toolCallId": format!("edit-{idx}"),
                "toolName": "edit",
                "content": [{ "type": "text", "text": "applied edit" }],
                "isError": false,
                "timestamp": idx * 4 + 4
            }
        });
        let _ = writeln!(jsonl, "{user}\n{read_call}\n{edit_call}\n{edit_result}");
    }

    let entries = parse_jsonl(&jsonl).expect("synthetic 100-turn transcript parses");
    let mut stream = JsonlSessionStream::from_entries(entries);
    let mut view = AgentView::new(Theme::builtin("prime", ColorMode::TrueColor));
    while let SessionEvent::Item(item) = stream.poll().expect("poll session item") {
        view.push(item);
    }

    let start = Instant::now();
    let frame = render_frame_text(&mut view, 120, 40);
    let elapsed = start.elapsed();

    assert_eq!(frame.len(), 40);
    assert!(
        elapsed < Duration::from_millis(5_000),
        "100-turn transcript first paint exceeded debug budget: {elapsed:?}"
    );
    let flat = frame.join("\n");
    assert!(
        flat.contains("src/mod_99.rs"),
        "tail OpenCode edit card file path must render: {flat}"
    );
    assert!(
        flat.contains("let count_99 = 2;"),
        "tail unified diff replacement line must render: {flat}"
    );
}

#[test]
fn all_builtin_themes_and_prompt_overlays_render_without_blocking() {
    for name in resec_types::themes::BUILTIN_THEME_NAMES {
        let mut view = AgentView::new(load_theme(name));
        let frame = render_frame_text(&mut view, 100, 32);
        assert_eq!(frame.len(), 32, "theme {name} frame height mismatch");

        // Permission prompt with patterns -> Always option eligible and overlay captures paste.
        view.permission_prompt = Some(PermissionPromptPanel::new(PermissionPromptRequest {
            id: format!("perm-{name}"),
            session_id: "sess-1".to_string(),
            permission: "bash".to_string(),
            patterns: vec!["cargo test".to_string()],
            always: vec!["cargo *".to_string()],
            metadata: json!({}),
            tool_call_id: Some("call-1".to_string()),
        }));
        let perm_frame = render_frame_text(&mut view, 100, 32).join("\n");
        assert!(
            perm_frame.contains("Permission required"),
            "theme {name} failed to render permission overlay: {perm_frame}"
        );
        assert!(
            perm_frame.contains("Allow always"),
            "theme {name} must render Allow always when always patterns exist: {perm_frame}"
        );
        assert!(view.route_paste("blocked-from-editor"));
        assert!(
            view.editor.get_text().is_empty(),
            "permission overlay must absorb paste"
        );

        // Permission prompt with empty always patterns -> `never_unasked` hides Allow always.
        view.permission_prompt = Some(PermissionPromptPanel::new(PermissionPromptRequest {
            id: format!("perm-unasked-{name}"),
            session_id: "sess-1".to_string(),
            permission: "bash".to_string(),
            patterns: vec!["rm -rf /".to_string()],
            always: Vec::new(),
            metadata: json!({}),
            tool_call_id: None,
        }));
        let strict_frame = render_frame_text(&mut view, 100, 32).join("\n");
        assert!(
            !strict_frame.contains("Allow always"),
            "theme {name} must omit Allow always when always patterns are empty: {strict_frame}"
        );
        view.permission_prompt = None;

        // Question overlay renders options cleanly and captures paste.
        view.question_prompt = Some(QuestionPromptPanel::new(QuestionPromptRequest {
            id: format!("q-{name}"),
            session_id: "sess-1".to_string(),
            questions: vec![QuestionItem {
                header: "Database".to_string(),
                question: "Choose a backend store?".to_string(),
                options: vec![QuestionOptionItem {
                    label: "PostgreSQL".to_string(),
                    description: "Primary transactional database".to_string(),
                }],
                multiple: false,
            }],
            tool_call_id: Some("call-2".to_string()),
        }));
        let question_frame = render_frame_text(&mut view, 100, 32).join("\n");
        assert!(
            question_frame.contains("Choose a backend store?"),
            "theme {name} failed to render question overlay: {question_frame}"
        );
        assert!(view.route_paste("blocked-from-editor"));
        assert!(
            view.editor.get_text().is_empty(),
            "question overlay must absorb paste"
        );
    }
}
