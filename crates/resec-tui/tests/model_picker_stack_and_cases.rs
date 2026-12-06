//! Cross-platform regression suite for the `/model` picker stack budget,
//! functional cases, and the ReSec AI geometric R monogram splash.
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::cast_precision_loss,
    clippy::too_many_lines,
    clippy::large_futures
)]

use std::collections::HashSet;
use std::path::PathBuf;

use ratatui::style::Color;
use resec_tui::chrome::{render_splash, ChromeState, RESEC_BRAND_TEAL_RGB};
use resec_tui::interactive::{
    run_interactive, HeadlessPlan, InteractiveOptions, ModelSelection, SessionSelection, UiMode,
};
use resec_tui::keybindings::KeybindingsManager;
use resec_tui::model_picker::{CurrentModel, ModelPicker, ModelPickerAction, ModelPickerOptions};
use resec_tui::theme::{ColorMode, Theme};
use resec_tui::view::AgentView;
use resec_tui::width::spans_width;
use resec_types::ai::{Model, ModelThinkingLevel};
use serde_json::json;

fn make_model(provider: &str, id: &str, name: &str, reasoning: bool, input: &[&str]) -> Model {
    serde_json::from_value(json!({
        "id": id,
        "name": name,
        "api": "openai-completions",
        "provider": provider,
        "baseUrl": "https://example.invalid/v1",
        "reasoning": reasoning,
        "input": input,
        "cost": { "input": 1.25, "output": 5.0, "cacheRead": 0.25, "cacheWrite": 0.0 },
        "contextWindow": 128_000,
        "maxTokens": 8192,
    }))
    .expect("mock model deserializes")
}

fn line_text(line: &resec_tui::Line) -> String {
    line.iter().map(|span| span.content.as_str()).collect()
}

fn picker_text(lines: &[resec_tui::Line]) -> String {
    lines.iter().map(line_text).collect::<Vec<_>>().join("\n")
}

fn default_interactive_options() -> InteractiveOptions {
    InteractiveOptions {
        models: None,
        socket_path: PathBuf::from("nonexistent.sock"),
        cwd: PathBuf::from("."),
        session_dir: None,
        script_path: None,
        model_selection: ModelSelection::default(),
        model_catalog: Vec::new(),
        model_configured_providers: HashSet::new(),
        model_recent_models: Vec::new(),
        default_thinking_level: None,
        no_session: false,
        session: SessionSelection::New,
        initial_message: None,
        show_images: true,
        fullscreen_mouse: true,
        theme: "prime".to_string(),
        code_block_indent: "  ".to_string(),
        tree_filter_mode: String::new(),
        branch_summary_skip_prompt: false,
        version: "0.10.0".to_string(),
        onboarding: None,
        telemetry_disabled: None,
        client_auth: None,
        traces: None,
        provider_auth: None,
        update_commands: None,
        telemetry: None,
        keybindings: KeybindingsManager::new(),
        session_rlm_depth: None,
        prompt_stash: std::sync::Arc::default(),
        session_has_children: false,
        restore_dock_focus: false,
        client_settings: None,
    }
}

/// Regression guard: `run_interactive` boxes `run_interactive_surface` off the
/// caller's stack frame so Windows entry points stay well under 16 KiB per poll frame.
#[test]
fn run_interactive_future_stays_compact_on_caller_stack() {
    let future = run_interactive(
        default_interactive_options(),
        UiMode::Headless(HeadlessPlan {
            steps: Vec::new(),
            width: 100,
            height: 30,
        }),
    );
    let size = std::mem::size_of_val(&future);
    assert!(
        size < 16 * 1024,
        "run_interactive future size ({size} bytes) must stay boxed below 16 KiB"
    );
    drop(future);
}

/// Reproduces the Windows 1 MiB stack constraint while constructing `AgentView`,
/// mounting a 250-model `/model` picker, rendering full frames, filtering, adjusting
/// effort, and closing.
#[test]
fn model_picker_and_full_frame_render_succeed_inside_1mib_stack_thread() {
    let handle = std::thread::Builder::new()
        .name("resec-1mib-stack-check".to_string())
        .stack_size(1024 * 1024)
        .spawn(|| {
            let mut models = Vec::with_capacity(250);
            for idx in 0..250 {
                let provider = if idx % 3 == 0 {
                    "prime-inference"
                } else if idx % 3 == 1 {
                    "anthropic"
                } else {
                    "openai"
                };
                models.push(make_model(
                    provider,
                    &format!("model-family/version-{idx:03}"),
                    &format!("Model Name {idx:03}"),
                    idx % 2 == 0,
                    &["text"],
                ));
            }
            let mut configured = HashSet::new();
            configured.insert("prime-inference".to_string());
            let kb = KeybindingsManager::new();
            let theme = Theme::builtin("prime", ColorMode::TrueColor);
            let mut view = AgentView::new(theme);
            view.set_terminal_rows(40);
            view.chrome.version = "0.10.0".to_string();
            view.chrome.model_id = Some("model-family/version-000".to_string());
            view.chrome.model_provider = Some("prime-inference".to_string());

            let mut picker = ModelPicker::new(ModelPickerOptions {
                models,
                current: Some(CurrentModel {
                    provider: "prime-inference".to_string(),
                    model_id: "model-family/version-000".to_string(),
                }),
                configured_providers: configured,
                recent_models: Vec::new(),
                scoped_models: Vec::new(),
                thinking_level: Some(ModelThinkingLevel::Medium),
                viewport_rows: 36,
            });
            view.model_picker = Some(picker);
            let frame = view.render_frame(120, 40);
            assert_eq!(frame.len(), 40);

            picker = view.model_picker.take().expect("picker mounted");
            assert_eq!(picker.handle_key("down", &kb), ModelPickerAction::None);
            assert_eq!(picker.handle_key("right", &kb), ModelPickerAction::None);
            for key in ["2", "4", "6"] {
                assert_eq!(picker.handle_key(key, &kb), ModelPickerAction::None);
            }
            let rendered = picker.render(&view.theme, 120, &kb);
            assert_eq!(picker.query(), "246");
            assert!(picker_text(&rendered).contains("Model Name 246"));
            assert_eq!(picker.handle_key("escape", &kb), ModelPickerAction::Cancel);
        })
        .expect("spawn 1 MiB stack thread");
    handle
        .join()
        .expect("1 MiB stack check did not overflow or panic");
}

#[test]
fn model_picker_empty_catalog_renders_without_panic() {
    let kb = KeybindingsManager::new();
    let theme = Theme::builtin("prime", ColorMode::TrueColor);
    let mut picker = ModelPicker::new(ModelPickerOptions {
        models: Vec::new(),
        viewport_rows: 24,
        ..Default::default()
    });
    let lines = picker.render(&theme, 80, &kb);
    let rendered = picker_text(&lines);
    assert!(rendered.contains("No matching models"), "got: {rendered}");
    assert_eq!(picker.handle_key("enter", &kb), ModelPickerAction::None);
    assert_eq!(picker.handle_key("escape", &kb), ModelPickerAction::Cancel);
}

#[test]
fn model_picker_single_model_renders_name_and_provider() {
    let kb = KeybindingsManager::new();
    let theme = Theme::builtin("prime", ColorMode::TrueColor);
    let mut configured = HashSet::new();
    configured.insert("openai".to_string());
    let mut picker = ModelPicker::new(ModelPickerOptions {
        models: vec![make_model("openai", "gpt-5", "GPT 5", true, &["text"])],
        configured_providers: configured,
        viewport_rows: 24,
        ..Default::default()
    });
    let rendered = picker_text(&picker.render(&theme, 90, &kb));
    assert!(rendered.contains("GPT 5"), "got: {rendered}");
    assert!(rendered.contains("openai"), "got: {rendered}");
}

#[test]
fn model_picker_long_model_id_truncates_inside_viewport_width() {
    let kb = KeybindingsManager::new();
    let theme = Theme::builtin("prime", ColorMode::TrueColor);
    let long_id = format!("org/{}", "very-long-segment-".repeat(12));
    let long_name = format!("Very Long Custom Model {}", "X".repeat(200));
    let mut configured = HashSet::new();
    configured.insert("custom-provider".to_string());
    let width = 76usize;
    let mut picker = ModelPicker::new(ModelPickerOptions {
        models: vec![make_model(
            "custom-provider",
            &long_id,
            &long_name,
            true,
            &["text"],
        )],
        current: Some(CurrentModel {
            provider: "custom-provider".to_string(),
            model_id: long_id,
        }),
        configured_providers: configured,
        thinking_level: Some(ModelThinkingLevel::Medium),
        viewport_rows: 24,
        ..Default::default()
    });
    let lines = picker.render(&theme, width, &kb);
    for (row_idx, line) in lines.iter().enumerate() {
        let w = spans_width(line);
        assert!(
            w <= width,
            "row {row_idx} width {w} exceeds viewport width {width}"
        );
    }
}

#[test]
fn model_picker_custom_model_big_pickle_search_apply_and_esc_preserve_draft() {
    let kb = KeybindingsManager::new();
    let theme = Theme::builtin("prime", ColorMode::TrueColor);
    let mut view = AgentView::new(theme);
    view.set_terminal_rows(30);
    view.editor.set_text("unfinished prompt draft");

    let mut configured = HashSet::new();
    configured.insert("local".to_string());
    let mut picker = ModelPicker::new(ModelPickerOptions {
        models: vec![
            make_model("local", "big-pickle", "big-pickle", true, &["text"]),
            make_model(
                "local",
                "claude-sonnet-4-5",
                "Claude Sonnet 4.5",
                true,
                &["text"],
            ),
        ],
        current: Some(CurrentModel {
            provider: "local".to_string(),
            model_id: "big-pickle".to_string(),
        }),
        configured_providers: configured,
        thinking_level: Some(ModelThinkingLevel::Medium),
        viewport_rows: 26,
        ..Default::default()
    });

    let initial = picker_text(&picker.render(&view.theme, 100, &kb));
    assert!(initial.contains("big-pickle"), "got: {initial}");
    assert!(initial.contains("current"), "got: {initial}");
    assert!(initial.contains("medium"), "got: {initial}");

    // Filter down to Claude Sonnet 4.5, adjust effort right, and apply via Enter.
    for ch in ["c", "l", "a", "u", "d", "e"] {
        assert_eq!(picker.handle_key(ch, &kb), ModelPickerAction::None);
    }
    let filtered = picker_text(&picker.render(&view.theme, 100, &kb));
    assert!(filtered.contains("Claude Sonnet 4.5"), "got: {filtered}");
    assert!(!filtered.contains("big-pickle"), "got: {filtered}");

    assert_eq!(picker.handle_key("down", &kb), ModelPickerAction::None);
    assert_eq!(picker.handle_key("right", &kb), ModelPickerAction::None);
    match picker.handle_key("enter", &kb) {
        ModelPickerAction::Apply(applied) => {
            assert_eq!(applied.provider, "local");
            assert_eq!(applied.model_id, "claude-sonnet-4-5");
            assert_eq!(applied.effort.as_deref(), Some("high"));
        }
        other => panic!("expected Apply, got {other:?}"),
    }

    // Cancelling with Esc preserves any draft still in AgentView.editor.
    view.model_picker = Some(picker);
    let action = view
        .model_picker
        .as_mut()
        .map(|p| p.handle_key("escape", &kb));
    assert_eq!(action, Some(ModelPickerAction::Cancel));
    view.model_picker = None;
    assert_eq!(view.editor.get_text(), "unfinished prompt draft");
}

#[test]
fn splash_renders_resec_monogram_without_legacy_butterfly() {
    let theme = Theme::builtin("prime", ColorMode::TrueColor);
    let state = ChromeState {
        version: "0.10.0".to_string(),
        cwd: "/workspace/resec".to_string(),
        model_id: Some("big-pickle".to_string()),
        ..Default::default()
    };
    let lines = render_splash(&state, &theme, 120);
    let rendered = picker_text(&lines);
    assert!(rendered.contains("resec ai v0.10.0"), "got: {rendered}");
    assert!(rendered.contains("model big-pickle"), "got: {rendered}");
    assert!(
        !rendered.contains("\u{2597}\u{2584}\u{2584}\u{2588}\u{2580}"),
        "old butterfly logo sequence must not appear"
    );
    let teal = Color::Rgb(
        RESEC_BRAND_TEAL_RGB.0,
        RESEC_BRAND_TEAL_RGB.1,
        RESEC_BRAND_TEAL_RGB.2,
    );
    assert!(
        lines
            .iter()
            .flat_map(|line| line.iter())
            .any(|span| span.style.fg == Some(teal)),
        "ReSec geometric R monogram must include teal accent spans"
    );
}
