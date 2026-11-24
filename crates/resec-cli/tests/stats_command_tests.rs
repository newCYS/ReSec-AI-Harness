use std::fs;
use std::path::Path;

use resec_core::stats::StatsReport;
use resec_types::ai::{
    AssistantContentBlock, AssistantMessage, StopReason, TextContent, ToolCall, Usage, UsageCost,
    UserContent, UserMessage,
};
use resec_types::session::{AgentMessage, EntryBase, FileEntry, SessionHeader};
use resec_types::JsonMap;

fn seed_session(
    sessions_dir: &Path,
    filename: &str,
    cwd: &str,
    model: &str,
    tool: &str,
    ts_ms: u64,
    cost: f64,
) {
    let session_id = Path::new(filename)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(filename)
        .to_string();
    let entries = [
        FileEntry::Header {
            header: SessionHeader {
                version: Some(3),
                id: session_id,
                timestamp: "2026-03-01T12:00:00.000Z".to_string(),
                cwd: cwd.to_string(),
                parent_session: None,
                rlm_depth: None,
                git: None,
                rest: JsonMap::new(),
            },
        },
        FileEntry::Message {
            message: AgentMessage::User(UserMessage {
                content: UserContent::Text(format!("task for {cwd}")),
                timestamp: ts_ms - 500,
                rest: JsonMap::new(),
            }),
            base: EntryBase {
                id: Some("u1".to_string()),
                parent_id: None,
                timestamp: Some("2026-03-01T12:00:00.000Z".to_string()),
                rest: JsonMap::new(),
            },
        },
        FileEntry::Message {
            message: AgentMessage::Assistant(AssistantMessage {
                content: vec![
                    AssistantContentBlock::Text(TextContent {
                        text: "ok".to_string(),
                        text_signature: None,
                        rest: JsonMap::new(),
                    }),
                    AssistantContentBlock::ToolCall(ToolCall {
                        id: "tc1".to_string(),
                        name: tool.to_string(),
                        arguments: JsonMap::new(),
                        thought_signature: None,
                        rest: JsonMap::new(),
                    }),
                ],
                api: "test".to_string(),
                provider: "anthropic".to_string(),
                model: model.to_string(),
                response_model: None,
                response_id: None,
                diagnostics: None,
                usage: Usage {
                    input: 400,
                    output: 100,
                    cache_read: 200,
                    cache_write: 0,
                    total_tokens: 700,
                    cost: UsageCost {
                        total: cost.into(),
                        ..UsageCost::default()
                    },
                },
                stop_reason: StopReason::Stop,
                stop_reason_raw: None,
                error_message: None,
                timestamp: ts_ms,
                rest: JsonMap::new(),
            }),
            base: EntryBase {
                id: Some("a1".to_string()),
                parent_id: Some("u1".to_string()),
                timestamp: Some("2026-03-01T12:00:01.000Z".to_string()),
                rest: JsonMap::new(),
            },
        },
    ];
    let body = entries
        .iter()
        .map(|entry| serde_json::to_string(entry).expect("serialize entry"))
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    fs::write(sessions_dir.join(filename), body).expect("write session jsonl");
}

#[test]
fn stats_command_routes_help_json_filters_and_errors() {
    let help_code = resec_cli::main_with_runtime(
        &["stats".to_string(), "--help".to_string()],
        &resec_cli::PrintRuntime,
    );
    assert_eq!(help_code, 0);

    let bad_flag_code = resec_cli::main_with_runtime(
        &["stats".to_string(), "--bogus-flag".to_string()],
        &resec_cli::PrintRuntime,
    );
    assert_eq!(bad_flag_code, 1);

    let dir = tempfile::tempdir().expect("tempdir");
    let sessions_dir = dir.path().join("sessions");
    fs::create_dir_all(&sessions_dir).expect("mkdir sessions");
    let day_old = 1_772_000_000_000_u64;
    let day_now = day_old + 5 * 86_400_000;
    seed_session(
        &sessions_dir,
        "old.jsonl",
        "/repo/one",
        "claude-sonnet-4",
        "read",
        day_old,
        0.30,
    );
    seed_session(
        &sessions_dir,
        "new.jsonl",
        "/repo/two",
        "claude-opus-4",
        "bash",
        day_now,
        0.70,
    );

    let sdir = sessions_dir.to_string_lossy().into_owned();
    let ok_code = resec_cli::main_with_runtime(
        &[
            "stats".to_string(),
            "--session-dir".to_string(),
            sdir.clone(),
            "--models".to_string(),
            "1".to_string(),
            "--tools".to_string(),
            "1".to_string(),
            "--json".to_string(),
        ],
        &resec_cli::PrintRuntime,
    );
    assert_eq!(ok_code, 0);

    let json_recent = resec_cli::stats_command::render_stats_command(
        &[
            "--session-dir".to_string(),
            sdir.clone(),
            "--days".to_string(),
            "1".to_string(),
            "--json".to_string(),
        ],
        day_now + 10_000,
    )
    .expect("recent days query");
    let recent: StatsReport = serde_json::from_str(&json_recent).expect("decode json");
    assert_eq!(recent.sessions, 1);
    assert!((recent.total_cost_usd - 0.70).abs() < 1e-9);

    let json_project = resec_cli::stats_command::render_stats_command(
        &[
            "--session-dir".to_string(),
            sdir,
            "--project".to_string(),
            "one".to_string(),
            "--models".to_string(),
            "1".to_string(),
            "--tools".to_string(),
            "1".to_string(),
            "--json".to_string(),
        ],
        day_now + 10_000,
    )
    .expect("project filtered query");
    let proj: StatsReport = serde_json::from_str(&json_project).expect("decode project json");
    assert_eq!(proj.sessions, 1);
    assert_eq!(proj.by_model[0].model.as_deref(), Some("claude-sonnet-4"));
    assert_eq!(proj.by_tool[0].tool_name, "read");
}
