use std::fs;
use std::path::Path;

use resec_store::jsonl::{FsyncPolicy, JsonlSession, NewSessionParams};
use resec_types::ai::{
    AssistantContentBlock, AssistantMessage, StopReason, TextContent, ToolCall, Usage, UsageCost,
    UserContent, UserMessage,
};
use resec_types::session::AgentMessage;
use resec_types::JsonMap;
use tempfile::TempDir;

use super::{
    collect_stats, collect_stats_from_index, default_index_path, default_sessions_dir,
    format_stats_json, format_stats_text, BreakdownLimit, StatsError, StatsFormatOptions,
    StatsQuery, StatsReport, StatsSource, StatsSyncMode, MILLIS_PER_DAY,
};

fn usage_with_cache(input: u64, output: u64, cache_read: u64, cost: f64) -> Usage {
    Usage {
        input,
        output,
        cache_read,
        cache_write: 10,
        total_tokens: input + output + cache_read + 10,
        cost: UsageCost {
            total: cost.into(),
            ..UsageCost::default()
        },
    }
}

struct SessionSeed<'a> {
    header_ts: &'a str,
    msg_ts: u64,
    provider: &'a str,
    model: &'a str,
    tools: &'a [&'a str],
    usage: Usage,
}

fn write_session(dir: &Path, filename: &str, cwd: &str, seed: &SessionSeed<'_>) {
    let mut session = JsonlSession::create(
        dir.join(filename),
        NewSessionParams {
            cwd: cwd.to_string(),
            timestamp: Some(seed.header_ts.to_string()),
            ..NewSessionParams::default()
        },
        FsyncPolicy::Never,
    )
    .expect("create session");

    session
        .append_message(AgentMessage::User(UserMessage {
            content: UserContent::Text(format!("prompt for {filename}")),
            timestamp: seed.msg_ts.saturating_sub(1_000),
            rest: JsonMap::new(),
        }))
        .expect("append user");

    let mut content = vec![AssistantContentBlock::Text(TextContent {
        text: "done".to_string(),
        text_signature: None,
        rest: JsonMap::new(),
    })];
    for (idx, tool_name) in seed.tools.iter().enumerate() {
        content.push(AssistantContentBlock::ToolCall(ToolCall {
            id: format!("tc-{idx}"),
            name: (*tool_name).to_string(),
            arguments: JsonMap::new(),
            thought_signature: None,
            rest: JsonMap::new(),
        }));
    }

    session
        .append_message(AgentMessage::Assistant(AssistantMessage {
            content,
            api: "test-api".to_string(),
            provider: seed.provider.to_string(),
            model: seed.model.to_string(),
            response_model: None,
            response_id: None,
            diagnostics: None,
            usage: seed.usage,
            stop_reason: StopReason::Stop,
            stop_reason_raw: None,
            error_message: None,
            timestamp: seed.msg_ts,
            rest: JsonMap::new(),
        }))
        .expect("append assistant");
}

#[test]
fn collect_stats_syncs_rebuilds_and_computes_exact_aggregates() {
    let tmp = TempDir::new().expect("tempdir");
    let sessions_dir = tmp.path().join("sessions");
    fs::create_dir_all(&sessions_dir).expect("mkdir sessions");
    let db_path = tmp.path().join("sessions-index.db");

    // 2026-01-10T12:00:00Z = day 20463, 2026-01-12T12:00:00Z = day 20465
    let day10_ms = 1_768_046_400_000_u64;
    let day12_ms = day10_ms + 2 * MILLIS_PER_DAY;

    write_session(
        &sessions_dir,
        "s1.jsonl",
        "/work/alpha",
        &SessionSeed {
            header_ts: "2026-01-10T12:00:00.000Z",
            msg_ts: day10_ms,
            provider: "anthropic",
            model: "claude-sonnet-4",
            tools: &["read", "grep"],
            usage: usage_with_cache(100, 50, 300, 0.40),
        },
    );
    write_session(
        &sessions_dir,
        "s2.jsonl",
        "/work/alpha",
        &SessionSeed {
            header_ts: "2026-01-12T08:00:00.000Z",
            msg_ts: day12_ms,
            provider: "openai",
            model: "gpt-5",
            tools: &["read"],
            usage: usage_with_cache(200, 100, 0, 0.10),
        },
    );
    write_session(
        &sessions_dir,
        "s3.jsonl",
        "/work/beta",
        &SessionSeed {
            header_ts: "2026-01-12T12:00:00.000Z",
            msg_ts: day12_ms + 10_000,
            provider: "anthropic",
            model: "claude-sonnet-4",
            tools: &["bash", "read"],
            usage: usage_with_cache(100, 50, 100, 0.20),
        },
    );
    fs::write(sessions_dir.join("corrupt.jsonl"), "{broken\n").expect("write corrupt");

    let inc_source = StatsSource {
        sessions_dir: sessions_dir.clone(),
        index_path: Some(db_path.clone()),
        sync_mode: StatsSyncMode::Incremental,
    };
    let report = collect_stats(&inc_source, &StatsQuery::default(), day12_ms + 60_000)
        .expect("collect incremental");

    assert_eq!(report.sessions, 3);
    assert_eq!(report.user_messages, 3);
    assert_eq!(report.assistant_messages, 3);
    assert_eq!(report.messages, 6);
    assert_eq!(report.tool_calls, 5);
    assert_eq!(report.active_days, 2);
    assert_eq!(report.sync.expect("sync summary").skipped_corrupt, 1);

    // Costs: [0.10, 0.20, 0.40] => total 0.70, mean 0.70/3, median 0.20, per-day 0.35
    assert!((report.total_cost_usd - 0.70).abs() < 1e-9);
    assert!((report.avg_cost_per_session_usd - (0.70 / 3.0)).abs() < 1e-9);
    assert!((report.median_session_cost_usd - 0.20).abs() < 1e-9);
    assert!((report.avg_cost_per_day_usd - 0.35).abs() < 1e-9);

    // Cache hit ratio = 400 / (400 + 400) = 0.5
    assert!((report.cache_hit_ratio - 0.5).abs() < 1e-9);

    assert_eq!(report.by_model.len(), 2);
    assert_eq!(report.by_model[0].model.as_deref(), Some("claude-sonnet-4"));
    assert_eq!(report.by_tool[0].tool_name, "read");
    assert_eq!(report.by_tool[0].calls, 3);
    assert!((report.by_tool[0].share_pct - 60.0).abs() < 1e-9);
    assert_eq!(report.by_project.len(), 2);
    assert_eq!(report.by_project[0].project_name, "alpha");

    // ReadOnly returns identical metrics without touching sessions_dir.
    let ro_source = StatsSource {
        sessions_dir: tmp.path().join("missing-not-scanned"),
        index_path: Some(db_path.clone()),
        sync_mode: StatsSyncMode::ReadOnly,
    };
    let ro_report =
        collect_stats(&ro_source, &StatsQuery::default(), day12_ms + 60_000).expect("read only");
    assert!(ro_report.sync.is_none());
    assert_eq!(ro_report.sessions, report.sessions);
    assert_eq!(ro_report.by_tool, report.by_tool);

    // Delete SQLite files and rebuild: numbers remain identical.
    for ext in ["", "-wal", "-shm"] {
        let p = tmp.path().join(format!("sessions-index.db{ext}"));
        if p.exists() {
            fs::remove_file(p).expect("remove db");
        }
    }
    let rebuild_source = StatsSource {
        sessions_dir,
        index_path: Some(db_path),
        sync_mode: StatsSyncMode::Rebuild,
    };
    let rebuilt =
        collect_stats(&rebuild_source, &StatsQuery::default(), day12_ms + 60_000).expect("rebuild");
    assert_eq!(rebuilt.sessions, report.sessions);
    assert_eq!(rebuilt.total_tokens, report.total_tokens);
    assert_eq!(rebuilt.by_tool, report.by_tool);
    assert!((rebuilt.total_cost_usd - report.total_cost_usd).abs() < 1e-9);
}

#[test]
fn filters_days_date_range_and_unmatched_project_safely() {
    let tmp = TempDir::new().expect("tempdir");
    let sessions_dir = tmp.path().join("sessions");
    fs::create_dir_all(&sessions_dir).expect("mkdir sessions");

    let day10_ms = 1_768_046_400_000_u64;
    let day12_ms = day10_ms + 2 * MILLIS_PER_DAY;
    write_session(
        &sessions_dir,
        "old.jsonl",
        "/work/alpha",
        &SessionSeed {
            header_ts: "2026-01-10T12:00:00.000Z",
            msg_ts: day10_ms,
            provider: "anthropic",
            model: "claude-sonnet-4",
            tools: &["read"],
            usage: usage_with_cache(100, 50, 0, 0.50),
        },
    );
    write_session(
        &sessions_dir,
        "today.jsonl",
        "/work/beta",
        &SessionSeed {
            header_ts: "2026-01-12T12:00:00.000Z",
            msg_ts: day12_ms,
            provider: "openai",
            model: "gpt-5",
            tools: &["bash"],
            usage: usage_with_cache(50, 25, 0, 0.25),
        },
    );

    let source = StatsSource {
        sessions_dir,
        index_path: None,
        sync_mode: StatsSyncMode::Incremental,
    };

    // `--days 0` => today since UTC midnight (excludes day 10).
    let today = collect_stats(
        &source,
        &StatsQuery {
            days: Some(0),
            ..StatsQuery::default()
        },
        day12_ms + 3_600_000,
    )
    .expect("today query");
    assert_eq!(today.sessions, 1);
    assert!((today.total_cost_usd - 0.25).abs() < 1e-9);

    // Unmatched project must return zeros cleanly, never fall back to global totals.
    let missing_proj = collect_stats(
        &source,
        &StatsQuery {
            project: Some("does-not-exist".to_string()),
            ..StatsQuery::default()
        },
        day12_ms + 3_600_000,
    )
    .expect("missing project returns empty");
    assert_eq!(missing_proj.sessions, 0);
    assert_eq!(missing_proj.total_tokens, 0);
    assert!((missing_proj.total_cost_usd - 0.0).abs() < 1e-12);
    assert_eq!(missing_proj.filter.resolved_project_id, None);

    // Project matched by path.
    let alpha = collect_stats(
        &source,
        &StatsQuery {
            project: Some("/work/alpha".to_string()),
            ..StatsQuery::default()
        },
        day12_ms + 3_600_000,
    )
    .expect("alpha project");
    assert_eq!(alpha.sessions, 1);
    assert!((alpha.total_cost_usd - 0.50).abs() < 1e-9);
    assert!(alpha.filter.resolved_project_id.is_some());

    // Invalid bounds error cleanly.
    let index = resec_store::index::SessionIndex::in_memory().expect("mem index");
    let range_err = collect_stats_from_index(
        &index,
        &StatsQuery {
            since_ms: Some(500),
            until_ms: Some(100),
            ..StatsQuery::default()
        },
        1_000,
        None,
    )
    .expect_err("since > until must error");
    assert!(matches!(range_err, StatsError::InvalidDateRange { .. }));
}

#[test]
fn text_and_json_formatters_handle_empty_and_truncated_tables() {
    let empty_report = StatsReport::default();
    let empty_text = format_stats_text(&empty_report, &StatsFormatOptions::default());
    assert!(empty_text.contains("No matching sessions found."));
    assert!((empty_report.cache_hit_ratio - 0.0).abs() < 1e-12);

    let tmp = TempDir::new().expect("tempdir");
    let sessions_dir = tmp.path().join("sessions");
    fs::create_dir_all(&sessions_dir).expect("mkdir sessions");
    let ts = 1_768_046_400_000_u64;
    write_session(
        &sessions_dir,
        "a.jsonl",
        "/work/alpha",
        &SessionSeed {
            header_ts: "2026-01-10T12:00:00.000Z",
            msg_ts: ts,
            provider: "anthropic",
            model: "claude-sonnet-4",
            tools: &["read", "edit"],
            usage: usage_with_cache(1_200, 800, 800, 0.12),
        },
    );
    write_session(
        &sessions_dir,
        "b.jsonl",
        "/work/beta",
        &SessionSeed {
            header_ts: "2026-01-10T13:00:00.000Z",
            msg_ts: ts + 3_600_000,
            provider: "openai",
            model: "gpt-5",
            tools: &["bash"],
            usage: usage_with_cache(400, 200, 0, 0.04),
        },
    );

    let report = collect_stats(
        &StatsSource {
            sessions_dir,
            index_path: None,
            sync_mode: StatsSyncMode::Incremental,
        },
        &StatsQuery::default(),
        ts + 7_200_000,
    )
    .expect("collect stats");

    let opts = StatsFormatOptions {
        models: BreakdownLimit::Top(1),
        tools: BreakdownLimit::Top(1),
        projects: BreakdownLimit::All,
    };
    let text = format_stats_text(&report, &opts);
    assert!(text.contains("Session Usage Statistics"));
    assert!(text.contains("anthropic/claude-sonnet-4"));
    assert!(text.contains("... and 1 more model(s)"));
    assert!(text.contains("... and 2 more tool(s)"));
    assert!(text.contains("Projects"));

    let json = format_stats_json(&report, &opts).expect("format json");
    let decoded: StatsReport = serde_json::from_str(&json).expect("roundtrip json");
    assert_eq!(decoded.sessions, 2);
    assert_eq!(decoded.by_model.len(), 1);
    assert_eq!(decoded.by_tool.len(), 1);
    assert_eq!(decoded.by_project.len(), 2);

    assert_eq!(
        default_sessions_dir(Path::new("/a"), Some(Path::new("/custom"))),
        Path::new("/custom")
    );
    assert_eq!(
        default_sessions_dir(Path::new("/a"), None),
        Path::new("/a").join("sessions")
    );
    assert_eq!(
        default_index_path(Path::new("/a")),
        Path::new("/a").join("sessions-index.db")
    );
}
