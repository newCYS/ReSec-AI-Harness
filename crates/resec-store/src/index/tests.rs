use std::fs;
use std::path::{Path, PathBuf};

use resec_types::ai::{
    AssistantContentBlock, AssistantMessage, StopReason, TextContent, ToolCall, ToolResultMessage,
    Usage, UsageCost, UserContent, UserContentBlock, UserMessage,
};
use resec_types::session::{
    AgentMessage, ChildUsageAttributionEntry, CompactionEntry, SessionStateStatus,
};
use resec_types::JsonMap;
use rusqlite::Connection;

use super::*;
use crate::jsonl::{FsyncPolicy, JsonlSession, NewSessionParams};

fn usage(total: u64, cost: f64) -> Usage {
    Usage {
        input: total / 2,
        output: total - total / 2,
        cache_read: 0,
        cache_write: 0,
        total_tokens: total,
        cost: UsageCost {
            total: cost.into(),
            ..UsageCost::default()
        },
    }
}

fn user(text: &str, ts: u64) -> AgentMessage {
    AgentMessage::User(UserMessage {
        content: UserContent::Text(text.to_string()),
        timestamp: ts,
        rest: JsonMap::new(),
    })
}

fn assistant(provider: &str, model: &str, text: &str, u: Usage, ts: u64) -> AssistantMessage {
    AssistantMessage {
        content: vec![AssistantContentBlock::Text(TextContent {
            text: text.to_string(),
            text_signature: None,
            rest: JsonMap::new(),
        })],
        api: "test-api".to_string(),
        provider: provider.to_string(),
        model: model.to_string(),
        response_model: None,
        response_id: None,
        diagnostics: None,
        usage: u,
        stop_reason: StopReason::Stop,
        stop_reason_raw: None,
        error_message: None,
        timestamp: ts,
        rest: JsonMap::new(),
    }
}

fn new_session(dir: &Path, name: &str, cwd: &str, parent: Option<String>) -> JsonlSession {
    JsonlSession::create(
        dir.join(format!("{name}.jsonl")),
        NewSessionParams {
            cwd: cwd.to_string(),
            parent_session: parent,
            timestamp: Some("2026-01-01T00:00:00.000Z".to_string()),
            ..NewSessionParams::default()
        },
        FsyncPolicy::Never,
    )
    .unwrap()
}

struct Fixture {
    a: String,
    b: String,
    c: String,
    d: String,
}

fn build_session_a(dir: &Path) -> String {
    let mut s = new_session(dir, "a", "/work/alpha", None);
    s.append_session_info(Some("Alpha Recon".to_string()))
        .unwrap();
    s.append_message(user("investigate the ssrf endpoint", 900_000))
        .unwrap();
    let mut a = assistant(
        "anthropic",
        "claude-sonnet-4",
        "checking with read",
        usage(100, 0.01),
        1_000_000,
    );
    a.content.push(AssistantContentBlock::ToolCall(ToolCall {
        id: "tc1".to_string(),
        name: "read".to_string(),
        arguments: JsonMap::new(),
        thought_signature: None,
        rest: JsonMap::new(),
    }));
    let a_id = s.append_message(AgentMessage::Assistant(a)).unwrap();
    s.append_message(AgentMessage::ToolResult(ToolResultMessage {
        tool_call_id: "tc1".to_string(),
        tool_name: "read".to_string(),
        content: vec![UserContentBlock::Text(TextContent {
            text: "file contents mention std::io and foo-bar helpers".to_string(),
            text_signature: None,
            rest: JsonMap::new(),
        })],
        details: None,
        is_error: false,
        timestamp: 1_000_100,
        rest: JsonMap::new(),
    }))
    .unwrap();
    s.append_child_usage(ChildUsageAttributionEntry {
        target_id: a_id,
        child_usage: usage(200, 0.02),
        aggregate_usage: usage(300, 0.03),
        origin: None,
    })
    .unwrap();
    s.header().id.clone()
}

fn build_fixture(dir: &Path) -> Fixture {
    let a = build_session_a(dir);

    let mut b = new_session(dir, "b", "/work/alpha", Some(a.clone()));
    b.append_message(user("follow up", 1_900_000)).unwrap();
    b.append_message(AgentMessage::Assistant(assistant(
        "openai",
        "gpt-5",
        "deeper dive",
        usage(200, 0.02),
        2_000_000,
    )))
    .unwrap();
    b.append_compaction(CompactionEntry {
        summary: "condensed earlier context".to_string(),
        first_kept_entry_id: String::new(),
        tokens_before: 500,
        usage: Some(usage(50, 0.005)),
        ..CompactionEntry::default()
    })
    .unwrap();
    b.append_session_state(SessionStateStatus::Archived)
        .unwrap();

    let mut c = new_session(dir, "c", "/work/beta", None);
    c.append_message(user("beta task", 2_900_000)).unwrap();
    c.append_message(AgentMessage::Assistant(assistant(
        "google",
        "gemini-2.5-pro",
        "beta reply",
        usage(10, 0.001),
        3_000_000,
    )))
    .unwrap();

    let mut d = new_session(dir, "d", "/work/beta", None);
    d.append_session_info(Some("Kerberos Delegation Notes".to_string()))
        .unwrap();

    Fixture {
        a,
        b: b.header().id.clone(),
        c: c.header().id.clone(),
        d: d.header().id.clone(),
    }
}

fn approx(a: f64, b: f64) -> bool {
    (a - b).abs() < 1e-9
}

fn search(idx: &SessionIndex, text: &str) -> Vec<SearchHit> {
    idx.search(&SearchQuery {
        text: text.to_string(),
        ..SearchQuery::default()
    })
    .unwrap()
}

#[test]
fn wal_migrations_and_future_version_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("nested").join("index.db");
    {
        let idx = SessionIndex::open(&db).unwrap();
        assert_eq!(idx.journal_mode().unwrap(), "wal");
        assert_eq!(idx.schema_version().unwrap(), CURRENT_SCHEMA_VERSION);
    }
    {
        let idx = SessionIndex::open(&db).unwrap();
        assert_eq!(idx.schema_version().unwrap(), 1);
    }
    {
        let conn = Connection::open(&db).unwrap();
        conn.execute(
            "INSERT INTO schema_migrations (version, name, applied_at_ms) VALUES (99, 'future', 0)",
            [],
        )
        .unwrap();
    }
    let err = SessionIndex::open(&db).unwrap_err();
    assert!(matches!(
        err,
        IndexError::UnsupportedSchemaVersion {
            found: 99,
            supported: 1
        }
    ));
    assert_eq!(
        SessionIndex::in_memory().unwrap().schema_version().unwrap(),
        1
    );
}

#[test]
fn upsert_session_and_project_queries() {
    let dir = tempfile::tempdir().unwrap();
    let fx = build_fixture(dir.path());
    let mut idx = SessionIndex::in_memory().unwrap();
    let stats = idx.sync_dir(dir.path()).unwrap();
    assert_eq!(stats.added, 4);

    let a = idx.get_session(&fx.a).unwrap().unwrap();
    assert_eq!(a.title.as_deref(), Some("Alpha Recon"));
    assert_eq!(a.message_count, 3);
    assert_eq!(a.user_message_count, 1);
    assert_eq!(a.assistant_message_count, 1);
    assert_eq!(a.tool_call_count, 1);
    // Child usage aggregate replaces the assistant usage; never added on top.
    assert_eq!(a.total_tokens, 300);
    assert!(approx(a.total_cost_usd, 0.03));
    assert_eq!(a.last_provider.as_deref(), Some("anthropic"));

    let b = idx.get_session(&fx.b).unwrap().unwrap();
    assert_eq!(b.status, SessionStateStatus::Archived);
    assert_eq!(b.parent_session_id.as_deref(), Some(fx.a.as_str()));
    assert_eq!(b.total_tokens, 250);
    let d = idx.get_session(&fx.d).unwrap().unwrap();
    assert_eq!(d.message_count, 0);

    assert_eq!(
        idx.list_sessions(&SessionListFilter::default())
            .unwrap()
            .len(),
        4
    );
    let filtered = |f: SessionListFilter| idx.list_sessions(&f).unwrap();
    let archived = filtered(SessionListFilter {
        status: Some(SessionStateStatus::Archived),
        ..SessionListFilter::default()
    });
    assert_eq!(archived.len(), 1);
    assert_eq!(archived[0].id, fx.b);
    let children = filtered(SessionListFilter {
        parent_session_id: Some(fx.a),
        ..SessionListFilter::default()
    });
    assert_eq!(children.len(), 1);
    let paged = filtered(SessionListFilter {
        limit: Some(1),
        offset: 1,
        ..SessionListFilter::default()
    });
    assert_eq!(paged.len(), 1);
    let alpha = filtered(SessionListFilter {
        project_id: Some(a.project_id),
        ..SessionListFilter::default()
    });
    assert_eq!(alpha.len(), 2);

    let projects = idx.list_projects().unwrap();
    assert_eq!(projects.len(), 2);
    let alpha_p = projects.iter().find(|p| p.name == "alpha").unwrap();
    assert_eq!(alpha_p.session_count, 2);
    assert_eq!(alpha_p.total_tokens, 550);
    let beta_p = projects.iter().find(|p| p.name == "beta").unwrap();
    assert_eq!(beta_p.session_count, 2);
    assert_eq!(beta_p.total_tokens, 10);
    let _ = fx.c;
}

#[test]
fn usage_summary_by_project_time_range_and_model() {
    let dir = tempfile::tempdir().unwrap();
    let fx = build_fixture(dir.path());
    let mut idx = SessionIndex::in_memory().unwrap();
    idx.sync_dir(dir.path()).unwrap();

    let all = idx.usage_summary(&UsageFilter::default()).unwrap();
    assert_eq!(all.total_tokens, 560);
    assert!(approx(all.total_cost_usd, 0.056));
    assert_eq!(all.session_count, 3);
    assert_eq!(all.tool_call_count, 1);
    assert_eq!(all.by_model.len(), 3);
    assert_eq!(all.by_model[0].provider.as_deref(), Some("anthropic"));
    assert_eq!(all.by_model[0].total_tokens, 300);
    assert_eq!(all.by_model[1].model.as_deref(), Some("gpt-5"));
    assert_eq!(all.by_model[1].total_tokens, 250);
    assert_eq!(all.by_model[1].message_count, 2);

    let beta_project = idx.get_session(&fx.c).unwrap().unwrap().project_id;
    let beta = idx
        .usage_summary(&UsageFilter {
            project_id: Some(beta_project),
            ..UsageFilter::default()
        })
        .unwrap();
    assert_eq!(beta.total_tokens, 10);

    let window = idx
        .usage_summary(&UsageFilter {
            since_ms: Some(1_500_000),
            until_ms: Some(2_500_000),
            ..UsageFilter::default()
        })
        .unwrap();
    assert_eq!(window.total_tokens, 200);
    assert_eq!(window.message_count, 2);
    assert_eq!(window.session_count, 1);
}

#[test]
fn fts_search_titles_bodies_filters_and_punctuation() {
    let dir = tempfile::tempdir().unwrap();
    let fx = build_fixture(dir.path());
    let mut idx = SessionIndex::in_memory().unwrap();
    idx.sync_dir(dir.path()).unwrap();

    let title_hits = search(&idx, "kerberos");
    assert_eq!(title_hits.len(), 1);
    assert_eq!(title_hits[0].session_id, fx.d);
    assert_eq!(title_hits[0].entry_id, None);
    assert!(title_hits[0].snippet.contains("[Kerberos]"));

    let ssrf = search(&idx, "ssrf");
    assert_eq!(ssrf.len(), 1);
    assert_eq!(ssrf[0].session_id, fx.a);
    assert_eq!(ssrf[0].role, "user");
    assert!(ssrf[0].entry_id.is_some());

    for q in ["std::io", "foo-bar"] {
        let hits = search(&idx, q);
        assert_eq!(hits.len(), 1, "query {q}");
        assert_eq!(hits[0].role, "tool_result");
    }
    assert!(!search(&idx, "condensed").is_empty());

    let beta_project = idx.get_session(&fx.c).unwrap().unwrap().project_id;
    let alpha_project = idx.get_session(&fx.a).unwrap().unwrap().project_id;
    let scoped = |project: String| {
        idx.search(&SearchQuery {
            text: "reply".to_string(),
            project_id: Some(project),
            limit: None,
        })
        .unwrap()
    };
    assert_eq!(scoped(beta_project).len(), 1);
    assert!(scoped(alpha_project).is_empty());

    let limited = idx
        .search(&SearchQuery {
            text: "e".to_string(),
            project_id: None,
            limit: Some(2),
        })
        .unwrap();
    assert_eq!(limited.len(), 2);

    for q in ["\"unclosed", "C++", "a:b", "NEAR(", "-", "AND OR NOT"] {
        assert!(idx
            .search(&SearchQuery {
                text: q.to_string(),
                ..SearchQuery::default()
            })
            .is_ok());
    }
    assert!(search(&idx, "   ").is_empty());
    assert!(search(&idx, "***").is_empty());
}

#[test]
fn incremental_sync_adds_updates_and_removes() {
    let dir = tempfile::tempdir().unwrap();
    let fx = build_fixture(dir.path());
    let mut idx = SessionIndex::in_memory().unwrap();

    let first = idx.sync_dir(dir.path()).unwrap();
    assert_eq!((first.scanned, first.added), (4, 4));
    let second = idx.sync_dir(dir.path()).unwrap();
    assert_eq!((second.unchanged, second.added, second.updated), (4, 0, 0));

    let (mut c, _) = JsonlSession::open(dir.path().join("c.jsonl"), FsyncPolicy::Never).unwrap();
    c.append_message(user("another beta question", 3_100_000))
        .unwrap();
    fs::remove_file(dir.path().join("d.jsonl")).unwrap();
    let mut e = new_session(dir.path(), "e", "/work/gamma", None);
    e.append_message(user("gamma start", 4_000_000)).unwrap();

    let third = idx.sync_dir(dir.path()).unwrap();
    assert_eq!(third.scanned, 4);
    assert_eq!(third.added, 1);
    assert_eq!(third.updated, 1);
    assert_eq!(third.unchanged, 2);
    assert_eq!(third.removed, 1);
    assert_eq!(third.skipped_corrupt, 0);

    assert!(idx.get_session(&fx.d).unwrap().is_none());
    assert_eq!(idx.get_session(&fx.c).unwrap().unwrap().message_count, 3);
    assert!(idx.get_session(&e.header().id).unwrap().is_some());
    assert!(search(&idx, "kerberos").is_empty());
    let names: Vec<String> = idx
        .list_projects()
        .unwrap()
        .into_iter()
        .map(|p| p.name)
        .collect();
    assert!(names.contains(&"gamma".to_string()));
}

type Snapshot = (
    Vec<SessionRecord>,
    Vec<ProjectRecord>,
    UsageSummary,
    Vec<SearchHit>,
    Vec<SearchHit>,
);

fn snapshot(idx: &SessionIndex) -> Snapshot {
    (
        idx.list_sessions(&SessionListFilter::default()).unwrap(),
        idx.list_projects().unwrap(),
        idx.usage_summary(&UsageFilter::default()).unwrap(),
        search(idx, "kerberos"),
        search(idx, "ssrf read"),
    )
}

fn remove_db_files(db: &Path) {
    for suffix in ["", "-wal", "-shm"] {
        let mut name = db.as_os_str().to_owned();
        name.push(suffix);
        let p = PathBuf::from(name);
        if p.exists() {
            fs::remove_file(&p).unwrap();
        }
    }
}

#[test]
fn deleting_database_and_rebuilding_from_jsonl_yields_identical_results() {
    let sessions = tempfile::tempdir().unwrap();
    let db_dir = tempfile::tempdir().unwrap();
    let db = db_dir.path().join("index.db");
    build_fixture(sessions.path());
    fs::write(sessions.path().join("broken.jsonl"), "not json at all\n").unwrap();

    let before = {
        let mut idx = SessionIndex::open(&db).unwrap();
        let stats = idx.sync_dir(sessions.path()).unwrap();
        assert_eq!((stats.added, stats.skipped_corrupt), (4, 1));
        snapshot(&idx)
    };
    assert_eq!(before.0.len(), 4);
    assert_eq!(before.3.len(), 1);

    remove_db_files(&db);
    assert!(!db.exists());

    let mut fresh = SessionIndex::open(&db).unwrap();
    assert!(fresh
        .list_sessions(&SessionListFilter::default())
        .unwrap()
        .is_empty());
    let stats = fresh.rebuild_from_dir(sessions.path()).unwrap();
    assert_eq!(stats.scanned, 5);
    assert_eq!(stats.added, 4);
    assert_eq!(stats.skipped_corrupt, 1);
    assert_eq!(snapshot(&fresh), before);

    // A second rebuild on a populated index is idempotent.
    fresh.rebuild_from_dir(sessions.path()).unwrap();
    assert_eq!(snapshot(&fresh), before);
}

#[test]
fn remove_session_prunes_empty_projects_and_search_rows() {
    let dir = tempfile::tempdir().unwrap();
    let fx = build_fixture(dir.path());
    let mut idx = SessionIndex::in_memory().unwrap();
    let rec = idx.upsert_from_jsonl(&dir.path().join("c.jsonl")).unwrap();
    assert_eq!(rec.id, fx.c);
    assert_eq!(idx.list_projects().unwrap().len(), 1);
    assert!(idx.remove_session(&fx.c).unwrap());
    assert!(!idx.remove_session(&fx.c).unwrap());
    assert!(idx.list_projects().unwrap().is_empty());
    assert!(search(&idx, "beta").is_empty());
}

#[test]
fn detailed_usage_aggregates_tools_projects_days_median_and_resolves_projects() {
    let dir = tempfile::tempdir().unwrap();
    build_fixture(dir.path());
    let mut idx = SessionIndex::in_memory().unwrap();
    idx.sync_dir(dir.path()).unwrap();

    // Unfiltered detailed usage across a (0.03), b (0.025), c (0.001) on 2 UTC days
    // (day 0 = 1970-01-01 timestamps 900_000..3_000_000; b's compaction entry uses header date 2026-01-01).
    let all = idx.detailed_usage(&UsageFilter::default()).unwrap();
    assert_eq!(all.summary.session_count, 3);
    assert_eq!(all.user_message_count, 3);
    assert_eq!(all.assistant_message_count, 3);
    assert_eq!(all.active_days, 2);
    assert_eq!(all.earliest_ms, Some(900_000));
    assert!(all.latest_ms.unwrap() >= 3_000_000);
    // Sorted session costs: [0.001, 0.025, 0.03] -> median 0.025 (odd count).
    assert!(approx(all.median_session_cost_usd, 0.025));
    assert_eq!(
        all.by_tool,
        vec![ToolUsageRow {
            tool_name: "read".to_string(),
            call_count: 1
        }]
    );
    assert_eq!(all.by_project.len(), 2);
    assert_eq!(all.by_project[0].project_name, "alpha");
    assert_eq!(all.by_project[0].session_count, 2);
    assert_eq!(all.by_project[1].project_name, "beta");

    // Resolve project by worktree path, name, id, and unmatched selector.
    let alpha_id = idx
        .resolve_project_id("/work/alpha/")
        .unwrap()
        .expect("resolve normalized path");
    assert_eq!(
        idx.resolve_project_id("alpha").unwrap().as_deref(),
        Some(alpha_id.as_str())
    );
    assert_eq!(
        idx.resolve_project_id(&alpha_id).unwrap().as_deref(),
        Some(alpha_id.as_str())
    );
    assert_eq!(idx.resolve_project_id("nonexistent").unwrap(), None);
    assert_eq!(idx.resolve_project_id("   ").unwrap(), None);

    // Filtered to alpha (2 sessions: 0.025 and 0.03 -> even median 0.0275).
    let alpha = idx
        .detailed_usage(&UsageFilter {
            project_id: Some(alpha_id),
            since_ms: None,
            until_ms: None,
        })
        .unwrap();
    assert_eq!(alpha.summary.session_count, 2);
    assert!(approx(alpha.median_session_cost_usd, 0.0275));
    assert_eq!(alpha.by_project.len(), 1);
}
