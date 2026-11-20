use std::collections::BTreeMap;
use std::fs;
use std::io::Write;

use resec_types::ai::{
    AssistantContentBlock, AssistantMessage, ServiceTier, StopReason, TextContent, ToolCall,
    ToolResultMessage, Usage, UsageCost, UserContent, UserContentBlock, UserMessage,
};
use resec_types::session::{
    AgentMessage, BranchSummaryEntry, ChildUsageAttributionEntry, ChildUsageOrigin,
    CompactionEntry, CustomMessageEntry, FileEntry, GitContext, SessionStateStatus,
};
use resec_types::JsonMap;

use super::*;

fn user_msg(text: &str, ts: u64) -> AgentMessage {
    AgentMessage::User(UserMessage {
        content: UserContent::Text(text.to_string()),
        timestamp: ts,
        rest: JsonMap::new(),
    })
}

fn assistant_msg(text: &str, total_tokens: u64, cost: f64, ts: u64) -> AgentMessage {
    AgentMessage::Assistant(AssistantMessage {
        content: vec![AssistantContentBlock::Text(TextContent {
            text: text.to_string(),
            text_signature: None,
            rest: JsonMap::new(),
        })],
        api: "anthropic-messages".to_string(),
        provider: "anthropic".to_string(),
        model: "claude-sonnet-4".to_string(),
        response_model: None,
        response_id: None,
        diagnostics: None,
        usage: Usage {
            input: total_tokens / 2,
            output: total_tokens - total_tokens / 2,
            cache_read: 0,
            cache_write: 0,
            total_tokens,
            cost: UsageCost {
                input: (cost / 2.0).into(),
                output: (cost / 2.0).into(),
                cache_read: 0.0.into(),
                cache_write: 0.0.into(),
                total: cost.into(),
            },
        },
        stop_reason: StopReason::Stop,
        stop_reason_raw: None,
        error_message: None,
        timestamp: ts,
        rest: JsonMap::new(),
    })
}

fn tool_result_msg(id: &str, name: &str, output: &str, ts: u64) -> AgentMessage {
    AgentMessage::ToolResult(ToolResultMessage {
        tool_call_id: id.to_string(),
        tool_name: name.to_string(),
        content: vec![UserContentBlock::Text(TextContent {
            text: output.to_string(),
            text_signature: None,
            rest: JsonMap::new(),
        })],
        details: None,
        is_error: false,
        timestamp: ts,
        rest: JsonMap::new(),
    })
}

fn append_metadata_entries(session: &mut JsonlSession, keep_id: String, label_target: &str) {
    session
        .append_extension(ExtensionEntryInput {
            custom_type: "goal_state".to_string(),
            data: Some(serde_json::json!({ "active": true })),
            rest: JsonMap::new(),
        })
        .unwrap();
    session
        .append_custom_message(CustomMessageEntry {
            custom_type: "note".to_string(),
            content: UserContent::Text("checkpoint note".to_string()),
            details: None,
            display: true,
            rest: JsonMap::new(),
        })
        .unwrap();
    session
        .append_compaction(CompactionEntry {
            summary: "condensed context".to_string(),
            first_kept_entry_id: keep_id,
            tokens_before: 1200,
            ..Default::default()
        })
        .unwrap();
    session
        .append_session_info(Some("Recon Pass 1".to_string()))
        .unwrap();
    session
        .append_session_state(SessionStateStatus::Active)
        .unwrap();
    session
        .append_git_state(GitContext {
            branch: Some("feature/audit".to_string()),
            ..Default::default()
        })
        .unwrap();
    let lbl = session
        .append_label(label_target, Some("switch-point".to_string()))
        .unwrap();
    assert_ne!(session.leaf_id(), Some(lbl.as_str()));
}

#[test]
fn create_append_all_entry_types_and_reopen_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sess.jsonl");

    let mut session = JsonlSession::create(
        &path,
        NewSessionParams {
            cwd: "/workspace/demo".to_string(),
            git: Some(GitContext {
                repo_url: Some("https://example.invalid/repo.git".to_string()),
                commit: Some("abc1234".to_string()),
                branch: Some("main".to_string()),
            }),
            ..Default::default()
        },
        FsyncPolicy::Always,
    )
    .unwrap();

    let u1 = session
        .append_message(user_msg("inspect target", 100))
        .unwrap();
    let m1 = session.append_model_change("openai", "gpt-5").unwrap();
    let _t1 = session.append_thinking_level_change("high").unwrap();
    let _s1 = session
        .append_service_tier_change(Some(ServiceTier::Priority))
        .unwrap();

    let mut asst_with_tool = assistant_msg("running read tool", 150, 0.015, 200);
    if let AgentMessage::Assistant(ref mut a) = asst_with_tool {
        a.content.push(AssistantContentBlock::ToolCall(ToolCall {
            id: "tc1".to_string(),
            name: "read".to_string(),
            arguments: JsonMap::new(),
            thought_signature: None,
            rest: JsonMap::new(),
        }));
    }
    let a1 = session.append_message(asst_with_tool).unwrap();
    let _tr1 = session
        .append_message(tool_result_msg("tc1", "read", "ok", 210))
        .unwrap();
    append_metadata_entries(&mut session, u1, &m1);

    session
        .append_child_usage(ChildUsageAttributionEntry {
            target_id: a1,
            child_usage: Usage {
                input: 30,
                output: 20,
                cache_read: 0,
                cache_write: 0,
                total_tokens: 50,
                cost: UsageCost {
                    total: 0.005.into(),
                    ..Default::default()
                },
            },
            aggregate_usage: Usage {
                input: 105,
                output: 95,
                cache_read: 0,
                cache_write: 0,
                total_tokens: 200,
                cost: UsageCost {
                    total: 0.020.into(),
                    ..Default::default()
                },
            },
            origin: Some(ChildUsageOrigin::SpawnTask),
        })
        .unwrap();

    let (reopened, report) = JsonlSession::open(&path, FsyncPolicy::OnRewriteOnly).unwrap();
    assert!(!report.migrated);
    assert_eq!(report.skipped_lines, 0);
    assert!(!report.damage.any());
    assert_eq!(reopened.title(), Some("Recon Pass 1"));
    assert_eq!(reopened.entries().len(), session.entries().len());
    assert_eq!(reopened.tree().label_of(&m1), Some("switch-point"));

    let totals = reopened.active_branch_usage().unwrap();
    assert_eq!(totals.total_tokens, 200);
    assert!((totals.cost_usd - 0.020).abs() < 1e-9);
}

#[test]
fn checkout_branch_clone_and_fork_preserve_independent_paths() {
    let dir = tempfile::tempdir().unwrap();
    let main_path = dir.path().join("main.jsonl");
    let fork_path = dir.path().join("fork.jsonl");

    let mut session = JsonlSession::create(
        &main_path,
        NewSessionParams {
            cwd: "/proj".to_string(),
            ..Default::default()
        },
        FsyncPolicy::OnRewriteOnly,
    )
    .unwrap();

    let u1 = session
        .append_message(user_msg("root question", 1))
        .unwrap();
    let a1 = session
        .append_message(assistant_msg("first answer", 100, 0.01, 2))
        .unwrap();
    let a2 = session
        .append_message(assistant_msg("dead end", 200, 0.02, 3))
        .unwrap();

    session.append_label(&a1, Some("good".to_string())).unwrap();

    // Branch off from a1 with a branch summary.
    let b_summary = session
        .branch_with_summary(
            Some(&a1),
            BranchSummaryEntry {
                from_id: a2.clone(),
                summary: "Abandoned dead-end path".to_string(),
                details: None,
                from_hook: None,
                usage: None,
            },
        )
        .unwrap();
    let a3 = session
        .append_message(assistant_msg("better branch", 50, 0.005, 4))
        .unwrap();

    let active_ids: Vec<&str> = session
        .active_branch()
        .unwrap()
        .iter()
        .filter_map(|e| e.id())
        .collect();
    assert_eq!(
        active_ids,
        vec![u1.as_str(), a1.as_str(), b_summary.as_str(), a3.as_str()]
    );
    assert_eq!(
        session.tree().siblings_of(session.entries(), &a2),
        vec![session.tree().index_of(&b_summary).unwrap()]
    );

    // Clone the branch to a fresh root inside the same file.
    let cloned_leaf = session.clone_branch_in_file(&a3).unwrap().unwrap();
    assert_ne!(cloned_leaf, a3);
    assert_eq!(session.leaf_id(), Some(cloned_leaf.as_str()));
    assert_eq!(session.tree().roots_count_for_test(), 2);

    // Fork original active branch to a separate file.
    let forked = session
        .fork_to_file(&a3, &fork_path, FsyncPolicy::Never)
        .unwrap();
    assert_eq!(
        forked.header().parent_session.as_deref(),
        Some(session.header().id.as_str())
    );
    assert_eq!(forked.leaf_id(), Some(a3.as_str()));
    assert_eq!(forked.tree().label_of(&a1), Some("good"));

    let forked_ids: Vec<&str> = forked
        .active_branch()
        .unwrap()
        .iter()
        .filter_map(|e| e.id())
        .collect();
    assert_eq!(
        forked_ids,
        vec![u1.as_str(), a1.as_str(), b_summary.as_str(), a3.as_str()]
    );

    session.flush_sync().unwrap();
    session.rewrite_atomic().unwrap();
}

trait TreeTestExt {
    fn roots_count_for_test(&self) -> usize;
}

impl TreeTestExt for SessionTreeIndex {
    fn roots_count_for_test(&self) -> usize {
        self.children_of(None).len()
    }
}

#[test]
fn tree_navigation_labels_and_common_ancestor() {
    let mut session = JsonlSession::in_memory(NewSessionParams {
        cwd: "/repo".to_string(),
        ..Default::default()
    })
    .unwrap();

    let n1 = session.append_message(user_msg("start", 1)).unwrap();
    let n2 = session
        .append_message(assistant_msg("step 1", 10, 0.0, 2))
        .unwrap();
    session.checkout(&n1).unwrap();
    let n3 = session
        .append_message(assistant_msg("alt step", 20, 0.0, 3))
        .unwrap();

    session
        .append_label(&n2, Some("branch-a".to_string()))
        .unwrap();
    session.append_label(&n2, None).unwrap(); // cleared
    session
        .append_label(&n3, Some("selected".to_string()))
        .unwrap();

    let missing_lbl = session.append_label("missing-id", Some("x".to_string()));
    assert!(matches!(
        missing_lbl,
        Err(JsonlStoreError::EntryNotFound { .. })
    ));

    let nav = session.tree_navigation().unwrap();
    assert_eq!(nav.roots, vec![n1.clone()]);
    assert_eq!(nav.active_leaf_id.as_deref(), Some(n3.as_str()));
    assert_eq!(
        nav.labels,
        BTreeMap::from([(n3.clone(), "selected".to_string())])
    );
    assert_eq!(nav.nodes.len(), 3);
    assert_eq!(nav.nodes[0].depth, 0);
    assert_eq!(nav.nodes[0].child_count, 2);
    assert!(!nav.nodes[1].is_on_active_branch);
    assert!(nav.nodes[2].is_on_active_branch);

    let lca = session
        .tree()
        .find_common_ancestor(session.entries(), &n2, &n3)
        .unwrap();
    assert_eq!(lca, session.tree().index_of(&n1));

    assert_eq!(session.tree().leaves(session.entries()).len(), 2);
}

#[test]
fn cycle_in_parent_links_is_detected_cleanly() {
    let entries = vec![
        serde_json::from_str::<FileEntry>(
            r#"{"type":"custom","id":"e1","parentId":"e2","customType":"x"}"#,
        )
        .unwrap(),
        serde_json::from_str::<FileEntry>(
            r#"{"type":"custom","id":"e2","parentId":"e1","customType":"x"}"#,
        )
        .unwrap(),
    ];
    let tree = SessionTreeIndex::build(&entries);
    let err = tree.path_to(&entries, "e1").unwrap_err();
    assert!(matches!(err, JsonlStoreError::CycleDetected { .. }));
}

#[test]
fn tolerant_reader_recovers_crash_damage_and_migrates_v1_to_v3() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("damaged.jsonl");

    // Write v1 header (no version field), 2 v1 messages, 1 legacy v1 compaction,
    // a zero-prefixed valid line, an invalid UTF-8 line, and an unterminated torn JSON tail.
    let mut raw = Vec::new();
    raw.extend_from_slice(
        br#"{"type":"session","id":"v1-sess","timestamp":"2025-01-01T00:00:00.000Z","cwd":"/w"}"#,
    );
    raw.push(b'\n');
    raw.extend_from_slice(
        br#"{"type":"message","message":{"role":"user","content":"hello","timestamp":1}}"#,
    );
    raw.push(b'\n');
    raw.extend_from_slice(
        br#"{"type":"message","message":{"role":"hookMessage","customType":"ext","content":"hooked","display":true,"timestamp":2}}"#,
    );
    raw.push(b'\n');
    raw.extend_from_slice(
        br#"{"type":"compaction","summary":"s","firstKeptEntryId":"","tokensBefore":10,"details":{"firstKeptEntryIndex":1}}"#,
    );
    raw.push(b'\n');
    raw.extend_from_slice(b"\0\0\0");
    raw.extend_from_slice(
        br#"{"type":"message","message":{"role":"user","content":"after zeros","timestamp":3}}"#,
    );
    raw.push(b'\n');
    raw.extend_from_slice(b"\xff\xfe{\"type\":\"message\"}\n");
    raw.extend_from_slice(br#"{"type":"message","message":{"role":"user","content":"torn"#);

    {
        let mut f = fs::File::create(&path).unwrap();
        f.write_all(&raw).unwrap();
    }

    let (repaired_sess, repair) =
        JsonlSession::open_and_repair(&path, FsyncPolicy::Always).unwrap();
    assert!(repair.rewritten);
    assert!(repair.migrated);
    assert_eq!(repair.skipped_lines, 2); // invalid UTF-8 line + torn tail
    assert!(repair.damage.contains(DamageFlags::ZERO_PREFIX));
    assert!(repair.damage.contains(DamageFlags::INVALID_UTF8));
    assert!(repair.damage.contains(DamageFlags::MALFORMED_JSON));
    assert!(repair.damage.contains(DamageFlags::UNTERMINATED_TAIL));

    assert_eq!(
        repaired_sess.header().version,
        Some(CURRENT_SESSION_VERSION)
    );
    assert_eq!(repaired_sess.entries().len(), 4);

    // v2->v3 upgraded hookMessage -> AgentMessage::Custom AND preserved contiguous v2 ids.
    assert!(matches!(
        &repaired_sess.entries()[1],
        FileEntry::Message {
            message: AgentMessage::Custom(_),
            ..
        }
    ));
    let first_id = repaired_sess.entries()[0].id().unwrap();
    let hook_id = repaired_sess.entries()[1]
        .id()
        .expect("migrated hookMessage must retain minted id");
    assert_eq!(repaired_sess.entries()[1].parent_id(), Some(first_id));
    assert_eq!(repaired_sess.entries()[2].parent_id(), Some(hook_id));
    assert_eq!(repaired_sess.active_branch().unwrap().len(), 4);

    // v1->v2 resolved compaction firstKeptEntryIndex=1 -> first entry id
    if let FileEntry::Compaction { payload, .. } = &repaired_sess.entries()[2] {
        assert_eq!(payload.first_kept_entry_id, first_id);
    } else {
        panic!("expected compaction entry at index 2");
    }

    // Subsequent repair pass finds file completely clean and reopening preserves all 4 nodes.
    let second_repair = repair_jsonl_file(&path).unwrap();
    assert!(!second_repair.rewritten);
    assert_eq!(second_repair.skipped_lines, 0);
    assert!(!second_repair.damage.any());

    let (reopened, _) = JsonlSession::open(&path, FsyncPolicy::Never).unwrap();
    assert_eq!(reopened.active_branch().unwrap().len(), 4);
}

#[test]
fn session_id_and_iso_parsing_validation() {
    for valid in ["01950000-0000-7000-8000-000000000001", "abc-123"] {
        assert!(validate_session_id(valid).is_ok());
    }
    for invalid in ["", ".", "..", "a/b", "a\\b", "C:bad", "bad\0id"] {
        assert!(matches!(
            validate_session_id(invalid),
            Err(JsonlStoreError::InvalidSessionId { .. })
        ));
    }

    assert_eq!(parse_iso_to_millis("1970-01-01T00:00:01.5Z"), Some(1500));
    assert_eq!(parse_iso_to_millis("1970-01-01T00:00:01.05Z"), Some(1050));
    assert_eq!(
        parse_iso_to_millis("1970-01-01T01:00:00.000+01:00"),
        Some(0)
    );
    for malformed in [
        "2026-01-01T00:00:00+99999999999999",
        "2026-01-01T00:00:00+-5",
        "2026-01-01T00:00:00+",
        "2026-01-01T00:00:00+25:00",
        "+026-01-01T00:00:00Z",
    ] {
        assert_eq!(parse_iso_to_millis(malformed), None);
    }
}

#[test]
fn clone_branch_remaps_internal_refs_and_path_skips_legacy_label_parent() {
    let mut sess = JsonlSession::in_memory(NewSessionParams {
        cwd: "/repo".to_string(),
        ..Default::default()
    })
    .unwrap();
    let u1 = sess.append_message(user_msg("keep target", 10)).unwrap();
    let _a1 = sess
        .append_message(assistant_msg("reply", 50, 0.005, 20))
        .unwrap();
    let c1 = sess
        .append_compaction(CompactionEntry {
            summary: "summary".to_string(),
            first_kept_entry_id: u1.clone(),
            tokens_before: 100,
            ..Default::default()
        })
        .unwrap();
    let cloned_leaf = sess.clone_branch_in_file(&c1).unwrap().unwrap();
    let cloned_branch = sess.branch_to(&cloned_leaf).unwrap();
    assert_eq!(cloned_branch.len(), 3);
    let cloned_u1 = cloned_branch[0].id().unwrap();
    assert_ne!(cloned_u1, u1);
    if let FileEntry::Compaction { payload, .. } = cloned_branch[2] {
        assert_eq!(payload.first_kept_entry_id, cloned_u1);
    } else {
        panic!("expected cloned compaction entry");
    }

    // Legacy file with non-label child pointing parentId to an intervening Label entry.
    let entries = vec![
        serde_json::from_str::<FileEntry>(
            r#"{"type":"custom","id":"root","parentId":null,"customType":"x"}"#,
        )
        .unwrap(),
        serde_json::from_str::<FileEntry>(
            r#"{"type":"label","id":"lbl1","parentId":"root","targetId":"root","label":"mark"}"#,
        )
        .unwrap(),
        serde_json::from_str::<FileEntry>(
            r#"{"type":"custom","id":"child","parentId":"lbl1","customType":"x"}"#,
        )
        .unwrap(),
    ];
    let tree = SessionTreeIndex::build(&entries);
    let path_ids: Vec<&str> = tree
        .path_to(&entries, "child")
        .unwrap()
        .into_iter()
        .filter_map(|idx| entries[idx].id())
        .collect();
    assert_eq!(path_ids, vec!["root", "child"]);
}

#[test]
fn fsync_policies_leaves_no_temp_files_and_checkout_root_creates_new_root() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("policies.jsonl");

    let mut sess = JsonlSession::create(
        &path,
        NewSessionParams {
            cwd: "/proj".to_string(),
            ..Default::default()
        },
        FsyncPolicy::Never,
    )
    .unwrap();
    let r1 = sess.append_message(user_msg("root 1", 10)).unwrap();
    let _c1 = sess
        .append_message(assistant_msg("ans 1", 10, 0.001, 20))
        .unwrap();

    sess.set_fsync_policy(FsyncPolicy::OnRewriteOnly);
    sess.checkout_root();
    assert_eq!(sess.leaf_id(), None);
    let r2 = sess.append_message(user_msg("root 2", 30)).unwrap();

    let branch: Vec<&str> = sess
        .active_branch()
        .unwrap()
        .iter()
        .filter_map(|e| e.id())
        .collect();
    assert_eq!(branch, vec![r2.as_str()]);
    assert_ne!(r1, r2);
    sess.flush_sync().unwrap();
    sess.rewrite_atomic().unwrap();

    let file_names: Vec<String> = fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
        .collect();
    assert_eq!(file_names, vec!["policies.jsonl".to_string()]);
}

#[test]
fn unknown_future_entry_survives_repair_and_non_header_first_line_fails() {
    let bad = parse_jsonl_bytes_tolerant(br#"{"type":"message","id":"m1"}"#);
    assert!(matches!(bad, Err(JsonlStoreError::InvalidHeader { .. })));

    let empty = parse_jsonl_bytes_tolerant(b"");
    assert!(matches!(empty, Err(JsonlStoreError::InvalidHeader { .. })));

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("future.jsonl");
    let raw = concat!(
        r#"{"type":"session","version":3,"id":"s-fut","timestamp":"2026-01-01T00:00:00.000Z","cwd":"/w"}"#,
        "\n",
        r#"{"type":"session","version":3,"id":"dup","timestamp":"2026-01-01T00:00:00.000Z","cwd":"/w"}"#,
        "\n",
        r#"{"type":"future_widget","id":"f1","parentId":null,"timestamp":"2026-01-01T00:00:01.000Z","customField":42}"#,
        "\n"
    );
    fs::write(&path, raw).unwrap();

    let (sess, report) = JsonlSession::open_and_repair(&path, FsyncPolicy::Always).unwrap();
    assert!(report.rewritten);
    assert!(report.damage.contains(DamageFlags::DUPLICATE_HEADER));
    assert_eq!(report.skipped_lines, 1);
    assert_eq!(sess.entries().len(), 1);
    assert!(matches!(&sess.entries()[0], FileEntry::Unknown { .. }));
    assert_eq!(sess.entries()[0].id(), Some("f1"));
}
