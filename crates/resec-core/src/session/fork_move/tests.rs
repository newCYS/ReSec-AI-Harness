use std::collections::HashMap;
use std::fs;
use std::path::Path;

use base64::Engine as _;
use resec_store::index::SessionIndex;
use resec_store::jsonl::{FsyncPolicy, JsonlSession, NewSessionParams};
use resec_types::ai::{UserContent, UserMessage};
use resec_types::session::{AgentMessage, CustomMessageEntry, GitContext};
use resec_types::JsonMap;
use serde_json::Value;
use tempfile::TempDir;

use super::{
    export_session_bundle, export_session_bundle_to_file, export_session_html,
    fork_session_at_message, import_session_bundle, import_session_bundle_from_file, move_session,
    ConflictPolicy, ForkMoveError, ForkRequest, HtmlExportOptions, ImportRequest, MoveRequest,
    SanitizeMode, SESSION_BUNDLE_VERSION, SESSION_MOVED_CUSTOM_TYPE,
};

fn write_sample_session(
    dir: &Path,
    name: &str,
    cwd: &Path,
    secret_body: Option<&str>,
) -> std::path::PathBuf {
    let path = dir.join(name);
    let mut session = JsonlSession::create(
        &path,
        NewSessionParams {
            cwd: cwd.to_string_lossy().into_owned(),
            git: Some(GitContext {
                repo_url: Some("https://github.com/example/repo.git".to_string()),
                commit: Some("abc123".to_string()),
                branch: Some("main".to_string()),
            }),
            ..NewSessionParams::default()
        },
        FsyncPolicy::Never,
    )
    .expect("create session");

    let user_text = secret_body.map_or_else(
        || format!("inspect {}", cwd.join("src/lib.rs").display()),
        str::to_string,
    );
    let u1 = session
        .append_message(AgentMessage::User(UserMessage {
            content: UserContent::Text(user_text),
            timestamp: 1_700_000_001_000,
            rest: JsonMap::new(),
        }))
        .expect("append u1");
    session
        .append_custom_message(CustomMessageEntry {
            custom_type: "note".to_string(),
            content: UserContent::Text(format!("checked branch note after {}", cwd.display())),
            details: None,
            display: true,
            rest: JsonMap::new(),
        })
        .expect("append note");
    session
        .append_label(&u1, Some("checkpoint".to_string()))
        .expect("append label");
    let _u2 = session
        .append_message(AgentMessage::User(UserMessage {
            content: UserContent::Text("later unrelated branch turn".to_string()),
            timestamp: 1_700_000_002_000,
            rest: JsonMap::new(),
        }))
        .expect("append u2");
    session
        .append_session_info(Some("Original title".to_string()))
        .expect("append info");

    path
}

#[test]
fn fork_at_message_creates_independent_session_and_updates_index() {
    let temp = TempDir::new().expect("tempdir");
    let workspace = temp.path().join("proj-a");
    fs::create_dir_all(&workspace).expect("create workspace");
    let source_path = write_sample_session(temp.path(), "source.jsonl", &workspace, None);
    let (opened, _) = JsonlSession::open(&source_path, FsyncPolicy::Never).expect("open source");

    let first_entry_id = opened
        .entries()
        .first()
        .and_then(|entry| entry.id())
        .expect("u1 id")
        .to_string();
    assert_eq!(opened.entries().len(), 5);

    let dest_path = temp.path().join("forked.jsonl");
    let mut index = SessionIndex::in_memory().expect("in-memory index");
    let result = fork_session_at_message(
        &ForkRequest {
            source_path: source_path.clone(),
            from_entry_id: first_entry_id.clone(),
            dest_path: dest_path.clone(),
            fsync: FsyncPolicy::Never,
        },
        Some(&mut index),
    )
    .expect("fork succeeds");

    assert_eq!(result.parent_session_id, opened.header().id);
    assert_eq!(result.forked_from_entry_id, first_entry_id);
    assert_eq!(result.dest_path, dest_path);
    assert_ne!(result.session_id, result.parent_session_id);

    let (forked, _) = JsonlSession::open(&dest_path, FsyncPolicy::Never).expect("open forked");
    assert_eq!(
        forked.header().parent_session.as_deref(),
        Some(opened.header().id.as_str())
    );
    // Cut at u1 plus carried active label for u1 => 2 entries (later branch turns omitted).
    assert_eq!(forked.entries().len(), 2);
    assert_eq!(result.entry_count, 2);
    assert_eq!(forked.tree().label_of(&first_entry_id), Some("checkpoint"));

    let indexed = index
        .get_session(&result.session_id)
        .expect("query index")
        .expect("forked session indexed");
    assert_eq!(
        indexed.parent_session_id.as_deref(),
        Some(opened.header().id.as_str())
    );

    let collision = fork_session_at_message(
        &ForkRequest {
            source_path,
            from_entry_id: first_entry_id,
            dest_path,
            fsync: FsyncPolicy::Never,
        },
        None,
    )
    .expect_err("existing destination must be rejected");
    assert!(matches!(collision, ForkMoveError::DestinationExists { .. }));
}

#[test]
fn move_session_in_place_updates_cwd_appends_audit_and_prunes_old_project() {
    let temp = TempDir::new().expect("tempdir");
    let project_a = temp.path().join("project-a");
    let project_b = temp.path().join("project-b");
    fs::create_dir_all(&project_a).expect("create project a");
    fs::create_dir_all(&project_b).expect("create project b");

    let session_path = write_sample_session(temp.path(), "sess.jsonl", &project_a, None);
    let mut index = SessionIndex::in_memory().expect("in-memory index");
    let before = index
        .upsert_from_jsonl(&session_path)
        .expect("index initial");
    assert_eq!(index.list_projects().expect("projects").len(), 1);

    let moved = move_session(
        &MoveRequest {
            source_path: session_path.clone(),
            target_cwd: project_b,
            dest_session_path: None,
            workspace_id: Some("ws-42".to_string()),
            git: None,
            fsync: FsyncPolicy::Never,
        },
        Some(&mut index),
    )
    .expect("move succeeds");

    assert_eq!(moved.session_id, before.id);
    assert_eq!(moved.final_path, session_path);
    assert_ne!(moved.previous_cwd, moved.new_cwd);

    let (reopened, _) = JsonlSession::open(&session_path, FsyncPolicy::Never).expect("reopen");
    assert_eq!(reopened.header().cwd, moved.new_cwd);
    assert_eq!(
        reopened.header().git,
        None,
        "stale git metadata cleared on cwd change"
    );

    let audit = reopened.entries().last().expect("audit entry");
    assert_eq!(audit.id(), Some(moved.audit_entry_id.as_str()));
    match audit {
        resec_types::session::FileEntry::Custom { payload, .. } => {
            assert_eq!(payload.custom_type, SESSION_MOVED_CUSTOM_TYPE);
            let data = payload.data.as_ref().expect("audit payload data");
            assert_eq!(
                data["previousCwd"],
                Value::String(moved.previous_cwd.clone())
            );
            assert_eq!(data["newCwd"], Value::String(moved.new_cwd.clone()));
            assert_eq!(data["workspaceId"], Value::String("ws-42".to_string()));
        }
        other => panic!("expected custom audit entry, got {other:?}"),
    }

    let after = index
        .get_session(&moved.session_id)
        .expect("query session")
        .expect("session present");
    assert_ne!(after.project_id, before.project_id);
    let projects = index.list_projects().expect("list projects");
    assert_eq!(projects.len(), 1, "old orphan project should be pruned");
    assert_eq!(projects[0].id, after.project_id);
}

#[test]
fn move_session_relocates_file_and_handles_same_path_and_invalid_targets() {
    let temp = TempDir::new().expect("tempdir");
    let workspace_a = temp.path().join("ws-a");
    let workspace_b = temp.path().join("ws-b");
    fs::create_dir_all(&workspace_a).expect("ws a");
    fs::create_dir_all(&workspace_b).expect("ws b");

    let source_path = write_sample_session(temp.path(), "orig.jsonl", &workspace_a, None);
    let missing_dir = temp.path().join("does-not-exist");
    let invalid_dir = move_session(
        &MoveRequest {
            source_path: source_path.clone(),
            target_cwd: missing_dir,
            dest_session_path: None,
            workspace_id: None,
            git: None,
            fsync: FsyncPolicy::Never,
        },
        None,
    )
    .expect_err("missing target directory must fail");
    assert!(matches!(
        invalid_dir,
        ForkMoveError::InvalidTargetDirectory { .. }
    ));

    let blocking_dest = temp.path().join("already-here.jsonl");
    fs::write(&blocking_dest, b"occupied\n").expect("write blocking dest");
    let collision = move_session(
        &MoveRequest {
            source_path: source_path.clone(),
            target_cwd: workspace_b.clone(),
            dest_session_path: Some(blocking_dest),
            workspace_id: None,
            git: None,
            fsync: FsyncPolicy::Never,
        },
        None,
    )
    .expect_err("existing relocation destination must fail");
    assert!(matches!(collision, ForkMoveError::DestinationExists { .. }));
    assert!(
        source_path.exists(),
        "source file must remain untouched on validation failure"
    );

    // Explicitly passing source_path as dest_session_path updates in place without removing it.
    let in_place_explicit = move_session(
        &MoveRequest {
            source_path: source_path.clone(),
            target_cwd: workspace_a,
            dest_session_path: Some(source_path.clone()),
            workspace_id: None,
            git: None,
            fsync: FsyncPolicy::Never,
        },
        None,
    )
    .expect("same-path move works in place");
    assert_eq!(in_place_explicit.final_path, source_path);
    assert!(source_path.exists());
    let (reopened_same_cwd, _) =
        JsonlSession::open(&source_path, FsyncPolicy::Never).expect("reopen after same-dir move");
    assert!(
        reopened_same_cwd.header().git.is_some(),
        "normalized-equal cwd must preserve existing git metadata"
    );

    // Relocating to a brand-new path deletes source_path and updates SessionIndex source_path.
    let relocated_path = temp.path().join("nested").join("moved.jsonl");
    let mut index = SessionIndex::in_memory().expect("index");
    index.upsert_from_jsonl(&source_path).expect("index before");

    let relocated = move_session(
        &MoveRequest {
            source_path: source_path.clone(),
            target_cwd: workspace_b,
            dest_session_path: Some(relocated_path),
            workspace_id: None,
            git: Some(GitContext {
                repo_url: Some("https://github.com/example/target.git".to_string()),
                commit: Some("def456".to_string()),
                branch: Some("feature".to_string()),
            }),
            fsync: FsyncPolicy::Never,
        },
        Some(&mut index),
    )
    .expect("relocation succeeds");

    assert!(!source_path.exists(), "old file should be removed");
    assert!(relocated.final_path.exists(), "new file should exist");
    let indexed = index
        .get_session(&relocated.session_id)
        .expect("query")
        .expect("indexed");
    assert!(
        indexed.source_path.ends_with("moved.jsonl"),
        "unexpected indexed source_path: {}",
        indexed.source_path
    );
}

#[test]
fn bundle_export_import_round_trip_and_conflict_policies() {
    let temp = TempDir::new().expect("tempdir");
    let workspace = temp.path().join("repo");
    let imported_ws = temp.path().join("target-repo");
    fs::create_dir_all(&workspace).expect("ws");
    fs::create_dir_all(&imported_ws).expect("imported ws");

    let source_path = write_sample_session(temp.path(), "src.jsonl", &workspace, None);
    let bundle_path = temp.path().join("exports").join("session-bundle.json");
    let written_bundle =
        export_session_bundle_to_file(&source_path, &bundle_path, SanitizeMode::PreserveAll)
            .expect("export bundle to file");
    assert_eq!(written_bundle.format_version, SESSION_BUNDLE_VERSION);
    assert!(!written_bundle.sanitized);

    let mut index = SessionIndex::in_memory().expect("index");
    index
        .upsert_from_jsonl(&source_path)
        .expect("index existing");

    // RejectExisting blocks importing the same session id when indexed.
    let rejected = import_session_bundle_from_file(
        &bundle_path,
        &ImportRequest {
            dest_path: temp.path().join("rejected.jsonl"),
            target_cwd: Some(imported_ws.clone()),
            conflict_policy: ConflictPolicy::RejectExisting,
            fsync: FsyncPolicy::Never,
        },
        Some(&mut index),
    )
    .expect_err("RejectExisting must reject duplicate session id");
    assert!(matches!(rejected, ForkMoveError::SessionIdExists { .. }));

    // MintNewSessionId generates a new session id and stamps importedFromSession.
    let minted_dest = temp.path().join("imported-minted.jsonl");
    let imported = import_session_bundle_from_file(
        &bundle_path,
        &ImportRequest {
            dest_path: minted_dest.clone(),
            target_cwd: Some(imported_ws),
            conflict_policy: ConflictPolicy::MintNewSessionId,
            fsync: FsyncPolicy::Never,
        },
        Some(&mut index),
    )
    .expect("MintNewSessionId succeeds");
    assert!(imported.reminted_id);
    assert_eq!(imported.original_session_id, written_bundle.header.id);
    assert_ne!(imported.session_id, written_bundle.header.id);

    let (reopened, _) =
        JsonlSession::open(&minted_dest, FsyncPolicy::Never).expect("reopen import");
    assert_eq!(
        reopened.header().rest.get("importedFromSession"),
        Some(&Value::String(written_bundle.header.id.clone()))
    );

    // Reject unsupported bundle versions and embedded header entries.
    let mut bad_version = written_bundle.clone();
    bad_version.format_version = SESSION_BUNDLE_VERSION + 1;
    let err = import_session_bundle(
        &bad_version,
        &ImportRequest {
            dest_path: temp.path().join("bad-ver.jsonl"),
            target_cwd: None,
            conflict_policy: ConflictPolicy::MintNewSessionId,
            fsync: FsyncPolicy::Never,
        },
        None,
    )
    .expect_err("unsupported version rejected");
    assert!(matches!(
        err,
        ForkMoveError::UnsupportedBundleVersion { .. }
    ));

    let mut embedded_header = written_bundle.clone();
    embedded_header
        .entries
        .push(resec_types::session::FileEntry::Header {
            header: written_bundle.header,
        });
    let err = import_session_bundle(
        &embedded_header,
        &ImportRequest {
            dest_path: temp.path().join("bad-entry.jsonl"),
            target_cwd: None,
            conflict_policy: ConflictPolicy::MintNewSessionId,
            fsync: FsyncPolicy::Never,
        },
        None,
    )
    .expect_err("embedded header rejected");
    assert!(matches!(err, ForkMoveError::InvalidBundle { .. }));
}

#[test]
fn sanitize_redacts_secrets_and_workspace_paths_without_corrupting_structure() {
    let temp = TempDir::new().expect("tempdir");
    let workspace = temp.path().join("secret-ws");
    fs::create_dir_all(&workspace).expect("ws");
    let slash_flipped = workspace.to_string_lossy().replace('\\', "/");
    let body = format!(
        "open {}/main.rs and {}\\lib.rs using sk-test-1234 ghp_test1234 AIzaTest1234 AKIA1234TEST Bearer tok-test-123 Bearer  tok-test-456 with bearer of bad news, foo-sk-bar, and task-runner safe",
        workspace.display(),
        slash_flipped,
    );
    let session_path = write_sample_session(temp.path(), "san.jsonl", &workspace, Some(&body));

    let sanitized = export_session_bundle(&session_path, SanitizeMode::RedactSecretsAndPaths)
        .expect("sanitized export");
    assert!(sanitized.sanitized);
    assert_eq!(sanitized.header.cwd, "<workspace>");

    let serialized = serde_json::to_string(&sanitized).expect("serialize bundle");
    let ws_str = workspace.to_string_lossy().into_owned();
    assert!(!serialized.contains(&ws_str));
    assert!(!serialized.contains(&slash_flipped));
    for secret in [
        "sk-test-1234",
        "ghp_test1234",
        "AIzaTest1234",
        "AKIA1234TEST",
        "tok-test-123",
        "tok-test-456",
    ] {
        assert!(
            !serialized.contains(secret),
            "secret `{secret}` leaked into sanitized bundle: {serialized}"
        );
    }
    assert!(
        serialized.contains("[REDACTED]"),
        "expected redaction marker"
    );
    assert!(
        serialized.contains("<workspace>"),
        "expected workspace placeholder"
    );
    for safe_phrase in ["task-runner", "foo-sk-bar", "bearer of bad news"] {
        assert!(
            serialized.contains(safe_phrase),
            "non-secret prose `{safe_phrase}` must remain intact: {serialized}"
        );
    }

    // Structural fields (`id`, `parentId`, `role`) must remain valid for JSONL/session roundtrip.
    let imported = import_session_bundle(
        &sanitized,
        &ImportRequest {
            dest_path: temp.path().join("reimported.jsonl"),
            target_cwd: Some(workspace),
            conflict_policy: ConflictPolicy::MintNewSessionId,
            fsync: FsyncPolicy::Never,
        },
        None,
    )
    .expect("sanitized bundle remains importable");
    assert_eq!(imported.entry_count, sanitized.entries.len());
}

#[test]
fn html_export_embeds_base64_session_data_and_honors_sanitization() {
    let temp = TempDir::new().expect("tempdir");
    let workspace = temp.path().join("html-ws");
    let agent_dir = temp.path().join("agent");
    fs::create_dir_all(&workspace).expect("ws");
    fs::create_dir_all(&agent_dir).expect("agent dir");

    let body = format!(
        "inspect {} with sk-test-9999 and Authorization: Bearer tok-test-999",
        workspace.join("app.rs").display()
    );
    let session_path = write_sample_session(temp.path(), "html.jsonl", &workspace, Some(&body));
    let html_out = temp.path().join("viewer").join("report.html");

    let returned = export_session_html(
        &session_path,
        &HtmlExportOptions {
            output_path: Some(html_out.clone()),
            theme_name: None,
            agent_dir,
            sanitize: SanitizeMode::RedactSecretsAndPaths,
            system_prompt: Some(format!(
                "Workspace root: {}; token: sk-test-prompt99",
                workspace.display()
            )),
        },
    )
    .expect("html export succeeds");
    assert_eq!(returned, html_out.to_string_lossy());

    let html = fs::read_to_string(&html_out).expect("read exported html");
    assert!(!html.contains("sk-test-9999"));
    assert!(!html.contains("sk-test-prompt99"));
    assert!(!html.contains("tok-test-999"));
    assert!(!html.contains(workspace.to_string_lossy().as_ref()));

    let marker = "session-data\" type=\"application/json\">";
    let start = html.find(marker).expect("session-data element present");
    let rest = &html[start + marker.len()..];
    let payload = rest.split('<').next().expect("closing script tag").trim();
    let decoded_bytes = base64::engine::general_purpose::STANDARD
        .decode(payload)
        .expect("valid base64");
    let decoded: HashMap<String, Value> =
        serde_json::from_slice(&decoded_bytes).expect("valid SessionExportData JSON");

    assert_eq!(
        decoded["header"]["cwd"],
        Value::String("<workspace>".to_string())
    );
    let system_prompt = decoded["systemPrompt"]
        .as_str()
        .expect("systemPrompt string present");
    assert!(
        system_prompt.contains("<workspace>"),
        "expected workspace redaction in systemPrompt: {system_prompt}"
    );
    assert!(
        system_prompt.contains("[REDACTED]"),
        "expected secret redaction in systemPrompt: {system_prompt}"
    );
    assert!(
        !system_prompt.contains("sk-test-prompt99"),
        "secret leaked in systemPrompt: {system_prompt}"
    );
    assert!(
        !system_prompt.contains(workspace.to_string_lossy().as_ref()),
        "workspace path leaked in systemPrompt: {system_prompt}"
    );
    assert!(decoded["leafId"].as_str().is_some());
    assert_eq!(decoded["entries"].as_array().map(Vec::len), Some(5));
}
