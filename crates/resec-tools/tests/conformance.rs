//! OpenCode-parity conformance suite for all 20 active Phase P02 tools.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use resec_ai::sanitize_tool_schema_for_gemini;
use resec_sandbox::CancelToken;
use resec_tools::{
    aliased_tool_note, AgentMode, AgentProfile, EditTool, ErrorCode, ExaProvider, GlobTool,
    GrepTool, ListMcpResourcesTool, McpResource, McpResourceCatalog, McpResourceContent,
    McpResourcePart, McpResourceTemplate, ModelKind, ModelSpec, PatchTool, QuestionTool,
    ReadMcpResourceTool, ReadTool, ScheduleCreateTool, ScheduleDeleteTool, ScheduleListTool,
    SchedulePauseTool, ScheduleResumeTool, ScheduleStore, ShellTool, SkillCatalog, SkillTool,
    SsrfPolicy, SubagentManager, SubagentTool, TodoItem, TodoStatus, TodoStore, TodoTool, Tool,
    ToolContent, ToolContext, ToolRegistry, WebFetchTool, WebSearchError, WebSearchProvider,
    WebSearchResult, WebSearchSelection, WebSearchTool, WriteTool, MAX_GREP_LINE_CHARS,
    MAX_READ_LINES, MAX_RESPONSE_BYTES, MAX_SKILL_SCAN_DEPTH,
};
use serde::Deserialize;
use serde_json::{json, Value};
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const GOLDEN_MANIFEST_JSON: &str = include_str!("conformance/golden_tools.json");
const SAMPLE_TEXT: &str = include_str!("conformance/read/sample.txt");
const EXPECTED_READ_TEXT: &str = include_str!("conformance/read/expected_read.txt");
const SAMPLE_PATCH: &str = include_str!("conformance/patch/sample.patch");
const SAMPLE_HTML: &str = include_str!("conformance/webfetch/sample.html");
const SAMPLE_SKILL_MD: &str = include_str!("conformance/skill/demo/SKILL.md");
const SAMPLE_SKILL_HELPER: &str = include_str!("conformance/skill/demo/scripts/helper.txt");

#[derive(Debug, Deserialize)]
struct GoldenManifest {
    optional_feature_gated_tools: Vec<String>,
    aliases: BTreeMap<String, String>,
    tools: Vec<GoldenTool>,
}

#[derive(Debug, Deserialize)]
struct GoldenTool {
    id: String,
    required: Vec<String>,
    properties: Vec<String>,
    cancel_args: Value,
}

fn load_manifest() -> GoldenManifest {
    serde_json::from_str(GOLDEN_MANIFEST_JSON).expect("valid golden_tools.json manifest")
}

fn register_all_p02_tools(
    schedule_store: ScheduleStore,
    mcp_catalog: &Arc<McpResourceCatalog>,
    websearch: WebSearchTool,
) -> ToolRegistry {
    let mut registry = ToolRegistry::new();
    let provider: Arc<dyn resec_tools::McpResourceProvider> = Arc::clone(mcp_catalog) as _;
    let tools: Vec<Arc<dyn Tool>> = vec![
        Arc::new(ReadTool),
        Arc::new(WriteTool::new()),
        Arc::new(EditTool::new()),
        Arc::new(PatchTool::new()),
        Arc::new(GlobTool::new()),
        Arc::new(GrepTool::new()),
        Arc::new(ShellTool::new()),
        Arc::new(WebFetchTool::new()),
        Arc::new(websearch),
        Arc::new(TodoTool::new()),
        Arc::new(QuestionTool::new()),
        Arc::new(SkillTool::new()),
        Arc::new(SubagentTool::new()),
        Arc::new(ScheduleCreateTool::with_store(schedule_store.clone())),
        Arc::new(ScheduleListTool::with_store(schedule_store.clone())),
        Arc::new(SchedulePauseTool::with_store(schedule_store.clone())),
        Arc::new(ScheduleResumeTool::with_store(schedule_store.clone())),
        Arc::new(ScheduleDeleteTool::with_store(schedule_store)),
        Arc::new(ListMcpResourcesTool::with_provider(Arc::clone(&provider))),
        Arc::new(ReadMcpResourceTool::with_provider(provider)),
    ];
    for tool in tools {
        registry.register(tool);
    }
    registry
}

fn default_registry() -> ToolRegistry {
    let catalog = Arc::new(McpResourceCatalog::new());
    register_all_p02_tools(ScheduleStore::new(), &catalog, WebSearchTool::new())
}

fn ctx_for(dir: &Path) -> ToolContext {
    ToolContext::new(dir)
}

fn assert_no_forbidden_gemini_keywords(val: &Value, tool_id: &str, path: &str) {
    const FORBIDDEN: &[&str] = &[
        "$schema",
        "$id",
        "$anchor",
        "$dynamicAnchor",
        "$vocabulary",
        "$comment",
        "$defs",
        "definitions",
        "$ref",
        "additionalProperties",
        "patternProperties",
        "unevaluatedProperties",
        "oneOf",
        "const",
    ];
    match val {
        Value::Object(map) => {
            for (k, v) in map {
                assert!(
                    !FORBIDDEN.contains(&k.as_str()),
                    "tool '{tool_id}' sanitized schema retained forbidden keyword '{k}' at {path}"
                );
                let next = format!("{path}.{k}");
                assert_no_forbidden_gemini_keywords(v, tool_id, &next);
            }
        }
        Value::Array(arr) => {
            for (idx, item) in arr.iter().enumerate() {
                let next = format!("{path}[{idx}]");
                assert_no_forbidden_gemini_keywords(item, tool_id, &next);
            }
        }
        _ => {}
    }
}

#[derive(Clone)]
struct ScriptedResponse {
    status: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    delay: Option<Duration>,
}

async fn spawn_http_server(
    handler: impl Fn(String) -> ScriptedResponse + Send + Sync + 'static,
) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback test listener");
    let addr = listener.local_addr().expect("listener local addr");
    let handler = Arc::new(handler);
    let handle = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let h = Arc::clone(&handler);
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]).into_owned();
                let resp = h(req);
                if let Some(d) = resp.delay {
                    tokio::time::sleep(d).await;
                }
                let mut head = format!(
                    "HTTP/1.1 {}\r\nContent-Length: {}\r\nConnection: close\r\n",
                    resp.status,
                    resp.body.len()
                );
                for (k, v) in resp.headers {
                    let _ = write!(head, "{k}: {v}\r\n");
                }
                head.push_str("\r\n");
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(&resp.body).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (format!("http://{addr}"), handle)
}

#[derive(Clone)]
struct MockSearchProvider {
    id: &'static str,
    outcome: Arc<Mutex<Result<Vec<WebSearchResult>, WebSearchError>>>,
    calls: Arc<AtomicUsize>,
}

impl WebSearchProvider for MockSearchProvider {
    fn id(&self) -> &'static str {
        self.id
    }

    fn name(&self) -> &'static str {
        self.id
    }

    fn env_var(&self) -> &'static str {
        "MOCK_KEY"
    }

    fn search<'a>(
        &'a self,
        _query: &'a str,
        _api_key: Option<&'a str>,
        cancel: &'a CancelToken,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<WebSearchResult>, WebSearchError>> + Send + 'a>>
    {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(WebSearchError::cancelled(self.id));
            }
            self.calls.fetch_add(1, Ordering::SeqCst);
            self.outcome
                .lock()
                .expect("mock search outcome lock")
                .clone()
        })
    }
}

#[test]
fn registry_registers_exact_20_tools_aliases_and_feature_flags() {
    let manifest = load_manifest();
    let registry = default_registry();

    let registered_ids: Vec<String> = registry
        .list()
        .into_iter()
        .map(|t| t.id().to_string())
        .collect();
    let expected_ids: Vec<String> = manifest.tools.iter().map(|t| t.id.clone()).collect();
    assert_eq!(registered_ids.len(), 20);
    assert_eq!(registered_ids, expected_ids);

    let model_tools = registry.to_model_tools(None);
    assert_eq!(model_tools.len(), 20);

    for (alias, canonical) in &manifest.aliases {
        let resolved = registry.get(alias).expect("alias resolves");
        assert_eq!(resolved.id(), canonical);
    }

    if cfg!(not(feature = "image-generate")) {
        assert!(registry.get("image_generate").is_none());
        assert!(manifest
            .optional_feature_gated_tools
            .contains(&String::from("image_generate")));
    }
    if cfg!(not(feature = "artifact")) {
        assert!(registry.get("artifact").is_none());
        assert!(manifest
            .optional_feature_gated_tools
            .contains(&String::from("artifact")));
    }
}

#[test]
fn schemas_match_golden_and_pass_gemini_sanitizer() {
    let manifest = load_manifest();
    let registry = default_registry();

    for expected in &manifest.tools {
        let tool = registry.get(&expected.id).expect("registered tool");
        assert!(
            !tool.description().trim().is_empty(),
            "tool '{}' has empty description",
            expected.id
        );

        let schema = tool.parameters_schema();
        assert_eq!(
            schema.get("type").and_then(Value::as_str),
            Some("object"),
            "tool '{}' root schema must be object",
            expected.id
        );

        let raw_required: BTreeSet<String> = schema
            .get("required")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let expected_required: BTreeSet<String> = expected.required.iter().cloned().collect();
        assert_eq!(
            raw_required, expected_required,
            "required fields mismatch for tool '{}'",
            expected.id
        );

        let raw_props: BTreeSet<String> = schema
            .get("properties")
            .and_then(Value::as_object)
            .map(|obj| obj.keys().cloned().collect())
            .unwrap_or_default();
        let expected_props: BTreeSet<String> = expected.properties.iter().cloned().collect();
        assert_eq!(
            raw_props, expected_props,
            "property keys mismatch for tool '{}'",
            expected.id
        );

        let sanitized = sanitize_tool_schema_for_gemini(&schema);
        assert_eq!(
            sanitized.get("type").and_then(Value::as_str),
            Some("object"),
            "sanitized root schema must be object for '{}'",
            expected.id
        );
        let sanitized_props: BTreeSet<String> = sanitized
            .get("properties")
            .and_then(Value::as_object)
            .expect("sanitized schema must contain object properties")
            .keys()
            .cloned()
            .collect();
        assert_eq!(
            sanitized_props, raw_props,
            "sanitized properties drifted for '{}'",
            expected.id
        );
        assert_no_forbidden_gemini_keywords(&sanitized, &expected.id, "$");
    }
}

#[tokio::test]
async fn universal_cancellation_all_20_tools() {
    let manifest = load_manifest();
    let registry = default_registry();
    let dir = tempdir().expect("tempdir");

    for entry in &manifest.tools {
        let cancel = CancelToken::new();
        cancel.cancel();
        let ctx = ToolContext::new(dir.path()).with_cancel(cancel);
        let err = registry
            .execute(&entry.id, &ctx, entry.cancel_args.clone())
            .await
            .expect_err(&format!(
                "pre-cancelled token must abort tool '{}'",
                entry.id
            ));
        assert_eq!(
            err.code,
            ErrorCode::Cancelled,
            "tool '{}' returned {:?} instead of Cancelled",
            entry.id,
            err.code
        );
    }
}

#[tokio::test]
async fn read_write_edit_conformance() {
    let dir = tempdir().expect("tempdir");
    let ctx = ctx_for(dir.path());
    let registry = default_registry();

    let sample_text = SAMPLE_TEXT.replace("\r\n", "\n");
    registry
        .execute(
            "write",
            &ctx,
            json!({ "path": "sample.txt", "content": sample_text }),
        )
        .await
        .expect("write happy path");

    let read_out = registry
        .execute("read", &ctx, json!({ "path": "sample.txt" }))
        .await
        .expect("read happy path");
    let expected_read = EXPECTED_READ_TEXT.replace("\r\n", "\n");
    assert_eq!(read_out.first_text(), Some(expected_read.as_str()));

    let missing_err = registry
        .execute("read", &ctx, json!({ "path": "missing.txt" }))
        .await
        .expect_err("read missing file fails");
    assert_eq!(missing_err.code, ErrorCode::NotFound);

    fs::create_dir(dir.path().join("subdir")).expect("mkdir");
    let dir_write_err = registry
        .execute("write", &ctx, json!({ "path": "subdir", "content": "x" }))
        .await
        .expect_err("write to directory fails");
    assert_eq!(dir_write_err.code, ErrorCode::FileError);

    let many_lines: String = (1..=MAX_READ_LINES + 5).fold(String::new(), |mut acc, n| {
        let _ = writeln!(acc, "line-{n}");
        acc
    });
    fs::write(dir.path().join("big.txt"), many_lines).expect("write big.txt");
    let trunc_out = registry
        .execute("read", &ctx, json!({ "path": "big.txt" }))
        .await
        .expect("read truncated");
    let trunc_text = trunc_out.first_text().expect("text");
    assert!(trunc_text.contains("[Output truncated. Continue reading with offset: 2001]"));

    registry
        .execute(
            "edit",
            &ctx,
            json!({ "path": "sample.txt", "oldString": "beta", "newString": "BETA" }),
        )
        .await
        .expect("edit happy path");
    assert_eq!(
        fs::read_to_string(dir.path().join("sample.txt")).expect("read back"),
        "alpha\nBETA\ngamma\n"
    );

    let identical_err = registry
        .execute(
            "edit",
            &ctx,
            json!({ "path": "sample.txt", "oldString": "BETA", "newString": "BETA" }),
        )
        .await
        .expect_err("identical edit fails");
    assert_eq!(identical_err.code, ErrorCode::BadInput);
}

#[tokio::test]
async fn patch_glob_grep_conformance() {
    let parent = tempdir().expect("parent tempdir");
    let work = parent.path().join("work");
    let outside = parent.path().join("outside");
    fs::create_dir_all(&work).expect("create work");
    fs::create_dir_all(&outside).expect("create outside");
    fs::write(work.join("target.txt"), "line1\nold line\nline3\n").expect("seed target.txt");
    fs::write(outside.join("ext.rs"), "needle_outside\n").expect("seed ext.rs");

    let registry = default_registry();
    let ctx = ctx_for(&work);

    registry
        .execute("patch", &ctx, json!({ "patchText": SAMPLE_PATCH }))
        .await
        .expect("patch happy path");
    assert_eq!(
        fs::read_to_string(work.join("added.txt")).expect("added.txt"),
        "hello patch\n"
    );
    assert_eq!(
        fs::read_to_string(work.join("target.txt")).expect("target.txt"),
        "line1\nnew line\nline3\n"
    );

    let bad_patch = "*** Begin Patch\n*** Add File: rollback_only.txt\n+should_not_persist\n*** Delete File: nonexistent.txt\n*** End Patch";
    let patch_err = registry
        .execute("patch", &ctx, json!({ "patchText": bad_patch }))
        .await
        .expect_err("atomic rollback on delete failure");
    assert_eq!(patch_err.code, ErrorCode::FileError);
    assert!(!work.join("rollback_only.txt").exists());

    for i in 0..15 {
        fs::write(work.join(format!("item_{i:02}.log")), "x\n").expect("seed glob");
    }
    let glob_cap = registry
        .execute("glob", &ctx, json!({ "pattern": "*.log", "limit": 5 }))
        .await
        .expect("glob limit");
    assert!(glob_cap
        .first_text()
        .expect("glob text")
        .contains("showing first 5 results"));

    let outside_glob = registry
        .execute(
            "glob",
            &ctx,
            json!({ "pattern": "*.rs", "path": outside.to_string_lossy() }),
        )
        .await
        .expect("outside glob renders .. relative");
    let entries_json = outside_glob
        .details
        .as_ref()
        .and_then(|d| d.get("entries"))
        .expect("glob entries");
    assert!(entries_json.to_string().contains("../outside/ext.rs"));

    let missing_glob = registry
        .execute(
            "glob",
            &ctx,
            json!({ "pattern": "*", "path": "no_such_dir" }),
        )
        .await
        .expect_err("missing dir error");
    assert_eq!(missing_glob.code, ErrorCode::FileError);

    let long_line = format!("hit {}", "a".repeat(MAX_GREP_LINE_CHARS + 40));
    fs::write(work.join("long.txt"), long_line).expect("write long.txt");
    let grep_out = registry
        .execute(
            "grep",
            &ctx,
            json!({ "pattern": "hit", "include": "long.txt" }),
        )
        .await
        .expect("grep line clip");
    assert!(grep_out.first_text().expect("grep text").contains("..."));

    let bad_regex = registry
        .execute("grep", &ctx, json!({ "pattern": "[unclosed" }))
        .await
        .expect_err("invalid regex fails");
    assert_eq!(bad_regex.code, ErrorCode::BadInput);
}

#[tokio::test]
async fn shell_tool_conformance() {
    let dir = tempdir().expect("tempdir");
    let ctx = ctx_for(dir.path());
    let mut registry = default_registry();
    registry.register(Arc::new(ShellTool::new().with_limits(2, 64)));

    let ok_out = registry
        .execute("shell", &ctx, json!({ "command": "echo conformance-ok" }))
        .await
        .expect("shell echo");
    assert!(ok_out.all_text().contains("conformance-ok"));

    let alias_out = registry
        .execute("bash", &ctx, json!({ "command": "echo via-alias" }))
        .await
        .expect("bash alias resolves to shell");
    let alias_text = alias_out.all_text();
    assert!(alias_text.contains("via-alias"));
    assert!(alias_text.contains(&aliased_tool_note("bash", "shell")));

    let scan_err = registry
        .execute("shell", &ctx, json!({ "command": "echo 'unterminated" }))
        .await
        .expect_err("scanner rejects malformed quoting");
    assert_eq!(scan_err.code, ErrorCode::BadInput);

    let workdir_err = registry
        .execute(
            "shell",
            &ctx,
            json!({ "command": "echo ok", "workdir": "does_not_exist_dir" }),
        )
        .await
        .expect_err("missing workdir rejected");
    assert_eq!(workdir_err.code, ErrorCode::NotFound);

    let spill_cmd = "echo l1 && echo l2 && echo l3 && echo l4_long_output_payload_for_spill";
    let spill_out = registry
        .execute("shell", &ctx, json!({ "command": spill_cmd }))
        .await
        .expect("shell large output truncates/spills");
    let spill_details = spill_out.details.expect("shell details");
    assert_eq!(spill_details.get("truncated"), Some(&Value::Bool(true)));
    let spill_path = PathBuf::from(
        spill_details
            .get("outputPath")
            .and_then(Value::as_str)
            .expect("outputPath"),
    );
    assert!(spill_path.exists());
    let _ = fs::remove_file(spill_path);
}

#[tokio::test]
async fn webfetch_tool_conformance() {
    let dir = tempdir().expect("tempdir");
    let policy = SsrfPolicy::new();
    let (base_url, handle) = spawn_http_server(|req| {
        let first_line = req.lines().next().unwrap_or("");
        if first_line.contains("/redirect-ssrf") {
            ScriptedResponse {
                status: String::from("302 Found"),
                headers: vec![(
                    String::from("Location"),
                    String::from("http://169.254.169.254/latest/meta-data/"),
                )],
                body: Vec::new(),
                delay: None,
            }
        } else if first_line.contains("/oversize") {
            ScriptedResponse {
                status: String::from("200 OK"),
                headers: vec![(String::from("Content-Type"), String::from("text/plain"))],
                body: vec![b'x'; MAX_RESPONSE_BYTES + 64],
                delay: None,
            }
        } else if first_line.contains("/slow") {
            ScriptedResponse {
                status: String::from("200 OK"),
                headers: vec![(String::from("Content-Type"), String::from("text/plain"))],
                body: b"late".to_vec(),
                delay: Some(Duration::from_millis(400)),
            }
        } else {
            ScriptedResponse {
                status: String::from("200 OK"),
                headers: vec![(String::from("Content-Type"), String::from("text/html"))],
                body: SAMPLE_HTML.as_bytes().to_vec(),
                delay: None,
            }
        }
    })
    .await;

    let mut registry = default_registry();
    registry.register(Arc::new(WebFetchTool::new().with_ssrf_policy(policy)));
    let ctx = ctx_for(dir.path());

    let ok_out = registry
        .execute(
            "webfetch",
            &ctx,
            json!({ "url": format!("{base_url}/page") }),
        )
        .await
        .expect("webfetch html->markdown");
    let md = ok_out.first_text().expect("markdown text");
    assert!(md.contains("Conformance Title"));
    assert!(!md.contains("window.ignored"));

    let scheme_err = registry
        .execute("webfetch", &ctx, json!({ "url": "file:///etc/passwd" }))
        .await
        .expect_err("non-http rejected");
    assert_eq!(scheme_err.code, ErrorCode::BadInput);

    for blocked in [
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        &format!("{base_url}/redirect-ssrf"),
    ] {
        let ssrf_err = registry
            .execute("webfetch", &ctx, json!({ "url": blocked }))
            .await
            .expect_err(&format!("SSRF must block {blocked}"));
        assert_eq!(ssrf_err.code, ErrorCode::NoPermission);
    }

    let denied_ctx = ToolContext::new(dir.path())
        .with_metadata(json!({ "deniedUrls": [format!("{base_url}/*")] }));
    let denied_err = registry
        .execute(
            "webfetch",
            &denied_ctx,
            json!({ "url": format!("{base_url}/page") }),
        )
        .await
        .expect_err("deniedUrls blocks prefix");
    assert_eq!(denied_err.code, ErrorCode::NoPermission);

    let over_err = registry
        .execute(
            "webfetch",
            &ctx,
            json!({ "url": format!("{base_url}/oversize") }),
        )
        .await
        .expect_err("5 MiB response cap");
    assert_eq!(over_err.code, ErrorCode::OverLimit);

    let timeout_err = registry
        .execute(
            "webfetch",
            &ctx,
            json!({ "url": format!("{base_url}/slow"), "timeout": 0.05 }),
        )
        .await
        .expect_err("timeout expires");
    assert_eq!(timeout_err.code, ErrorCode::TimedOut);

    handle.abort();
}

#[tokio::test]
async fn websearch_tool_conformance() {
    let dir = tempdir().expect("tempdir");
    let ctx = ctx_for(dir.path());
    let (base_url, handle) = spawn_http_server(|req| {
        if req.contains("oversize") {
            let body = vec![b'y'; 300 * 1024];
            ScriptedResponse {
                status: String::from("200 OK"),
                headers: vec![(String::from("Content-Type"), String::from("application/json"))],
                body,
                delay: None,
            }
        } else {
            let payload = json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "content": [{
                        "type": "text",
                        "text": "Title: ReSec Conformance\nURL: https://example.com/conformance\nText: Verified MCP response"
                    }]
                }
            });
            ScriptedResponse {
                status: String::from("200 OK"),
                headers: vec![(String::from("Content-Type"), String::from("application/json"))],
                body: serde_json::to_vec(&payload).expect("serialize mcp"),
                delay: None,
            }
        }
    })
    .await;

    let mut registry = ToolRegistry::new();
    registry.register(Arc::new(WebSearchTool::with_providers(vec![Arc::new(
        ExaProvider::new().with_endpoint(format!("{base_url}/mcp")),
    )])));
    let ok_out = registry
        .execute("websearch", &ctx, json!({ "query": "rust conformance" }))
        .await
        .expect("exa mcp happy path");
    assert!(ok_out
        .first_text()
        .expect("search text")
        .contains("https://example.com/conformance"));

    let over_err = registry
        .execute("websearch", &ctx, json!({ "query": "oversize" }))
        .await
        .expect_err("256 KiB MCP response cap");
    assert_eq!(over_err.code, ErrorCode::ProgramFailed);

    let rate_limited = Arc::new(MockSearchProvider {
        id: "p1",
        outcome: Arc::new(Mutex::new(Err(WebSearchError::http(
            "p1",
            429,
            Some(60_000),
            "rate limited",
        )))),
        calls: Arc::new(AtomicUsize::new(0)),
    });
    let fallback = Arc::new(MockSearchProvider {
        id: "p2",
        outcome: Arc::new(Mutex::new(Ok(vec![WebSearchResult {
            url: String::from("https://fallback.example/hit"),
            title: Some(String::from("Fallback")),
            content: Some(String::from("Recovered from 429")),
            published_ms: None,
            published_iso: None,
        }]))),
        calls: Arc::new(AtomicUsize::new(0)),
    });
    let failover_tool = WebSearchTool::with_providers(vec![rate_limited.clone(), fallback.clone()])
        .with_selection(WebSearchSelection::Random);
    let failover_out = failover_tool
        .run(&ctx, json!({ "query": "failover test" }))
        .await
        .expect("429 cooldown failover succeeds");
    assert!(failover_out
        .first_text()
        .expect("fallback text")
        .contains("https://fallback.example/hit"));

    let disabled =
        WebSearchTool::with_providers(vec![]).with_selection(WebSearchSelection::Disabled);
    let disabled_err = disabled
        .run(&ctx, json!({ "query": "x" }))
        .await
        .expect_err("disabled returns NoPermission");
    assert_eq!(disabled_err.code, ErrorCode::NoPermission);

    handle.abort();
}

#[tokio::test]
async fn todo_and_question_conformance() {
    let dir = tempdir().expect("tempdir");
    let store = TodoStore::new();
    let mut registry = default_registry();
    registry.register(Arc::new(TodoTool::with_store(store.clone())));

    let updates = Arc::new(AtomicUsize::new(0));
    let updates_ref = Arc::clone(&updates);
    let ctx = ToolContext::new(dir.path())
        .with_metadata(json!({ "sessionID": "s-todo" }))
        .with_update_handler(Arc::new(move |_| {
            updates_ref.fetch_add(1, Ordering::SeqCst);
        }));

    let todo_out = registry
        .execute(
            "todowrite",
            &ctx,
            json!({
                "todos": [
                    { "content": "Run matrix", "status": "in_progress" },
                    { "content": "Ship P02", "status": "pending" }
                ]
            }),
        )
        .await
        .expect("todowrite happy path");
    assert!(todo_out
        .first_text()
        .expect("summary")
        .contains("In progress: \"Run matrix\""));
    assert_eq!(updates.load(Ordering::SeqCst), 1);
    assert_eq!(
        store.get("s-todo"),
        vec![
            TodoItem {
                content: String::from("Run matrix"),
                status: TodoStatus::InProgress
            },
            TodoItem {
                content: String::from("Ship P02"),
                status: TodoStatus::Pending
            },
        ]
    );

    let bad_todo = registry
        .execute(
            "todowrite",
            &ctx,
            json!({ "todos": [{ "content": "Bad", "status": "invalid_state" }] }),
        )
        .await
        .expect_err("invalid status fails");
    assert_eq!(bad_todo.code, ErrorCode::BadInput);

    let q_ctx = ToolContext::new(dir.path()).with_metadata(json!({
        "questionAnswers": [["Rust"]]
    }));
    let q_out = registry
        .execute(
            "question",
            &q_ctx,
            json!({
                "questions": [{
                    "question": "Language?",
                    "header": "Lang",
                    "options": [{ "label": "Rust", "description": "Safe" }]
                }]
            }),
        )
        .await
        .expect("question metadata answer");
    assert!(q_out
        .first_text()
        .expect("q answer")
        .contains("\"Language?\"=\"Rust\""));

    let empty_q = registry
        .execute("question", &q_ctx, json!({ "questions": [] }))
        .await
        .expect_err("empty questions fails");
    assert_eq!(empty_q.code, ErrorCode::BadInput);

    let dismissed_ctx = ToolContext::new(dir.path()).with_metadata(json!({
        "questionCancelled": "Dismissed by user"
    }));
    let dismissed_err = registry
        .execute(
            "question",
            &dismissed_ctx,
            json!({
                "questions": [{
                    "question": "Proceed?",
                    "header": "Go",
                    "options": [{ "label": "Yes", "description": "Continue" }]
                }]
            }),
        )
        .await
        .expect_err("dismissed returns Cancelled");
    assert_eq!(dismissed_err.code, ErrorCode::Cancelled);
}

#[tokio::test]
async fn skill_tool_conformance() {
    let dir = tempdir().expect("tempdir");
    let skill_dir = dir.path().join(".resec").join("skills").join("demo");
    fs::create_dir_all(skill_dir.join("scripts")).expect("create skill dirs");
    fs::create_dir_all(skill_dir.join("node_modules")).expect("create ignored dir");
    fs::write(skill_dir.join("SKILL.md"), SAMPLE_SKILL_MD).expect("write SKILL.md");
    fs::write(
        skill_dir.join("scripts").join("helper.txt"),
        SAMPLE_SKILL_HELPER,
    )
    .expect("write helper.txt");
    fs::write(skill_dir.join("node_modules").join("ignored.js"), "x").expect("write ignored");

    let mut deep_path = dir.path().join(".resec").join("skills");
    for idx in 0..=(MAX_SKILL_SCAN_DEPTH + 1) {
        deep_path = deep_path.join(format!("d{idx}"));
    }
    fs::create_dir_all(&deep_path).expect("create too-deep dir");
    fs::write(
        deep_path.join("SKILL.md"),
        "---\nname: too-deep\n---\ntoo deep body",
    )
    .expect("write deep skill");

    let catalog = SkillCatalog::new();
    let mut registry = default_registry();
    registry.register(Arc::new(SkillTool::with_catalog(catalog)));
    let ctx = ctx_for(dir.path());

    let skill_out = registry
        .execute("skill", &ctx, json!({ "id": "demo" }))
        .await
        .expect("load demo skill");
    let skill_text = skill_out.first_text().expect("skill text");
    assert!(skill_text.contains("Follow the demo skill steps carefully."));
    assert!(skill_text.contains("helper.txt"));
    assert!(!skill_text.contains("ignored.js"));

    for unknown in ["missing-skill", "too-deep"] {
        let not_found = registry
            .execute("skill", &ctx, json!({ "id": unknown }))
            .await
            .expect_err(&format!("skill '{unknown}' should not load"));
        assert_eq!(not_found.code, ErrorCode::NotFound);
    }
}

#[tokio::test]
async fn subagent_tool_conformance() {
    let dir = tempdir().expect("tempdir");
    let manager = SubagentManager::new()
        .with_default_agents()
        .with_max_concurrent(Some(1));
    manager.register_agent(AgentProfile {
        id: String::from("build"),
        name: String::from("build"),
        mode: AgentMode::Primary,
        model: None,
    });
    manager.register_model(ModelSpec {
        provider_id: String::from("anthropic"),
        model_id: String::from("claude-sonnet-4"),
        kind: ModelKind::Chat,
        variants: vec![],
    });
    let mut registry = default_registry();
    registry.register(Arc::new(SubagentTool::with_manager(manager)));

    let parent_a = ToolContext::new(dir.path()).with_metadata(json!({ "sessionID": "parent-a" }));
    let spawn_out = registry
        .execute(
            "subagent",
            &parent_a,
            json!({
                "agent": "explore",
                "description": "Scan repo",
                "prompt": "Find tests",
                "model": "anthropic/claude-sonnet-4"
            }),
        )
        .await
        .expect("subagent spawn");
    let child_id = spawn_out
        .details
        .as_ref()
        .and_then(|d| d.get("sessionID"))
        .and_then(Value::as_str)
        .expect("child sessionID")
        .to_string();

    let cap_err = registry
        .execute(
            "subagent",
            &parent_a,
            json!({ "agent": "explore", "description": "Second", "prompt": "Blocked by cap" }),
        )
        .await
        .expect_err("max_concurrent=1 enforced");
    assert_eq!(cap_err.code, ErrorCode::OverLimit);

    let parent_b = ToolContext::new(dir.path()).with_metadata(json!({ "sessionID": "parent-b" }));
    let cross_err = registry
        .execute(
            "subagent",
            &parent_b,
            json!({
                "agent": "explore",
                "description": "Hijack",
                "prompt": "Cross-session",
                "sessionID": child_id
            }),
        )
        .await
        .expect_err("cross-parent continuation blocked");
    assert_eq!(cross_err.code, ErrorCode::NoPermission);

    let primary_err = registry
        .execute(
            "subagent",
            &parent_a,
            json!({ "agent": "build", "description": "Primary", "prompt": "Should fail" }),
        )
        .await
        .expect_err("primary agent disallowed");
    assert_eq!(primary_err.code, ErrorCode::BadInput);
}

#[tokio::test]
async fn schedule_tools_conformance() {
    let dir = tempdir().expect("tempdir");
    let schedule_store = ScheduleStore::new();
    let mcp_catalog = Arc::new(McpResourceCatalog::new());
    let registry =
        register_all_p02_tools(schedule_store.clone(), &mcp_catalog, WebSearchTool::new());
    let sess_a = ToolContext::new(dir.path()).with_metadata(json!({ "sessionID": "sess-a" }));
    let sess_b = ToolContext::new(dir.path()).with_metadata(json!({ "sessionID": "sess-b" }));

    let created = registry
        .execute(
            "schedule_create",
            &sess_a,
            json!({ "name": "poll", "when": { "every": "60 seconds" }, "prompt": "ping" }),
        )
        .await
        .expect("schedule_create");
    let sched_id = created
        .details
        .as_ref()
        .and_then(|d| d.get("id"))
        .and_then(Value::as_str)
        .expect("schedule id")
        .to_string();

    let list_a = registry
        .execute("schedule_list", &sess_a, json!({}))
        .await
        .expect("schedule_list");
    assert!(list_a.first_text().expect("list").contains(&sched_id));

    let cross_pause = registry
        .execute("schedule_pause", &sess_b, json!({ "id": sched_id }))
        .await
        .expect_err("cross-session pause rejected");
    assert_eq!(cross_pause.code, ErrorCode::NotFound);

    registry
        .execute("schedule_pause", &sess_a, json!({ "id": sched_id }))
        .await
        .expect("schedule_pause");
    registry
        .execute("schedule_resume", &sess_a, json!({ "id": sched_id }))
        .await
        .expect("schedule_resume");
    registry
        .execute("schedule_delete", &sess_a, json!({ "id": sched_id }))
        .await
        .expect("schedule_delete");

    let min_interval_err = registry
        .execute(
            "schedule_create",
            &sess_a,
            json!({ "when": { "every": "10 seconds" }, "prompt": "too fast" }),
        )
        .await
        .expect_err("unconditioned <60s rejected");
    assert_eq!(min_interval_err.code, ErrorCode::BadInput);

    schedule_store.set_enabled(false);
    let disabled_err = registry
        .execute("schedule_list", &sess_a, json!({}))
        .await
        .expect_err("disabled store rejected");
    assert_eq!(disabled_err.code, ErrorCode::NoPermission);
}

#[tokio::test]
async fn mcp_resource_tools_conformance() {
    let dir = tempdir().expect("tempdir");
    let mcp_catalog = Arc::new(McpResourceCatalog::new());
    mcp_catalog.add_server(
        "docs",
        vec![McpResource {
            server: String::from("docs"),
            uri: String::from("docs://readme"),
            name: String::from("README"),
            description: None,
            mime_type: Some(String::from("text/plain")),
        }],
        vec![McpResourceTemplate {
            server: String::from("docs"),
            uri_template: String::from("docs://item/{id}"),
            name: String::from("Item"),
            description: None,
            mime_type: None,
        }],
    );
    mcp_catalog.put_content(
        "docs",
        "docs://readme",
        McpResourceContent {
            contents: vec![
                McpResourcePart::Text {
                    uri: String::from("docs://readme"),
                    text: String::from("hello mcp docs"),
                    mime_type: Some(String::from("text/plain")),
                },
                McpResourcePart::Blob {
                    uri: String::from("docs://img.png"),
                    blob: String::from("iVBORw0KGgo="),
                    mime_type: Some(String::from("image/png")),
                },
            ],
        },
    );

    let registry = register_all_p02_tools(ScheduleStore::new(), &mcp_catalog, WebSearchTool::new());
    let ctx = ctx_for(dir.path());

    let mcp_list = registry
        .execute("list_mcp_resources", &ctx, json!({ "server": "docs" }))
        .await
        .expect("list_mcp_resources");
    assert!(mcp_list
        .first_text()
        .expect("mcp list")
        .contains("docs://readme"));

    let mcp_read = registry
        .execute(
            "read_mcp_resource",
            &ctx,
            json!({ "server": "docs", "uri": "docs://readme" }),
        )
        .await
        .expect("read_mcp_resource");
    assert!(mcp_read.all_text().contains("hello mcp docs"));
    assert!(mcp_read
        .content
        .iter()
        .any(|p| matches!(p, ToolContent::Image { mime_type, .. } if mime_type == "image/png")));

    let missing_mcp = registry
        .execute(
            "read_mcp_resource",
            &ctx,
            json!({ "server": "unknown", "uri": "docs://readme" }),
        )
        .await
        .expect_err("unknown server returns NotFound");
    assert_eq!(missing_mcp.code, ErrorCode::NotFound);
}
