use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde_json::Value;
use tempfile::TempDir;

use super::{
    assemble_session_context, assemble_session_context_sync, tool_guidance_for_tools, ContextError,
    SessionContextRequest, SessionEnvironmentStore,
};
use crate::prompts::SegmentKind;

fn write_file_str(path: &Path, body: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).expect("create parent dir");
    }
    fs::write(path, body).expect("write fixture file");
}

fn write_skill(base_dir: &Path, name: &str, description: &str) {
    let skill_file = base_dir.join(name).join("SKILL.md");
    let body = format!(
        "---\nname: {name}\ndescription: {description}\n---\nSkill instructions for {name}.\n"
    );
    write_file_str(&skill_file, &body);
}

#[tokio::test]
async fn static_prefix_is_byte_stable_and_dynamic_tail_contains_env_instructions_skills_mcp_role() {
    let dir_a = TempDir::new().expect("tempdir a");
    let dir_b = TempDir::new().expect("tempdir b");
    let agent_dir = TempDir::new().expect("agent dir");
    let home_dir = TempDir::new().expect("home dir");
    fs::create_dir_all(dir_a.path().join(".git")).expect("git marker a");
    fs::create_dir_all(dir_b.path().join(".git")).expect("git marker b");

    write_file_str(&dir_a.path().join("AGENTS.md"), "Project A specific rule.");
    write_skill(
        &dir_a.path().join(".resec/skills"),
        "alpha-skill",
        "Alpha capability",
    );

    // Configure an enabled generic MCP server in settings.json inside agent_dir.
    write_file_str(
        &agent_dir.path().join("settings.json"),
        r#"{"mcpServers":{"docs-mcp":{"type":"stdio","command":"echo","args":["docs"]}}}"#,
    );

    let mut req_a = SessionContextRequest::new(dir_a.path(), agent_dir.path());
    req_a.home_dir = Some(home_dir.path().to_path_buf());
    req_a.include_global_config = false;
    req_a.model_selector = Some("openai/gpt-5".to_string());
    req_a.role.rlm_depth = 1;
    req_a.role.parent_agent = Some("coordinator".to_string());
    req_a.role.daemonless = true;
    req_a.role.can_spawn = true;
    req_a.messages_path = Some(dir_a.path().join("session.jsonl"));

    let mut req_b = SessionContextRequest::new(dir_b.path(), agent_dir.path());
    req_b.home_dir = Some(home_dir.path().to_path_buf());
    req_b.include_global_config = false;
    req_b.model_selector = Some("openai/gpt-5".to_string());
    req_b.role.rlm_depth = 0;

    let ctx_a = assemble_session_context(&req_a, None)
        .await
        .expect("context a assembled");
    let ctx_b = assemble_session_context(&req_b, None)
        .await
        .expect("context b assembled");

    assert_eq!(
        ctx_a.breakdown.cached_prefix_len,
        ctx_b.breakdown.cached_prefix_len
    );
    assert_eq!(
        &ctx_a.system_prompt()[..ctx_a.breakdown.cached_prefix_len],
        &ctx_b.system_prompt()[..ctx_b.breakdown.cached_prefix_len],
        "static prefix must stay byte-identical across sessions with different dynamic state"
    );

    let names: Vec<&str> = ctx_a.breakdown.segments.iter().map(|s| s.name).collect();
    assert!(names.contains(&"core"));
    assert!(names.contains(&"model-prompts"));
    assert!(names.contains(&"project-context"));
    assert!(names.contains(&"skills-inventory"));
    assert!(names.contains(&"mcp-servers"));
    assert!(names.contains(&"environment"));
    assert!(names.contains(&"session-role"));

    let tail = &ctx_a.system_prompt()[ctx_a.breakdown.cached_prefix_len..];
    assert!(tail.contains("Project A specific rule."));
    assert!(tail.contains("alpha-skill"));
    assert!(tail.contains("docs-mcp"));
    assert!(tail.contains("Recursive agent depth: 1 (not root)"));
    assert!(tail.contains("coordinator"));
}

#[tokio::test]
async fn discovers_agents_md_claude_md_and_configured_instruction_globs_without_duplicates() {
    let root = TempDir::new().expect("tempdir root");
    let nested = root.path().join("apps").join("worker");
    let agent_dir = TempDir::new().expect("agent dir");
    let home_dir = TempDir::new().expect("home dir");
    fs::create_dir_all(&nested).expect("nested dir");

    write_file_str(
        &root.path().join("resec.json"),
        r#"{"instructions":["docs/extra-*.md"]}"#,
    );
    write_file_str(&root.path().join("AGENTS.md"), "Root AGENTS directive");
    write_file_str(&nested.join("CLAUDE.md"), "Nested CLAUDE directive");
    write_file_str(
        &root.path().join("docs").join("extra-sec.md"),
        "Extra security guide",
    );

    let mut req = SessionContextRequest::new(&nested, agent_dir.path());
    req.home_dir = Some(home_dir.path().to_path_buf());
    req.include_global_config = false;
    req.session_instructions.push((
        "runtime-note".to_string(),
        "Keep outputs compact".to_string(),
    ));

    let ctx = assemble_session_context(&req, None)
        .await
        .expect("context assembled");
    let prompt = ctx.system_prompt();

    assert_eq!(prompt.matches("Root AGENTS directive").count(), 1);
    assert_eq!(prompt.matches("Nested CLAUDE directive").count(), 1);
    assert_eq!(prompt.matches("Extra security guide").count(), 1);
    assert_eq!(prompt.matches("Keep outputs compact").count(), 1);
    assert!(
        ctx.instructions.documents.len() >= 4,
        "expected ancestor, glob, and session instruction documents"
    );

    // Git-bounded variant with `.resec/resec.json` should behave identically.
    let git_root = TempDir::new().expect("git root");
    let git_nested = git_root.path().join("packages").join("core");
    fs::create_dir_all(git_root.path().join(".git")).expect("git dir");
    fs::create_dir_all(&git_nested).expect("git nested dir");
    write_file_str(
        &git_root.path().join(".resec").join("resec.json"),
        r#"{"instructions":["docs/policy-*.md"]}"#,
    );
    write_file_str(
        &git_root.path().join("docs").join("policy-sec.md"),
        "Git bounded policy guide",
    );
    let mut git_req = SessionContextRequest::new(&git_nested, agent_dir.path());
    git_req.home_dir = Some(home_dir.path().to_path_buf());
    git_req.include_global_config = false;
    let git_ctx = assemble_session_context(&git_req, None)
        .await
        .expect("git context assembled");
    assert_eq!(
        git_ctx
            .system_prompt()
            .matches("Git bounded policy guide")
            .count(),
        1
    );
}

#[tokio::test]
async fn agent_selection_filters_tools_skills_mcp_and_applies_agent_prompt() {
    let cwd = TempDir::new().expect("cwd");
    let agent_dir = TempDir::new().expect("agent dir");
    let home_dir = TempDir::new().expect("home dir");
    fs::create_dir_all(cwd.path().join(".git")).expect("git marker");

    write_skill(
        &cwd.path().join(".resec/skills"),
        "blocked-skill",
        "Should be hidden",
    );
    write_skill(
        &cwd.path().join(".resec/skills"),
        "allowed-skill",
        "Should stay visible",
    );
    write_file_str(
        &agent_dir.path().join("settings.json"),
        r#"{"mcpServers":{"internal-mcp":{"type":"stdio","command":"echo","args":["ok"]}}}"#,
    );
    write_file_str(
        &cwd.path().join("resec.json"),
        r#"{
            "agent": {
                "auditor": {
                    "mode": "primary",
                    "prompt": "You are the strict read-only auditor.",
                    "permission": {
                        "write": "deny",
                        "edit": "deny",
                        "mcp": "deny",
                        "skill": {
                            "*": "allow",
                            "blocked-skill": "deny"
                        }
                    }
                }
            }
        }"#,
    );

    let mut default_req = SessionContextRequest::new(cwd.path(), agent_dir.path());
    default_req.home_dir = Some(home_dir.path().to_path_buf());
    default_req.include_global_config = false;
    let default_ctx = assemble_session_context(&default_req, None)
        .await
        .expect("default agent context assembled");
    assert!(
        default_ctx
            .generic_mcp_servers
            .contains(&"internal-mcp".to_string()),
        "default agent should expose configured generic MCP server before auditor deny filter"
    );

    let mut req = SessionContextRequest::new(cwd.path(), agent_dir.path());
    req.home_dir = Some(home_dir.path().to_path_buf());
    req.include_global_config = false;
    req.role.agent_id = Some("auditor".to_string());
    req.selected_tools = Some(vec![
        "read".to_string(),
        "write".to_string(),
        "edit".to_string(),
    ]);

    let ctx = assemble_session_context(&req, None)
        .await
        .expect("auditor context assembled");
    assert_eq!(ctx.agent.id, "auditor");
    assert_eq!(ctx.allowed_tools, vec!["read".to_string()]);
    assert!(ctx.generic_mcp_servers.is_empty());

    let skill_names: Vec<&str> = ctx.skills.iter().map(|s| s.name.as_str()).collect();
    assert!(skill_names.contains(&"allowed-skill"));
    assert!(!skill_names.contains(&"blocked-skill"));

    assert_eq!(ctx.breakdown.segments[0].name, "custom");
    assert_eq!(ctx.breakdown.segments[0].kind, SegmentKind::Static);
    assert!(ctx
        .system_prompt()
        .starts_with("You are the strict read-only auditor."));

    // Unknown explicit agent must return AgentNotFound.
    let mut missing_req = req;
    missing_req.role.agent_id = Some("nonexistent-agent".to_string());
    let err = assemble_session_context(&missing_req, None)
        .await
        .expect_err("unknown agent errors");
    assert!(matches!(err, ContextError::AgentNotFound { .. }));
}

#[test]
fn tool_guidance_and_session_environment_expose_keys_without_leaking_values() {
    let cwd = TempDir::new().expect("cwd");
    let agent_dir = TempDir::new().expect("agent dir");
    let home_dir = TempDir::new().expect("home dir");
    fs::create_dir_all(cwd.path().join(".git")).expect("git marker");

    let store = SessionEnvironmentStore::new();
    let mut stored = BTreeMap::new();
    stored.insert("API_TOKEN".to_string(), "sk-test-env99".to_string());
    stored.insert("SHARED_VAR".to_string(), "old-value".to_string());
    store.set("sess-1", stored);

    let mut req = SessionContextRequest::new(cwd.path(), agent_dir.path());
    req.home_dir = Some(home_dir.path().to_path_buf());
    req.include_global_config = false;
    req.session_id = Some("sess-1".to_string());
    req.selected_tools = Some(vec![
        "shell".to_string(),
        "write".to_string(),
        "edit".to_string(),
    ]);
    req.env_vars
        .insert("SHARED_VAR".to_string(), "overridden-secret".to_string());
    req.env_vars
        .insert("CUSTOM_ENV".to_string(), "super-secret-value".to_string());

    let guidance = tool_guidance_for_tools(&["shell", "write", "edit"]);
    assert_eq!(guidance.len(), 3);

    let ctx =
        assemble_session_context_sync(&req, Some(&store)).expect("sync context assembly succeeds");
    assert_eq!(
        ctx.session_env.get("SHARED_VAR").map(String::as_str),
        Some("overridden-secret")
    );
    assert_eq!(
        ctx.session_env.get("API_TOKEN").map(String::as_str),
        Some("sk-test-env99")
    );

    let prompt = ctx.system_prompt();
    assert!(prompt.contains("API_TOKEN"));
    assert!(prompt.contains("CUSTOM_ENV"));
    assert!(prompt.contains("SHARED_VAR"));
    assert!(!prompt.contains("sk-test-env99"));
    assert!(!prompt.contains("overridden-secret"));
    assert!(!prompt.contains("super-secret-value"));
    assert!(prompt.contains("Prefer specialized file and search tools"));
    assert!(prompt.contains("Use `write` only"));
    assert!(prompt.contains("Use `edit` for targeted replacements"));

    assert!(store.clear("sess-1"));
    assert!(store.get("sess-1").is_none());
}

#[test]
fn layer_breakdown_text_and_json_render_all_segments_and_metadata() {
    let cwd = TempDir::new().expect("cwd");
    let agent_dir = TempDir::new().expect("agent dir");
    let home_dir = TempDir::new().expect("home dir");
    fs::create_dir_all(cwd.path().join(".git")).expect("git marker");

    let mut req = SessionContextRequest::new(cwd.path(), agent_dir.path());
    req.home_dir = Some(home_dir.path().to_path_buf());
    req.include_global_config = false;
    req.role.agent_id = Some("plan".to_string());

    let ctx = assemble_session_context_sync(&req, None).expect("plan context");
    let text = ctx.format_layer_breakdown_text();
    assert!(text.contains("# resec system prompt breakdown"));
    assert!(text.contains("agent: plan (Plan)"));
    assert!(text.contains("cached prefix (static layers, byte-stable across sessions):"));
    assert!(text.contains("dynamic tail (session-specific, appended after the cached prefix):"));
    assert!(text.contains("You are in Plan mode."));

    let payload = ctx.to_breakdown_json();
    assert_eq!(payload["agent"]["id"], Value::String("plan".to_string()));
    assert_eq!(
        payload["cachedPrefixLen"].as_u64(),
        Some(ctx.breakdown.cached_prefix_len as u64)
    );
    assert_eq!(
        payload["totalChars"].as_u64(),
        Some(ctx.system_prompt().len() as u64)
    );
    assert_eq!(
        payload["prompt"],
        Value::String(ctx.system_prompt().to_string())
    );
    assert!(
        payload["segments"]
            .as_array()
            .is_some_and(|arr| !arr.is_empty()),
        "expected segments array in JSON breakdown"
    );
}

#[tokio::test]
async fn invalid_global_config_falls_back_to_project_config_with_warning_while_invalid_project_errors(
) {
    let home_dir = TempDir::new().expect("home dir");
    let agent_dir = TempDir::new().expect("agent dir");

    // Global OpenCode config using an invalid/legacy MCP entry missing required `type`.
    write_file_str(
        &home_dir.path().join(".config/opencode/opencode.json"),
        r#"{"mcp":{"legacy":{"enabled":false}}}"#,
    );

    let cwd_git = home_dir.path().join("workspace").join("repo");
    fs::create_dir_all(cwd_git.join(".git")).expect("create .git marker");

    let mut req = SessionContextRequest::new(&cwd_git, agent_dir.path());
    req.home_dir = Some(home_dir.path().to_path_buf());
    req.include_global_config = true;

    let ctx = assemble_session_context(&req, None)
        .await
        .expect("invalid global config should fall back to project-only config");
    assert!(
        ctx.warnings
            .iter()
            .any(|warning| warning.contains("ignored invalid global/system config")),
        "expected fallback warning, got {:?}",
        ctx.warnings
    );

    // When `include_global_config` is false and cwd sits under %HOME%/%USERPROFILE% Temp without
    // `.git`, `<home>/.opencode` must still be excluded from project ancestor discovery.
    write_file_str(
        &home_dir.path().join(".opencode/opencode.json"),
        r#"{"mcp":{"legacy":{"enabled":false}}}"#,
    );
    let temp_proj = home_dir.path().join("AppData/Local/Temp/proj");
    fs::create_dir_all(&temp_proj).expect("create nested temp project");
    let mut req_no_global = SessionContextRequest::new(&temp_proj, agent_dir.path());
    req_no_global.home_dir = Some(home_dir.path().to_path_buf());
    req_no_global.include_global_config = false;

    let ctx_no_global = assemble_session_context(&req_no_global, None)
        .await
        .expect("excluded home .opencode should not break non-global context");
    assert!(
        ctx_no_global.warnings.is_empty(),
        "expected no warnings when global config is disabled, got {:?}",
        ctx_no_global.warnings
    );

    // Invalid project config must still fail hard whether global config is enabled or not.
    write_file_str(
        &cwd_git.join("resec.json"),
        r#"{"mcp":{"legacy":{"enabled":false}}}"#,
    );
    let err_with_global = assemble_session_context(&req, None)
        .await
        .expect_err("invalid project config must error with global enabled");
    assert!(matches!(err_with_global, ContextError::Config { .. }));

    req.include_global_config = false;
    let err_without_global = assemble_session_context(&req, None)
        .await
        .expect_err("invalid project config must error with global disabled");
    assert!(matches!(err_without_global, ContextError::Config { .. }));
}
