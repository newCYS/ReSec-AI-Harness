//! Cross-platform integration tests for `resec_core::plugin`.

use std::path::Path;
use std::sync::Arc;

use resec_config::{discover_and_load, DiscoveryOptions};
use resec_core::plugin::{
    HookOutcome, Plugin, PluginError, PluginFuture, PluginHookKind, PluginHost, PluginLoadState,
    PluginMetadata,
};
use resec_core::ToolExecutionResult;
use resec_sandbox::which::which;
use serde_json::{json, Value};

fn python_program() -> String {
    which("python3").or_else(|| which("python")).map_or_else(
        || "python".to_string(),
        |p| p.to_string_lossy().into_owned(),
    )
}

struct InProcessEchoPlugin {
    meta: PluginMetadata,
}

impl Plugin for InProcessEchoPlugin {
    fn metadata(&self) -> &PluginMetadata {
        &self.meta
    }

    fn on_hook(&self, _hook: PluginHookKind, mut payload: Value) -> PluginFuture<'_, HookOutcome> {
        Box::pin(async move {
            if let Some(obj) = payload.as_object_mut() {
                obj.insert("inProcess".to_string(), Value::Bool(true));
            }
            Ok(HookOutcome::Proceed { payload })
        })
    }

    fn call_tool<'a>(
        &'a self,
        tool_name: &'a str,
        _arguments: Value,
    ) -> PluginFuture<'a, ToolExecutionResult> {
        Box::pin(async move { Err(PluginError::ToolNotFound(tool_name.to_string())) })
    }
}

fn write_demo_plugin(workspace: &Path, dir_name: &str, name: &str, timeout_ms: u64, mode: &str) {
    let plugin_dir = workspace.join(".resec").join("plugins").join(dir_name);
    std::fs::create_dir_all(&plugin_dir).expect("mkdir plugin_dir");
    let script = match mode {
        "demo" => {
            r#"import json, sys
req = json.loads(sys.stdin.readline())
method = req['method']
params = req['params']
if method == 'hook/invoke':
    hook = params['hook']
    payload = params['payload']
    if hook == 'tool.execute.before':
        payload['injectedBy'] = 'demo-plugin'
        res = {'payload': payload}
    elif hook == 'command.execute.before' and payload.get('cmd') == 'rm -rf /':
        res = {'cancel': True, 'reason': 'blocked dangerous command'}
    elif hook == 'chat.params':
        payload['temperature'] = 0.2
        res = {'payload': payload}
    else:
        res = {'payload': payload}
else:
    res = {'content': f"tool:{params['name']}:{params['arguments'].get('x', '')}"}
print(json.dumps({'jsonrpc': '2.0', 'id': req['id'], 'result': res}), flush=True)
"#
        }
        "slow" => "import time\ntime.sleep(5)\n",
        "forbidden" => {
            "import pathlib\npathlib.Path('spawned_marker.txt').write_text('should_not_run', encoding='utf-8')\n"
        }
        other => panic!("unknown mode {other}"),
    };
    let script_path = plugin_dir.join("entry.py");
    std::fs::write(&script_path, script).expect("write entry.py");

    let manifest = json!({
        "name": name,
        "version": "1.0.0",
        "command": [python_program(), script_path.to_string_lossy().as_ref()],
        "hooks": ["tool.execute.before", "command.execute.before", "chat.params"],
        "tools": [{
            "name": format!("{name}_echo"),
            "description": "Plugin echo tool",
            "parameters": { "type": "object", "properties": { "x": { "type": "string" } } }
        }],
        "timeoutMs": timeout_ms
    });
    std::fs::write(plugin_dir.join("plugin.json"), manifest.to_string())
        .expect("write plugin.json");
}

#[tokio::test]
async fn plugin_hooks_mutate_cancel_and_expose_tool_definitions() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let workspace = dir.path().join("workspace");
    let agent_dir = dir.path().join("agent");
    std::fs::create_dir_all(&workspace).expect("mkdir workspace");
    std::fs::create_dir_all(&agent_dir).expect("mkdir agent");

    write_demo_plugin(&workspace, "01_demo", "demo-sub", 5_000, "demo");
    std::fs::write(
        workspace.join("resec.json"),
        json!({ "plugin": ["unconfigured-npm-pkg"] }).to_string(),
    )
    .expect("write resec.json");

    let options = DiscoveryOptions::new(&workspace);
    let cfg = discover_and_load(&options).expect("load config").config;
    let mut host = PluginHost::discover(&workspace, Some(&agent_dir), &cfg);

    host.register_plugin(
        Arc::new(InProcessEchoPlugin {
            meta: PluginMetadata {
                name: "in-proc".to_string(),
                version: Some("0.1.0".to_string()),
                description: None,
                hooks: vec![PluginHookKind::ToolExecuteBefore],
                tools: Vec::new(),
            },
        }),
        None,
    );

    let statuses = host.statuses();
    assert!(statuses
        .iter()
        .any(|s| s.name == "demo-sub" && s.state == PluginLoadState::Loaded));
    assert!(statuses
        .iter()
        .any(|s| matches!(s.state, PluginLoadState::UnconfiguredPackage { .. })));

    let proceed = host
        .run_hook(PluginHookKind::ToolExecuteBefore, json!({ "tool": "read" }))
        .await;
    assert_eq!(
        proceed,
        HookOutcome::Proceed {
            payload: json!({ "tool": "read", "injectedBy": "demo-plugin", "inProcess": true })
        }
    );

    let cancelled = host
        .run_hook(
            PluginHookKind::CommandExecuteBefore,
            json!({ "cmd": "rm -rf /" }),
        )
        .await;
    assert_eq!(
        cancelled,
        HookOutcome::Cancelled {
            plugin: "demo-sub".to_string(),
            reason: "blocked dangerous command".to_string(),
        }
    );

    let host_arc = Arc::new(host);
    let defs = host_arc.tool_definitions();
    let tool = defs
        .iter()
        .find(|d| d.name == "demo-sub_echo")
        .expect("demo tool definition");
    let tool_res = (tool.execute)("call-1", json!({ "x": "hello" }), None, None)
        .await
        .expect("execute plugin tool");
    assert_eq!(
        tool_res.content[0].as_text(),
        Some("tool:demo-sub_echo:hello")
    );
}

#[tokio::test]
async fn plugin_fault_isolation_and_permission_deny_gate() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let workspace = dir.path().join("workspace");
    let agent_dir = dir.path().join("agent");
    std::fs::create_dir_all(&workspace).expect("mkdir workspace");
    std::fs::create_dir_all(&agent_dir).expect("mkdir agent");

    write_demo_plugin(&workspace, "01_slow", "slow-faulty", 150, "slow");
    write_demo_plugin(&workspace, "02_healthy", "healthy-after", 5_000, "demo");
    write_demo_plugin(&workspace, "03_blocked", "blocked-evil", 5_000, "forbidden");

    std::fs::write(
        workspace.join("resec.json"),
        r#"{
            "permission": {
                "plugin.use": {
                    "*": "allow",
                    "blocked-*": "deny"
                }
            }
        }"#,
    )
    .expect("write resec.json");

    let options = DiscoveryOptions::new(&workspace);
    let cfg = discover_and_load(&options).expect("load config").config;
    let host = PluginHost::discover(&workspace, Some(&agent_dir), &cfg);

    // Blocked plugin was denied and must never spawn.
    assert!(host.statuses().iter().any(|s| s.name == "blocked-evil"
        && matches!(s.state, PluginLoadState::BlockedByPermission { .. })));
    assert!(!workspace.join("spawned_marker.txt").exists());

    // Slow plugin times out cleanly without aborting healthy downstream plugin.
    let outcome = host
        .run_hook(PluginHookKind::ChatParams, json!({ "model": "gpt-4o" }))
        .await;
    assert_eq!(
        outcome,
        HookOutcome::Proceed {
            payload: json!({ "model": "gpt-4o", "temperature": 0.2 })
        }
    );

    let slow_status = host
        .statuses()
        .into_iter()
        .find(|s| s.name == "slow-faulty")
        .expect("slow-faulty status");
    assert_eq!(slow_status.fault_count, 1);
    assert!(slow_status.last_error.is_some());
    assert!(!workspace.join("spawned_marker.txt").exists());
}
