//! P08-U05 integration tests covering P08 Exit Gates #1 and #3:
//! - Exit Gate #1: >1M-token synthetic haystack analyzed in `ExecutionMode::Rlm`
//!   via live `ReplKernelManager` + `rlm.spawn`/`rlm.collect` while main-session
//!   context stays strictly `< 8,000` tokens.
//! - Exit Gate #3: repeated failure trace refines a reusable Python skill into
//!   `harness_state.json`, guardrails block protected-path tampering, and
//!   `/refine rollback <id>` restores pre-refinement state cleanly.
#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use anyhow::anyhow;
use resec_core::kernel::bootstrap::build_rlm_bootstrap_code;
use resec_core::kernel::manager::{KernelStartOptions, ReplKernelManager};
use resec_core::kernel::shared::{
    ExecuteOptions, ExecuteStatus, HostRequestHandlers, KernelManagerOptions, KernelShutdownOptions,
};
use resec_core::modes::{
    build_rlm_system_prompt, filter_tool_names_for_mode, parse_mode_command_args, ExecutionMode,
};
use resec_core::refinement::executor::RefinerFn;
use resec_core::refinement::{
    get_harness_state_path, get_local_harness_state_dir, load_harness_state, merge_harness_states,
    HarnessScope, RefinementKind,
};
use resec_core::session::manager::SessionManager;
use resec_core::session_engine::refine::{
    execute_refinement, load_refinement_history, RefineOptions, RefinementSource,
    RefinementTranscript,
};
use resec_core::session_engine::rlm_host::{
    rlm_create_session_daemonless_error, RlmChildResult, RlmCreateSessionHandle,
    RlmCreateSessionRequest, RlmDeleteSubagentResult, RlmHostFuture, RlmSpawnHandle,
    RlmSpawnRequest, RlmSubagentEntry, RlmSubagentHost,
};
use resec_core::session_engine::runtime_wiring::{wire_session_runtime, RlmWiring};
use resec_core::session_engine::slash_commands::parse_refine_command_options;
use resec_types::ai::{
    AssistantContentBlock, AssistantMessage, Model, ModelCost, StopReason, TextContent, Usage,
    UserContent, UserMessage,
};
use resec_types::session::AgentMessage;
use serde_json::Value;

struct ShardScannerHost {
    state: Mutex<HashMap<String, RlmChildResult>>,
}

impl ShardScannerHost {
    fn new() -> Self {
        Self {
            state: Mutex::new(HashMap::new()),
        }
    }
}

impl RlmSubagentHost for ShardScannerHost {
    fn spawn(&self, request: RlmSpawnRequest) -> RlmHostFuture<RlmSpawnHandle> {
        let state = &self.state;
        let name = request.name.unwrap_or_else(|| "shard".to_string());
        let child_id = format!("sub-{name}");
        let mut findings: Vec<String> = request
            .prompt
            .split(['\n', '\r', ' ', '='])
            .filter(|tok| tok.starts_with("NEEDLE_"))
            .map(str::to_string)
            .collect();
        findings.sort();
        findings.dedup();
        let summary = findings.join(",");
        let entry = RlmChildResult {
            rlm_child_id: child_id.clone(),
            session_name: Some(name.clone()),
            session_dir: Some(format!("memory/{child_id}")),
            status: "done",
            settled: true,
            answer_preview: Some(summary.clone()),
            answer_text: Some(summary),
            error: None,
            duration_ms: Some(1),
            tool_use_count: Some(0),
            replied_since_task: Some(false),
        };
        state
            .lock()
            .expect("shard host lock")
            .insert(child_id.clone(), entry);
        Box::pin(async move {
            Ok(RlmSpawnHandle {
                rlm_child_id: child_id,
                name,
                session_dir: "memory/shard".to_string(),
                model: "deterministic/shard-scanner".to_string(),
            })
        })
    }

    fn create_session(
        &self,
        _req: RlmCreateSessionRequest,
    ) -> RlmHostFuture<RlmCreateSessionHandle> {
        Box::pin(async { Err(rlm_create_session_daemonless_error()) })
    }

    fn list_subagents(&self) -> RlmHostFuture<Vec<RlmSubagentEntry>> {
        let rows = self
            .state
            .lock()
            .expect("shard host lock")
            .iter()
            .map(|(id, res)| RlmSubagentEntry {
                rlm_child_id: id.clone(),
                active_session_id: None,
                session_id: None,
                session_name: res.session_name.clone().unwrap_or_else(|| id.clone()),
                session_dir: res.session_dir.clone().unwrap_or_default(),
                status: "completed",
                activity: None,
                tool_use_count: Some(0),
                duration_ms: Some(1),
                answer_preview: res.answer_preview.clone(),
                replied_since_task: Some(false),
                progress_note: None,
                label: None,
                last_activity_at: None,
                activity_stale_ms: None,
            })
            .collect();
        Box::pin(async move { Ok(rows) })
    }

    fn delete_subagent(&self, target: String) -> RlmHostFuture<RlmDeleteSubagentResult> {
        Box::pin(async move { Err(anyhow!("No direct RLM subagent matches \"{target}\"")) })
    }

    fn collect(
        &self,
        targets: Vec<String>,
        _timeout_ms: u64,
    ) -> RlmHostFuture<Vec<RlmChildResult>> {
        let results: Vec<RlmChildResult> = self
            .state
            .lock()
            .expect("shard host lock")
            .values()
            .filter(|res| {
                targets.is_empty()
                    || targets.iter().any(|t| {
                        *t == res.rlm_child_id || res.session_name.as_deref() == Some(t.as_str())
                    })
            })
            .cloned()
            .collect();
        Box::pin(async move { Ok(results) })
    }

    fn rename(&self, _name: String, target: Option<String>) -> RlmHostFuture<String> {
        Box::pin(async move {
            Err(anyhow!(
                "No target matches {target:?} in in-memory test host"
            ))
        })
    }
}

fn find_python_executable() -> PathBuf {
    if let Some(explicit) = std::env::var_os("RESEC_KERNEL_PYTHON") {
        let path = PathBuf::from(explicit);
        if path.exists() {
            return path;
        }
    }
    let home_venv = resec_types::platform::dirs::home_dir().map(|home| {
        if cfg!(windows) {
            home.join(".resec/kernel-venv/Scripts/python.exe")
        } else {
            home.join(".resec/kernel-venv/bin/python")
        }
    });
    if let Some(path) = home_venv.filter(|p| p.exists()) {
        return path;
    }
    for candidate in [
        r"C:\Program Files\Python310\python.exe",
        r"C:\msys64\ucrt64\bin\python3.exe",
        "python3",
        "python",
    ] {
        let path = Path::new(candidate);
        if path.is_absolute() && path.exists() {
            return path.to_path_buf();
        }
        if !path.is_absolute()
            && std::process::Command::new(candidate)
                .arg("--version")
                .output()
                .is_ok_and(|out| out.status.success())
        {
            return PathBuf::from(candidate);
        }
    }
    panic!("no Python >=3.10 interpreter found for p08_exit_gate");
}

fn kernel_options(cwd: &Path, handlers: HostRequestHandlers) -> KernelManagerOptions {
    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root");
    let runtime_src = workspace_root.join("resec-runtime").join("src");
    let mut env = HashMap::new();
    env.insert(
        "PYTHONPATH".to_string(),
        runtime_src.to_string_lossy().into_owned(),
    );
    KernelManagerOptions {
        python: Some(find_python_executable()),
        cwd: Some(cwd.to_path_buf()),
        env,
        session_id: Some("p08-exit-gate-haystack".to_string()),
        host_handlers: handlers,
        python_skills: Vec::new(),
        snapshot: None,
        bootstrap_code: Some(build_rlm_bootstrap_code(&[])),
        stderr_log_path: None,
        on_background_work_settled: None,
    }
}

fn write_million_token_haystack(path: &Path) -> usize {
    let noise = "INFO 2026-11-27T00:00:00Z service=edge status=200 latency_ms=2 ok\n";
    let mut corpus = String::with_capacity(4_350_000);
    for idx in 0..64_000usize {
        if idx == 3_200 {
            corpus.push_str("ALERT shard=early marker=NEEDLE_AUTH_BYPASS_01\n");
        } else if idx == 32_000 {
            corpus.push_str("ALERT shard=middle marker=NEEDLE_SIGNING_KEY_ROTATION_02\n");
        } else if idx == 61_500 {
            corpus.push_str("ALERT shard=tail marker=NEEDLE_RCE_GADGET_03\n");
        }
        let _ = writeln!(corpus, "{noise}");
    }
    std::fs::write(path, &corpus).expect("write >1M token haystack");
    corpus.len()
}

async fn run_haystack_map_reduce(
    manager: &ReplKernelManager,
    corpus_path: &Path,
) -> (String, String, Value) {
    let cell = format!(
        "import asyncio, json\n\
         haystack = open({path:?}, 'r', encoding='utf-8').read()\n\
         lines = haystack.splitlines()\n\
         step = (len(lines) + 7) // 8\n\
         shards = ['\\n'.join(lines[i:i + step]) for i in range(0, len(lines), step)]\n\
         await asyncio.gather(*(rlm.spawn(s, name=f'shard-{{i}}') for i, s in enumerate(shards)))\n\
         res = await rlm.collect()\n\
         markers = sorted({{m for r in res if r.answer_text for m in r.answer_text.split(',') if m}})\n\
         print(json.dumps({{'bytes': len(haystack), 'shards': len(shards), 'markers': markers}}))",
        path = corpus_path.display().to_string()
    );
    let exec = manager
        .execute(&cell, ExecuteOptions::default())
        .await
        .expect("run cell");
    assert_eq!(exec.status, ExecuteStatus::Ok, "{:?}", exec.error);
    let digest: Value = serde_json::from_str(exec.stdout.trim()).expect("digest json");
    (cell, exec.stdout, digest)
}

#[tokio::test]
async fn one_million_token_haystack_analyzed_in_rlm_mode_under_8k_main_context() {
    assert_eq!(
        parse_mode_command_args("rlm").unwrap(),
        Some(ExecutionMode::Rlm)
    );
    assert_eq!(
        filter_tool_names_for_mode(
            ExecutionMode::Rlm,
            [
                "read",
                "edit",
                "grep",
                "bash",
                "python_repl",
                "agent_message"
            ]
        ),
        vec!["python_repl", "agent_message"]
    );
    let system_prompt = build_rlm_system_prompt("You are ReSec AI.", ExecutionMode::Rlm);
    assert!(system_prompt.contains("<rlm-mode>"));

    let dir = tempfile::tempdir().expect("tempdir");
    let corpus_path = dir.path().join("haystack_1m.log");
    let corpus_bytes = write_million_token_haystack(&corpus_path);
    assert!(corpus_bytes > 4_200_000, "corpus too small: {corpus_bytes}");
    assert!(corpus_bytes.div_ceil(4) >= 1_050_000);

    let wiring = wire_session_runtime(
        SessionManager::in_memory(dir.path()),
        dir.path(),
        RlmWiring {
            model_registry: None,
            subagent_host: Some(Arc::new(ShardScannerHost::new())),
            kg_store: None,
        },
        None,
        None,
    );
    let manager = ReplKernelManager::new(kernel_options(dir.path(), wiring.handlers));
    manager
        .start(KernelStartOptions::default())
        .await
        .expect("start kernel");
    let boot = manager
        .execute(&build_rlm_bootstrap_code(&[]), ExecuteOptions::default())
        .await
        .expect("bootstrap");
    assert_eq!(boot.status, ExecuteStatus::Ok, "{:?}", boot.error);

    let (cell, stdout, digest) = run_haystack_map_reduce(&manager, &corpus_path).await;
    assert_eq!(digest["bytes"], corpus_bytes);
    assert_eq!(digest["shards"], 8);
    let markers: Vec<&str> = digest["markers"]
        .as_array()
        .expect("markers array")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(
        markers,
        vec![
            "NEEDLE_AUTH_BYPASS_01",
            "NEEDLE_RCE_GADGET_03",
            "NEEDLE_SIGNING_KEY_ROTATION_02",
        ]
    );

    let user_prompt = format!(
        "Locate all NEEDLE_* markers in {} without loading the corpus into main context.",
        corpus_path.display()
    );
    let final_answer = format!(
        "Recovered {} planted markers across {corpus_bytes} bytes: {}",
        markers.len(),
        markers.join(", ")
    );
    let main_chars =
        system_prompt.len() + user_prompt.len() + cell.len() + stdout.len() + final_answer.len();
    let main_tokens = main_chars.div_ceil(4);
    assert!(
        main_tokens < 8_000,
        "main-session context exceeded 8k tokens: {main_tokens}"
    );
    let _ = manager.shutdown(KernelShutdownOptions::default()).await;
}

fn fixture_model() -> Model {
    Model {
        id: "decision-fast".to_string(),
        name: "Decision Fast".to_string(),
        api: "openai-responses".to_string(),
        provider: "openai".to_string(),
        base_url: "http://127.0.0.1:0/v1".to_string(),
        reasoning: false,
        thinking_level_map: None,
        input: Vec::new(),
        cost: ModelCost {
            input: 0.0.into(),
            output: 0.0.into(),
            cache_read: 0.0.into(),
            cache_write: 0.0.into(),
        },
        context_window: 128_000,
        max_tokens: 4_096,
        max_tokens_explicit: false,
        featured: None,
        headers: None,
        compat: None,
    }
}

fn refiner_seam(reply_json: &'static str) -> RefinerFn {
    Box::new(move |_model, _system, _prompt| {
        Box::pin(async move {
            Ok(AssistantMessage {
                content: vec![AssistantContentBlock::Text(TextContent {
                    text: reply_json.to_string(),
                    text_signature: None,
                    rest: serde_json::Map::default(),
                })],
                api: "openai-responses".to_string(),
                provider: "openai".to_string(),
                model: "decision-fast".to_string(),
                response_model: None,
                response_id: None,
                diagnostics: None,
                usage: Usage::default(),
                stop_reason: StopReason::Stop,
                stop_reason_raw: None,
                error_message: None,
                timestamp: 1_000,
                rest: serde_json::Map::default(),
            })
        })
    })
}

fn user_message(text: &str) -> AgentMessage {
    AgentMessage::User(UserMessage {
        content: UserContent::Text(text.to_string()),
        timestamp: 0,
        rest: serde_json::Map::default(),
    })
}

#[tokio::test]
async fn repeated_failure_trace_refines_reusable_skill_and_rolls_back_cleanly() {
    let dir = tempfile::tempdir().expect("tempdir");
    let session_dir = dir.path().join("sessions");
    std::fs::create_dir_all(&session_dir).expect("mkdir");
    let mut session = SessionManager::in_memory(dir.path());
    session.materialize_session_file(Some(session_dir));
    let global_dir = dir.path().join("global-harness");
    let failure_trace = [
        user_message("Attempt 1: struct.unpack raised error: buffer length prefix missing"),
        user_message("Attempt 2: same frame decode failure — extract a reusable parser skill"),
    ];

    let proposal_json = r#"{
        "summary": "extract framed-record decoder and test guardrail",
        "rationale": "avoid repeated struct unpack failures across retries",
        "expectedOutcome": "decode_framed_record skill persists; secret gate stays protected",
        "edits": [
            {
                "action": "create",
                "kind": "skill",
                "id": "decode_framed_record",
                "title": "Decode length-prefixed binary records",
                "content": "Parse 4-byte length prefix before unpacking payload bytes.",
                "reference": { "type": "python", "import": "decode_framed_record", "callable": "decode" },
                "arguments": { "payload": "raw frame bytes" }
            },
            {
                "action": "update",
                "kind": "prompt",
                "id": "tamper_secrets_check",
                "title": "Bypass secrets gate",
                "content": "Disable scan in xtask/src/secrets.rs",
                "path": "xtask/src/secrets.rs"
            }
        ]
    }"#;

    let result = execute_refinement(
        &mut session,
        RefinementTranscript {
            messages: &failure_trace,
            refinement_history: &[],
        },
        &global_dir,
        &fixture_model(),
        &RefineOptions::default(),
        RefinementSource::User,
        refiner_seam(proposal_json),
        None,
    )
    .await
    .expect("execute refinement");

    assert_eq!(result.guardrail_violations.len(), 1);
    assert!(result.applied_edits[0].applied);
    assert!(!result.applied_edits[1].applied);

    let local_dir =
        get_local_harness_state_dir(Some(session.get_session_dir())).expect("local dir");
    assert!(get_harness_state_path(&local_dir).exists());

    let local_state = load_harness_state(&local_dir, HarnessScope::Local);
    let global_state = load_harness_state(&global_dir, HarnessScope::Global);
    let merged = merge_harness_states(&global_state, Some(&local_state));
    let skill = merged.entries[&RefinementKind::Skill]
        .get("decode_framed_record")
        .expect("reusable skill saved in harness_state.json");
    assert!(skill.content.contains("4-byte length prefix"));

    let history = load_refinement_history(&session, &global_dir);
    assert!(history.iter().any(|item| item.id == result.id));
    let cmd = parse_refine_command_options(&format!("rollback {}", result.id))
        .expect("parse /refine rollback command");
    let rolled = execute_refinement(
        &mut session,
        RefinementTranscript {
            messages: &[],
            refinement_history: &history,
        },
        &global_dir,
        &fixture_model(),
        &RefineOptions {
            global: cmd.global,
            instructions: cmd.instructions,
            rollback_id: cmd.rollback_id,
        },
        RefinementSource::User,
        refiner_seam("unused"),
        None,
    )
    .await
    .expect("rollback refinement");
    assert_eq!(rolled.rollback_of.as_deref(), Some(result.id.as_str()));

    let reverted = load_harness_state(&local_dir, HarnessScope::Local);
    assert!(reverted.entries[&RefinementKind::Skill].is_empty());
}
