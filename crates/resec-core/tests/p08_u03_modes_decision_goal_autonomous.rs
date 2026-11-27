//! P08-U03 integration tests: vendor-free `decision-api` / `factory_host`,
//! `classic` vs `rlm` mode switching, `/mode` slash registration, and `/goal` +
//! autonomous gate composition.

use std::collections::HashMap;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;

use resec_core::autonomous::{
    should_autonomously_continue, AgentAutonomousGateFailure, AutonomousDecisionReason,
    AutonomousGateResult, AutonomousLimits, AutonomousRuntimeState, ChildProcessResult,
    GateCommandRunner, NormalizedGateConfig,
};
use resec_core::commands::{CommandKind, CommandRegistry};
use resec_core::goals::{
    empty_goal_state, normalize_goal_state, validate_goal_budget, GoalState, GoalStatus,
};
use resec_core::modes::{
    build_rlm_system_prompt, filter_tool_names_for_mode, parse_mode_command_args,
    rlm_agent_profile, ExecutionMode,
};
use resec_core::session_engine::decision_api::decision_api_configured;
use resec_core::session_engine::factory_host::FactoryActivityRequest;
use resec_core::settings::Settings;
use resec_types::ai::StopReason;
use resec_types::slash_commands::{find_slash_command_suggestion, SlashCommandRegistry};

struct FixedGateRunner {
    exit_code: i32,
}

impl GateCommandRunner for FixedGateRunner {
    fn run_gate(
        &self,
        _command: &str,
        _timeout_ms: u64,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<ChildProcessResult>> + Send + '_>> {
        let code = self.exit_code;
        Box::pin(async move {
            Ok(ChildProcessResult {
                status: Some(code),
                stdout: format!("gate exit={code}"),
                stderr: String::new(),
                error: None,
                timed_out: false,
                output_truncated: false,
            })
        })
    }
}

#[test]
fn decision_api_and_factory_host_sources_are_vendor_free() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root");
    for rel in [
        "skills/decision-api/SKILL.md",
        "crates/resec-core/src/session_engine/decision_api.rs",
        "crates/resec-core/src/session_engine/factory_host.rs",
    ] {
        let body = std::fs::read_to_string(root.join(rel)).expect("read file");
        let lower = body.to_ascii_lowercase();
        assert!(
            !lower.contains("prime-inference")
                && !lower.contains("pinference.ai")
                && !lower.contains("cloudflare/clef")
                && !lower.contains("glm-5.3"),
            "{rel} still contains vendor-specific hosted endpoint strings"
        );
    }

    let settings = Settings::default();
    assert!(!decision_api_configured(&settings));
    let configured_settings: Settings = serde_json::from_value(serde_json::json!({
        "decisionApi": { "systemOneModel": "resec/decision-fast" }
    }))
    .expect("deserialize decisionApi settings");
    assert!(decision_api_configured(&configured_settings));
    assert!(FactoryActivityRequest::parse("status", Some("run-1"), None, Some(100)).is_ok());
}

#[test]
fn modes_switching_tool_filtering_and_command_registry_work() {
    assert_eq!(parse_mode_command_args("").unwrap(), None);
    assert_eq!(
        parse_mode_command_args("rlm").unwrap(),
        Some(ExecutionMode::Rlm)
    );
    assert_eq!(
        parse_mode_command_args("classic").unwrap(),
        Some(ExecutionMode::Classic)
    );

    let rlm_profile = rlm_agent_profile();
    assert_eq!(rlm_profile.id, "rlm");
    assert_eq!(rlm_profile.tools.get("python_repl"), Some(&true));

    let all_tools = [
        "read",
        "edit",
        "grep",
        "bash",
        "python_repl",
        "agent_message",
    ];
    assert_eq!(
        filter_tool_names_for_mode(ExecutionMode::Rlm, all_tools),
        vec!["python_repl", "agent_message"]
    );
    assert_eq!(
        filter_tool_names_for_mode(ExecutionMode::Classic, all_tools).len(),
        6
    );

    let prompt = build_rlm_system_prompt("Base instructions.", ExecutionMode::Rlm);
    assert!(prompt.contains("<rlm-mode>"));
    assert!(prompt.contains("python_repl"));

    let registry = CommandRegistry::with_builtins(Path::new("."));
    let mode_cmd = registry.get("mode").expect("/mode registered");
    assert!(matches!(mode_cmd.kind, CommandKind::ClientBuiltin(_)));

    // Keep TS suggestion parity intact in resec-types (`modle` -> `model`).
    let builtin_candidates = SlashCommandRegistry::builtin().suggestion_candidates();
    assert_eq!(
        find_slash_command_suggestion("modle", &builtin_candidates),
        Some("model")
    );
}

#[tokio::test]
async fn goal_budget_and_autonomous_gate_compose_under_rlm_mode() {
    assert_eq!(validate_goal_budget(Some(10_000)).unwrap(), Some(10_000));
    assert!(validate_goal_budget(Some(0)).is_err());
    let goal = normalize_goal_state(GoalState {
        goal_id: Some("g-p08".to_string()),
        objective: Some("Scan large repo via RLM mode".to_string()),
        status: GoalStatus::Active,
        token_budget: Some(10_000),
        tokens_used: 1_500,
        created_at: Some(1_000),
        ..empty_goal_state()
    });
    assert!(goal.active);
    assert_eq!(goal.status, GoalStatus::Active);

    let mut auto_state = AutonomousRuntimeState {
        enabled: true,
        continuations_used: 0,
        turns_used: 1,
        tokens_used: 1_500,
        started_at: None,
        limits: AutonomousLimits {
            max_continuations: 3,
            max_turns: 5,
            max_tokens: 10_000,
            timeout_ms: 120_000,
        },
        continuation_prompt: build_rlm_system_prompt("Continue goal.", ExecutionMode::Rlm),
        gates: NormalizedGateConfig {
            commands: vec!["true".to_string()],
            max_retries: 2,
            timeout_ms: 5_000,
        },
        gate_attempts: HashMap::new(),
        last_gate_failure: Option::<AgentAutonomousGateFailure>::None,
        last_gate_failure_snapshot: None,
        subagent_keep_alive_ms: 0,
    };

    let fail_decision = should_autonomously_continue(
        &mut auto_state,
        Some(StopReason::Stop),
        &FixedGateRunner { exit_code: 1 },
    )
    .await;
    assert!(fail_decision.should_continue);
    assert_eq!(fail_decision.reason, AutonomousDecisionReason::GateFailed);

    auto_state.last_gate_failure_snapshot = None;
    let pass_decision = should_autonomously_continue(
        &mut auto_state,
        Some(StopReason::Stop),
        &FixedGateRunner { exit_code: 0 },
    )
    .await;
    assert!(!pass_decision.should_continue);
    assert_eq!(pass_decision.reason, AutonomousDecisionReason::NotNeeded);
    let _ = AutonomousGateResult::Passed;
}
