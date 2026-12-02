#![forbid(unsafe_code)]

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use resec_store::kg::KnowledgeGraphStore;
use resec_types::cognitive::{
    CognitiveStrategy, ContextBudget, ContextCandidate, ContextSourceKind, ModelTierHint, PlanStep,
    PlanStepStatus, TaskPlan,
};

use resec_core::context_compiler::estimate_tokens;
use resec_core::kernel::bootstrap::build_rlm_bootstrap_code;
use resec_core::kernel::manager::{KernelStartOptions, ReplKernelManager};
use resec_core::kernel::shared::{
    ExecuteOptions, ExecuteStatus, HostRequestHandlers, KernelManagerOptions, KernelShutdownOptions,
};
use resec_core::kg::{register_kg_host_handlers, SharedKgStore};
use resec_core::orchestrator::{
    mark_step_in_progress, ready_steps, replan_step, route_task, validate_plan,
    CognitiveOrchestrator, ObservationInput, PlanValidationError, RoutingSignals, TurnInput,
};
use resec_core::refinement::{HarnessEntry, HarnessState, RefinementKind};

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
    panic!("no Python >=3.10 interpreter found for P09 exit gate");
}

fn make_step(id: &str, deps: &[&str]) -> PlanStep {
    PlanStep {
        id: id.to_owned(),
        title: format!("Step {id}"),
        description: format!("Perform {id}"),
        depends_on: deps.iter().map(|d| (*d).to_owned()).collect(),
        status: PlanStepStatus::Pending,
        strategy: CognitiveStrategy::Planned,
        tier: ModelTierHint::Reasoning,
        attempt: 0,
        max_attempts: 3,
        verification_note: None,
    }
}

fn build_diamond_plan() -> TaskPlan {
    TaskPlan {
        plan_id: "p09-gate".to_owned(),
        goal: "Verify full cognitive loop".to_owned(),
        revision: 1,
        steps: vec![
            make_step("fetch", &[]),
            make_step("lint", &["fetch"]),
            make_step("audit", &["fetch"]),
            make_step("merge", &["lint", "audit"]),
        ],
    }
}

#[tokio::test]
async fn p09_exit_gate_kg_repl_supersession_and_sqlite_reopen() {
    let temp = tempfile::tempdir().expect("tempdir");
    let db_path = temp.path().join("kg.sqlite");
    let store = KnowledgeGraphStore::open(&db_path).expect("open kg store");
    let shared: SharedKgStore = Arc::new(Mutex::new(store));

    let mut handlers = HostRequestHandlers::new();
    register_kg_host_handlers(Arc::clone(&shared), Some("s-p09".to_owned()), &mut handlers);

    let runtime_src = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../resec-runtime/src");
    let mut env_map = HashMap::new();
    env_map.insert(
        "PYTHONPATH".to_owned(),
        runtime_src.to_string_lossy().into_owned(),
    );
    let bootstrap = build_rlm_bootstrap_code(&[]);
    let kernel = ReplKernelManager::new(KernelManagerOptions {
        python: Some(find_python_executable()),
        cwd: Some(temp.path().to_path_buf()),
        env: env_map,
        session_id: Some("s-p09".to_owned()),
        host_handlers: handlers,
        bootstrap_code: Some(bootstrap.clone()),
        ..KernelManagerOptions::default()
    });
    kernel
        .start(KernelStartOptions::default())
        .await
        .expect("start kernel");
    let boot = kernel
        .execute(&bootstrap, ExecuteOptions::default())
        .await
        .expect("bootstrap");
    assert_eq!(boot.status, ExecuteStatus::Ok, "{:?}", boot.error);

    let script = "\
import json\n\
await rlm.kg.add_entity('service', 'api-gateway', entity_id='svc-api', properties={'lang': 'rust'})\n\
await rlm.kg.add_entity('database', 'core-sqlite', entity_id='db-core')\n\
await rlm.kg.add_relation('svc-api', 'depends_on', 'db-core', properties={'reason': 'state'})\n\
qr = await rlm.kg.query('api-gateway', limit=5)\n\
nb = await rlm.kg.neighbors('svc-api', depth=1)\n\
st = await rlm.kg.stats()\n\
print(json.dumps({'hits': qr['count'], 'nbrs': len(nb['entities']), 'entities': st['entityCount']}))\n";
    let res = kernel
        .execute(script, ExecuteOptions::default())
        .await
        .expect("exec");
    assert_eq!(res.status, ExecuteStatus::Ok, "error: {:?}", res.error);
    let parsed: serde_json::Value = serde_json::from_str(res.stdout.trim()).expect("json output");
    assert_eq!(parsed["hits"], 1);
    assert_eq!(parsed["nbrs"], 2);
    assert!(parsed["entities"].as_u64().unwrap_or(0) >= 2);
    let _ = kernel.shutdown(KernelShutdownOptions::default()).await;

    let mut orch = CognitiveOrchestrator::new().with_kg_store(Arc::clone(&shared));
    orch.record_observation(&ObservationInput {
        session_id: Some("s-p09".to_owned()),
        text: "FACT: service-auth status degraded".to_owned(),
        step_id: None,
        succeeded: true,
    })
    .expect("ingest fact");
    let report = orch
        .record_observation(&ObservationInput {
            session_id: Some("s-p09".to_owned()),
            text: "SUPERSEDE: service-auth status healthy".to_owned(),
            step_id: None,
            succeeded: true,
        })
        .expect("supersede fact");
    assert!(report.relations_superseded >= 1);
    drop(orch);
    drop(shared);

    let reopened = KnowledgeGraphStore::open(&db_path).expect("reopen kg store");
    let stats = reopened.stats().expect("reopened stats");
    assert!(stats.entity_count >= 4);
    assert!(stats.expired_relation_count >= 1);
    assert!(reopened
        .get_entity("svc-api")
        .expect("get svc-api")
        .is_some());
}

#[test]
fn p09_exit_gate_context_compiler_10x_overflow_and_prefix_cache() {
    let store = KnowledgeGraphStore::in_memory().expect("in-memory kg");
    let shared: SharedKgStore = Arc::new(Mutex::new(store));
    let mut prompts = BTreeMap::new();
    prompts.insert(
        "anchor".to_owned(),
        HarnessEntry {
            id: "anchor".to_owned(),
            kind: RefinementKind::Prompt,
            title: "Anchor".to_owned(),
            content: "Pin safety rule: never skip tests.".to_owned(),
            path: ".resec/harness/prompts/anchor.md".to_owned(),
            scope: None,
            reference: serde_json::Map::new(),
            arguments: serde_json::Map::new(),
            metadata: serde_json::Map::new(),
            source: "gate".to_owned(),
            created_at: "2026-01-01T00:00:00Z".to_owned(),
            updated_at: "2026-01-01T00:00:00Z".to_owned(),
            version: 1,
        },
    );
    let mut entries = BTreeMap::new();
    entries.insert(RefinementKind::Prompt, prompts);
    let harness = HarnessState {
        schema: 1,
        entries,
        refinements: Vec::new(),
    };

    let mut orch = CognitiveOrchestrator::new()
        .with_kg_store(Arc::clone(&shared))
        .with_harness_state(harness);
    orch.set_plan(build_diamond_plan()).expect("valid plan");
    orch.record_observation(&ObservationInput {
        session_id: Some("s-ctx".to_owned()),
        text: "FACT: crate:resec-core owns module-context-compiler".to_owned(),
        step_id: None,
        succeeded: true,
    })
    .expect("ingest kg fact");

    let mut extras = Vec::new();
    for idx in 0..32 {
        extras.push(ContextCandidate {
            id: format!("trace-{idx}"),
            kind: ContextSourceKind::Trace,
            title: format!("Trace {idx}"),
            content: format!("trace-{idx} ") + &"overflow token payload ".repeat(260),
            priority: 40 - idx,
            relevance_milli: 700,
            pinned: false,
            source_ref: None,
        });
    }
    let raw_extra_tokens: usize = extras.iter().map(|c| estimate_tokens(&c.content, 4)).sum();
    assert!(raw_extra_tokens > 40_000);

    let prefix = "IMMUTABLE CACHE PREFIX\nReSec Cognitive Runtime v1";
    let turn = orch
        .prepare_turn(&TurnInput {
            session_id: "s-ctx".to_owned(),
            static_prefix: prefix.to_owned(),
            query: "resec-core".to_owned(),
            signals: RoutingSignals {
                estimated_corpus_tokens: 1_200,
                file_count: 2,
                has_multi_step_dependencies: true,
                ..RoutingSignals::default()
            },
            budget: ContextBudget {
                max_tokens: 2_560,
                reserve_response_tokens: 512,
                chars_per_token: 4,
                category_caps: BTreeMap::new(),
            },
            extra_candidates: extras,
        })
        .expect("prepare turn");

    assert_eq!(turn.compiled.budget_tokens, 2_048);
    assert_eq!(turn.compiled.static_prefix.as_bytes(), prefix.as_bytes());
    assert!(turn.compiled.total_tokens <= 2_048);
    assert!(turn
        .compiled
        .sections
        .iter()
        .any(|s| s.id.contains("anchor")));
    assert!(!turn.compiled.omitted.is_empty());
}

fn verify_dag_replan_and_refine(orch: &mut CognitiveOrchestrator) {
    mark_step_in_progress(orch.plan_mut().expect("plan"), "fetch").expect("start fetch");
    orch.record_observation(&ObservationInput {
        session_id: None,
        text: "fetch completed".to_owned(),
        step_id: Some("fetch".to_owned()),
        succeeded: true,
    })
    .expect("complete fetch");

    let ready_after_fetch: Vec<String> = ready_steps(orch.plan().expect("plan"))
        .into_iter()
        .map(|s| s.id.clone())
        .collect();
    assert_eq!(ready_after_fetch, vec!["lint", "audit"]);

    mark_step_in_progress(orch.plan_mut().expect("plan"), "lint").expect("start lint");
    let fail1 = orch
        .record_observation(&ObservationInput {
            session_id: None,
            text: "clippy failed first time".to_owned(),
            step_id: Some("lint".to_owned()),
            succeeded: false,
        })
        .expect("fail lint 1");
    assert!(!fail1.suggest_refine);
    assert_eq!(
        orch.plan().expect("plan").steps[3].status,
        PlanStepStatus::Blocked
    );

    replan_step(
        orch.plan_mut().expect("plan"),
        "lint",
        "Fix clippy lint",
        "Retry lint after patch",
        "unblock and retry",
    )
    .expect("replan lint");
    let fail2 = orch
        .record_observation(&ObservationInput {
            session_id: None,
            text: "clippy failed second time".to_owned(),
            step_id: Some("lint".to_owned()),
            succeeded: false,
        })
        .expect("fail lint 2");
    assert!(fail2.suggest_refine);
    assert!(
        route_task(&RoutingSignals::default(), orch.plan()).suggest_refine
            || orch.consecutive_failures() >= 2
    );

    replan_step(
        orch.plan_mut().expect("plan"),
        "lint",
        "Apply verified lint fix",
        "Run targeted clippy check",
        "recovered",
    )
    .expect("replan lint recovery");
    orch.record_observation(&ObservationInput {
        session_id: None,
        text: "lint passed".to_owned(),
        step_id: Some("lint".to_owned()),
        succeeded: true,
    })
    .expect("complete lint");
    orch.record_observation(&ObservationInput {
        session_id: None,
        text: "audit passed".to_owned(),
        step_id: Some("audit".to_owned()),
        succeeded: true,
    })
    .expect("complete audit");
}

#[test]
fn p09_exit_gate_orchestrator_routing_dag_replan_and_refine() {
    let large_decision = route_task(
        &RoutingSignals {
            estimated_corpus_tokens: 120_000,
            file_count: 25,
            ..RoutingSignals::default()
        },
        None,
    );
    assert_eq!(large_decision.strategy, CognitiveStrategy::Rlm);
    assert_eq!(large_decision.tier, ModelTierHint::LongContext);
    assert!(large_decision.rlm_recommended);

    let cyclic = TaskPlan {
        plan_id: "bad-cycle".to_owned(),
        goal: "Invalid".to_owned(),
        revision: 1,
        steps: vec![make_step("x", &["y"]), make_step("y", &["x"])],
    };
    assert!(matches!(
        validate_plan(&cyclic),
        Err(PlanValidationError::CycleDetected(_))
    ));

    let mut orch = CognitiveOrchestrator::new();
    let order = orch.set_plan(build_diamond_plan()).expect("diamond plan");
    assert_eq!(order, vec!["fetch", "lint", "audit", "merge"]);

    verify_dag_replan_and_refine(&mut orch);

    let final_ready: Vec<&str> = ready_steps(orch.plan().expect("plan"))
        .into_iter()
        .map(|s| s.id.as_str())
        .collect();
    assert_eq!(final_ready, vec!["merge"]);
}
