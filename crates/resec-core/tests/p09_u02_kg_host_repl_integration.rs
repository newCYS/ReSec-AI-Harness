//! P09-U02 integration tests: live Python `rlm.kg.*` RPC bridge backed by
//! on-disk `knowledge-graph.sqlite`, reopen durability, and deterministic fact
//! extraction with temporal contradiction supersession.
#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use resec_core::kernel::bootstrap::build_rlm_bootstrap_code;
use resec_core::kernel::manager::{KernelStartOptions, ReplKernelManager};
use resec_core::kernel::shared::{
    ExecuteOptions, ExecuteStatus, HostRequestHandlers, KernelManagerOptions, KernelShutdownOptions,
};
use resec_core::kg::{extract_facts_from_text, ingest_extracted_facts, KnowledgeGraphStore};
use resec_core::session::manager::SessionManager;
use resec_core::session_engine::runtime_wiring::{wire_session_runtime, RlmWiring};
use serde_json::Value;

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
    panic!("no Python >=3.10 interpreter found for P09-U02 KG tests");
}

fn kernel_options(cwd: &Path, host_handlers: HostRequestHandlers) -> KernelManagerOptions {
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
        session_id: Some("p09-u02-kg-repl".to_string()),
        host_handlers,
        python_skills: Vec::new(),
        snapshot: None,
        bootstrap_code: Some(build_rlm_bootstrap_code(&[])),
        stderr_log_path: None,
        on_background_work_settled: None,
    }
}

#[tokio::test]
async fn live_python_rlm_kg_roundtrip_persists_across_reopen() {
    let dir = tempfile::tempdir().expect("tempdir");
    let agent_dir = dir.path().join("agent");
    std::fs::create_dir_all(&agent_dir).expect("mkdir");

    let wiring = wire_session_runtime(
        SessionManager::in_memory(dir.path()),
        &agent_dir,
        RlmWiring::default(),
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

    let cell = "\
        import json\n\
        e1 = await rlm.kg.add_entity('service', 'billing-api', properties={'port': 8080})\n\
        e2 = await rlm.kg.add_entity('vulnerability', 'CVE-2026-4242', properties={'severity': 'critical'})\n\
        rel = await rlm.kg.add_relation(e1['entityId'], 'affected_by', e2['entityId'], properties={'verified': True})\n\
        nb = await rlm.kg.neighbors(e1['entityId'], depth=1)\n\
        sr = await rlm.kg.search('billing-api', kind='service')\n\
        qr = await rlm.kg.query('CVE-2026-4242', limit=5)\n\
        st = await rlm.kg.stats()\n\
        print(json.dumps({\n\
            'e1': e1['entityId'], 'e2': e2['entityId'], 'rel': rel['relationId'],\n\
            'nb_entities': len(nb['entities']), 'nb_rels': len(nb['relations']),\n\
            'sr_count': sr['count'], 'qr_count': qr['count'],\n\
            'stats_entities': st['entityCount'], 'stats_rels': st['relationCount'],\n\
        }))";
    let exec = manager
        .execute(cell, ExecuteOptions::default())
        .await
        .expect("execute rlm.kg sequence");
    assert_eq!(exec.status, ExecuteStatus::Ok, "{:?}", exec.error);

    let out: Value = serde_json::from_str(exec.stdout.trim()).expect("kg json stdout");
    assert_eq!(out["nb_entities"], 2);
    assert_eq!(out["nb_rels"], 1);
    assert_eq!(out["sr_count"], 1);
    assert_eq!(out["qr_count"], 1);
    assert_eq!(out["stats_entities"], 2);
    assert_eq!(out["stats_rels"], 1);

    let _ = manager.shutdown(KernelShutdownOptions::default()).await;
    drop(wiring.kg_store);

    let reopened =
        KnowledgeGraphStore::open(&agent_dir.join("knowledge-graph.sqlite")).expect("reopen kg");
    let stats = reopened.stats().expect("reopened stats");
    assert_eq!(stats.entity_count, 2);
    assert_eq!(stats.relation_count, 1);
    assert_eq!(
        reopened
            .search("billing-api", Some("service"), 5)
            .expect("search")
            .len(),
        1
    );
}

#[test]
fn deterministic_fact_extraction_ingests_and_supersedes_conflicts() {
    let mut store = KnowledgeGraphStore::in_memory().expect("in-memory kg");
    let turn1 = "\
        Reviewed crates/resec-core/src/modes.rs and resec-store for CVE-2026-9901.\n\
        FACT: resec-core uses_crate resec-store\n\
        SUPERSEDE: billing-api status degraded\n";
    let facts1 = extract_facts_from_text(turn1, Some("s-1"));
    let report1 = ingest_extracted_facts(&mut store, &facts1).expect("ingest 1");
    assert!(report1.entities_created >= 5);
    assert_eq!(report1.relations_created, 2);
    assert_eq!(report1.relations_superseded, 0);

    let turn2 = "SUPERSEDE: billing-api status healthy\n";
    let facts2 = extract_facts_from_text(turn2, Some("s-2"));
    let report2 = ingest_extracted_facts(&mut store, &facts2).expect("ingest 2");
    assert_eq!(report2.relations_superseded, 1);

    let billing = store
        .search("billing-api", None, 5)
        .expect("find billing-api")
        .into_iter()
        .next()
        .expect("billing-api exists");
    let nb = store
        .neighbors(&billing.id, Some("status"), 1, false)
        .expect("active status edge");
    assert_eq!(nb.relations.len(), 1);
    let active_target = store
        .get_entity(&nb.relations[0].target_id)
        .expect("target")
        .expect("exists");
    assert_eq!(active_target.name, "healthy");
}
