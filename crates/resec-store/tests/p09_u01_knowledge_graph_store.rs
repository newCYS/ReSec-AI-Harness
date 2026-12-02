//! P09-U01 integration tests for `resec-store::kg::KnowledgeGraphStore`:
//! on-disk persistence, FTS5 search, multi-hop BFS neighbors, temporal
//! invalidation/supersession, stats, and snapshot export/import round-trips.
#![forbid(unsafe_code)]

use std::collections::HashSet;

use resec_store::kg::{KgStoreError, KnowledgeGraphStore};
use resec_types::kg::{
    KgEntityInput, KgQueryFilter, KgRelationInput, KgSnapshot, KG_SNAPSHOT_VERSION,
};
use resec_types::JsonMap;
use serde_json::json;

fn props(entries: &[(&str, serde_json::Value)]) -> JsonMap {
    entries
        .iter()
        .map(|(k, v)| ((*k).to_string(), v.clone()))
        .collect()
}

fn seed_entity(
    store: &mut KnowledgeGraphStore,
    kind: &str,
    name: &str,
    extra: &[(&str, serde_json::Value)],
) -> String {
    let (entity, created) = store
        .upsert_entity(&KgEntityInput {
            kind: kind.to_string(),
            name: name.to_string(),
            properties: props(extra),
            confidence: Some(0.95),
            ..Default::default()
        })
        .expect("upsert entity");
    assert!(created);
    entity.id
}

#[test]
fn on_disk_reopen_fts5_search_and_multi_hop_neighbors() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("kg").join("graph.sqlite");

    let (auth_id, token_id, key_id) = {
        let mut store = KnowledgeGraphStore::open(&db_path).expect("open store");
        let auth = seed_entity(
            &mut store,
            "service",
            "auth-gateway",
            &[("module", json!("crates/resec-core/src/auth"))],
        );
        let token = seed_entity(
            &mut store,
            "concept",
            "oauth2-pkce-token",
            &[("transport", json!("loopback"))],
        );
        let key = seed_entity(
            &mut store,
            "secret_store",
            "keyring-backend",
            &[("encryption", json!("os-native"))],
        );

        let (_r1, c1) = store
            .upsert_relation(&KgRelationInput {
                source_id: auth.clone(),
                relation: "issues".to_string(),
                target_id: token.clone(),
                ..Default::default()
            })
            .expect("auth->token");
        assert!(c1);
        store
            .upsert_relation(&KgRelationInput {
                source_id: token.clone(),
                relation: "persisted_in".to_string(),
                target_id: key.clone(),
                ..Default::default()
            })
            .expect("token->key");
        (auth, token, key)
    };

    let reopened = KnowledgeGraphStore::open(&db_path).expect("reopen store");
    let hits = reopened
        .search("loopback pkce", Some("concept"), 10)
        .expect("fts search");
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].id, token_id);

    let hop1 = reopened.neighbors(&auth_id, None, 1, false).expect("1-hop");
    let ids1: HashSet<&str> = hop1.entities.iter().map(|e| e.id.as_str()).collect();
    assert!(ids1.contains(auth_id.as_str()));
    assert!(ids1.contains(token_id.as_str()));
    assert!(!ids1.contains(key_id.as_str()));

    let hop2 = reopened.neighbors(&auth_id, None, 2, false).expect("2-hop");
    let ids2: HashSet<&str> = hop2.entities.iter().map(|e| e.id.as_str()).collect();
    assert!(ids2.contains(key_id.as_str()));
    assert_eq!(hop2.relations.len(), 2);
}

#[test]
fn temporal_supersession_and_entity_invalidation_hide_stale_edges() {
    let mut store = KnowledgeGraphStore::in_memory().expect("in-memory store");
    let svc_id = seed_entity(&mut store, "service", "decision-api", &[]);
    let old_model = seed_entity(&mut store, "model", "gpt-4o-mini", &[]);
    let new_model = seed_entity(&mut store, "model", "deepseek-chat", &[]);

    store
        .upsert_relation(&KgRelationInput {
            source_id: svc_id.clone(),
            relation: "uses_model".to_string(),
            target_id: old_model.clone(),
            confidence: Some(0.7),
            ..Default::default()
        })
        .expect("initial edge");

    let (active_rel, expired_count) = store
        .supersede_relation(&KgRelationInput {
            source_id: svc_id.clone(),
            relation: "uses_model".to_string(),
            target_id: new_model.clone(),
            confidence: Some(0.98),
            ..Default::default()
        })
        .expect("supersede relation");
    assert_eq!(expired_count, 1);
    assert_eq!(active_rel.target_id, new_model);

    let active_nb = store
        .neighbors(&svc_id, Some("uses_model"), 1, false)
        .expect("active neighbors");
    assert_eq!(active_nb.relations.len(), 1);
    assert_eq!(active_nb.relations[0].target_id, new_model);

    let all_nb = store
        .neighbors(&svc_id, Some("uses_model"), 1, true)
        .expect("all neighbors including superseded");
    assert_eq!(all_nb.relations.len(), 2);

    let stats = store.stats().expect("stats before entity invalidation");
    assert_eq!(stats.entity_count, 3);
    assert_eq!(stats.relation_count, 1);
    assert_eq!(stats.expired_relation_count, 1);

    assert!(store.invalidate_entity(&old_model).expect("invalidate"));
    assert!(store
        .search("gpt-4o-mini", None, 10)
        .expect("search invalidated")
        .is_empty());

    let missing_err = store
        .upsert_relation(&KgRelationInput {
            source_id: svc_id,
            relation: "uses_model".to_string(),
            target_id: old_model,
            ..Default::default()
        })
        .expect_err("inactive endpoint must fail");
    assert!(matches!(missing_err, KgStoreError::EntityNotFound(_)));
}

#[test]
fn query_filters_and_snapshot_roundtrip_preserve_state() {
    let mut store = KnowledgeGraphStore::in_memory().expect("in-memory");
    let cve_id = seed_entity(
        &mut store,
        "vulnerability",
        "CVE-2026-1001",
        &[("severity", json!("high"))],
    );
    let file_id = seed_entity(
        &mut store,
        "file",
        "crates/resec-sandbox/src/process.rs",
        &[],
    );
    store
        .upsert_relation(&KgRelationInput {
            source_id: file_id.clone(),
            relation: "mitigates".to_string(),
            target_id: cve_id,
            confidence: Some(0.9),
            ..Default::default()
        })
        .expect("edge");

    let q_res = store
        .query(
            "CVE-2026-1001",
            10,
            &KgQueryFilter {
                kind: Some("vulnerability".to_string()),
                relation: Some("mitigates".to_string()),
                min_confidence: Some(0.8),
                include_inactive: false,
            },
        )
        .expect("filtered query");
    assert_eq!(q_res.matches.len(), 1);
    assert_eq!(q_res.relations.len(), 1);
    assert_eq!(q_res.neighbors.len(), 1);
    assert_eq!(q_res.neighbors[0].id, file_id);

    let snap = store.export_snapshot().expect("export snapshot");
    let encoded = serde_json::to_string(&snap).expect("serialize snapshot");
    let decoded: KgSnapshot = serde_json::from_str(&encoded).expect("deserialize snapshot");
    assert_eq!(decoded.version, KG_SNAPSHOT_VERSION);

    let mut restored = KnowledgeGraphStore::in_memory().expect("restored store");
    let imported = restored.import_snapshot(&decoded).expect("import snapshot");
    assert_eq!(imported, 3);
    assert_eq!(
        restored.stats().expect("stats"),
        store.stats().expect("stats")
    );
}
