//! Host request handlers for `rlm.kg` (`kg.add_entity`, `kg.add_relation`,
//! `kg.neighbors`, `kg.search`, `kg.query`, `kg.stats`).
#![forbid(unsafe_code)]

use std::sync::{Arc, Mutex};

use anyhow::{anyhow, Context};
use resec_store::kg::KnowledgeGraphStore;
use resec_types::kg::{KgEntityInput, KgQueryFilter, KgRelationInput};
use resec_types::JsonMap;
use serde_json::{json, Value};

use crate::kernel::shared::{host_handler, HostRequestHandlers};

/// Shared mutex-guarded handle to a session's [`KnowledgeGraphStore`].
pub type SharedKgStore = Arc<Mutex<KnowledgeGraphStore>>;

/// Registers all `kg.*` host request handlers backing `resec-runtime/src/rlm/kg.py`.
pub fn register_kg_host_handlers(
    store: SharedKgStore,
    session_id: Option<String>,
    handlers: &mut HostRequestHandlers,
) {
    register_add_entity(Arc::clone(&store), session_id.clone(), handlers);
    register_add_relation(Arc::clone(&store), session_id, handlers);
    register_neighbors(Arc::clone(&store), handlers);
    register_search(Arc::clone(&store), handlers);
    register_query(Arc::clone(&store), handlers);
    register_stats(store, handlers);
}

fn lock_store(store: &SharedKgStore) -> std::sync::MutexGuard<'_, KnowledgeGraphStore> {
    store
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn required_non_empty_str<'a>(data: &'a Value, keys: &[&str], op: &str) -> anyhow::Result<&'a str> {
    for key in keys {
        if let Some(raw) = data.get(*key).and_then(Value::as_str) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Ok(trimmed);
            }
        }
    }
    Err(anyhow!("{op} requires non-empty {}", keys[0]))
}

fn optional_str(data: &Value, keys: &[&str]) -> Option<String> {
    for key in keys {
        if let Some(raw) = data.get(*key).and_then(Value::as_str) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

fn optional_properties(data: &Value) -> anyhow::Result<JsonMap> {
    match data.get("properties") {
        None | Some(Value::Null) => Ok(JsonMap::new()),
        Some(Value::Object(map)) => Ok(map.clone()),
        Some(_) => Err(anyhow!("properties must be a JSON object")),
    }
}

fn register_add_entity(
    store: SharedKgStore,
    session_id: Option<String>,
    handlers: &mut HostRequestHandlers,
) {
    handlers.register(
        "kg.add_entity",
        host_handler(move |payload| {
            let store = Arc::clone(&store);
            let session_id = session_id.clone();
            Box::pin(async move {
                let data = &payload.data;
                let kind = required_non_empty_str(data, &["kind"], "kg.add_entity")?.to_string();
                let name = required_non_empty_str(data, &["name"], "kg.add_entity")?.to_string();
                let id = optional_str(data, &["entityId", "entity_id"]);
                let properties = optional_properties(data)?;
                let confidence = data.get("confidence").and_then(Value::as_f64);
                let input = KgEntityInput {
                    id,
                    kind,
                    name,
                    properties,
                    confidence,
                    source_session_id: session_id,
                };
                let (entity, created) = lock_store(&store)
                    .upsert_entity(&input)
                    .context("kg.add_entity")?;
                Ok(json!({
                    "entityId": entity.id,
                    "created": created,
                    "entity": entity,
                }))
            })
        }),
    );
}

fn register_add_relation(
    store: SharedKgStore,
    session_id: Option<String>,
    handlers: &mut HostRequestHandlers,
) {
    handlers.register(
        "kg.add_relation",
        host_handler(move |payload| {
            let store = Arc::clone(&store);
            let session_id = session_id.clone();
            Box::pin(async move {
                let data = &payload.data;
                let source_id =
                    required_non_empty_str(data, &["sourceId", "source_id"], "kg.add_relation")?
                        .to_string();
                let relation =
                    required_non_empty_str(data, &["relation"], "kg.add_relation")?.to_string();
                let target_id =
                    required_non_empty_str(data, &["targetId", "target_id"], "kg.add_relation")?
                        .to_string();
                let properties = optional_properties(data)?;
                let confidence = data.get("confidence").and_then(Value::as_f64);
                let supersede = data
                    .get("supersede")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let input = KgRelationInput {
                    source_id,
                    relation,
                    target_id,
                    properties,
                    confidence,
                    source_session_id: session_id,
                };
                let mut guard = lock_store(&store);
                let (rel, created, superseded_count) = if supersede {
                    let (rel, expired) = guard
                        .supersede_relation(&input)
                        .context("kg.add_relation")?;
                    (rel, true, expired)
                } else {
                    let (rel, created) =
                        guard.upsert_relation(&input).context("kg.add_relation")?;
                    (rel, created, 0)
                };
                Ok(json!({
                    "relationId": rel.id,
                    "created": created,
                    "supersededCount": superseded_count,
                    "relation": rel,
                }))
            })
        }),
    );
}

fn register_neighbors(store: SharedKgStore, handlers: &mut HostRequestHandlers) {
    handlers.register(
        "kg.neighbors",
        host_handler(move |payload| {
            let store = Arc::clone(&store);
            Box::pin(async move {
                let data = &payload.data;
                let entity_id =
                    required_non_empty_str(data, &["entityId", "entity_id"], "kg.neighbors")?
                        .to_string();
                let relation = optional_str(data, &["relation"]);
                let depth = data
                    .get("depth")
                    .and_then(Value::as_u64)
                    .and_then(|v| usize::try_from(v).ok())
                    .unwrap_or(1);
                let include_inactive = data
                    .get("includeInactive")
                    .or_else(|| data.get("include_inactive"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                let res = lock_store(&store)
                    .neighbors(&entity_id, relation.as_deref(), depth, include_inactive)
                    .context("kg.neighbors")?;
                Ok(serde_json::to_value(&res)?)
            })
        }),
    );
}

fn register_search(store: SharedKgStore, handlers: &mut HostRequestHandlers) {
    handlers.register(
        "kg.search",
        host_handler(move |payload| {
            let store = Arc::clone(&store);
            Box::pin(async move {
                let data = &payload.data;
                let text = required_non_empty_str(data, &["text"], "kg.search")?.to_string();
                let kind = optional_str(data, &["kind"]);
                let limit = data
                    .get("limit")
                    .and_then(Value::as_u64)
                    .and_then(|v| usize::try_from(v).ok())
                    .unwrap_or(10);
                let matches = lock_store(&store)
                    .search(&text, kind.as_deref(), limit)
                    .context("kg.search")?;
                let count = matches.len();
                Ok(json!({
                    "matches": matches,
                    "count": count,
                }))
            })
        }),
    );
}

fn register_query(store: SharedKgStore, handlers: &mut HostRequestHandlers) {
    handlers.register(
        "kg.query",
        host_handler(move |payload| {
            let store = Arc::clone(&store);
            Box::pin(async move {
                let data = &payload.data;
                let query_text = required_non_empty_str(data, &["query"], "kg.query")?.to_string();
                let limit = data
                    .get("limit")
                    .and_then(Value::as_u64)
                    .and_then(|v| usize::try_from(v).ok())
                    .unwrap_or(10);
                let filter = parse_query_filter(data.get("filters"));
                let res = lock_store(&store)
                    .query(&query_text, limit, &filter)
                    .context("kg.query")?;
                let count = res.matches.len();
                Ok(json!({
                    "matches": res.matches,
                    "relations": res.relations,
                    "neighbors": res.neighbors,
                    "count": count,
                }))
            })
        }),
    );
}

fn parse_query_filter(raw: Option<&Value>) -> KgQueryFilter {
    let Some(map) = raw.and_then(Value::as_object) else {
        return KgQueryFilter::default();
    };
    let get_opt_str = |key: &str| {
        map.get(key)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    KgQueryFilter {
        kind: get_opt_str("kind"),
        relation: get_opt_str("relation"),
        min_confidence: map
            .get("minConfidence")
            .or_else(|| map.get("min_confidence"))
            .and_then(Value::as_f64),
        include_inactive: map
            .get("includeInactive")
            .or_else(|| map.get("include_inactive"))
            .and_then(Value::as_bool)
            .unwrap_or(false),
    }
}

fn register_stats(store: SharedKgStore, handlers: &mut HostRequestHandlers) {
    handlers.register(
        "kg.stats",
        host_handler(move |_payload| {
            let store = Arc::clone(&store);
            Box::pin(async move {
                let stats = lock_store(&store).stats().context("kg.stats")?;
                Ok(serde_json::to_value(&stats)?)
            })
        }),
    );
}
