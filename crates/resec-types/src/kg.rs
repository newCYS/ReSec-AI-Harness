//! Dynamic knowledge-graph wire and domain types for ReSec AI.
//!
//! Shared across `resec-store` (SQLite/FTS5 persistence), `resec-core`
//! (host handlers, fact extractor, context compiler), and `rlm.kg.*` Python IPC.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::JsonMap;

/// Schema version for portable [`KgSnapshot`] bundles.
pub const KG_SNAPSHOT_VERSION: u32 = 1;

/// One entity node persisted in the dynamic knowledge graph.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KgEntity {
    pub id: String,
    pub kind: String,
    pub name: String,
    #[serde(default)]
    pub properties: JsonMap,
    pub confidence: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_session_id: Option<String>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_until_ms: Option<u64>,
}

/// One directed relation edge between two [`KgEntity`] nodes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KgRelation {
    pub id: String,
    pub source_id: String,
    pub relation: String,
    pub target_id: String,
    #[serde(default)]
    pub properties: JsonMap,
    pub confidence: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_session_id: Option<String>,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_until_ms: Option<u64>,
}

/// Input payload for creating or updating a [`KgEntity`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KgEntityInput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub kind: String,
    pub name: String,
    #[serde(default)]
    pub properties: JsonMap,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_session_id: Option<String>,
}

/// Input payload for creating, updating, or superseding a [`KgRelation`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KgRelationInput {
    pub source_id: String,
    pub relation: String,
    pub target_id: String,
    #[serde(default)]
    pub properties: JsonMap,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_session_id: Option<String>,
}

/// Optional filters applied by `KnowledgeGraphStore::query`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct KgQueryFilter {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub relation: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_confidence: Option<f64>,
    pub include_inactive: bool,
}

/// Neighborhood traversal envelope returned by `neighbors`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KgNeighborResult {
    pub entity_id: String,
    pub depth: usize,
    #[serde(default)]
    pub entities: Vec<KgEntity>,
    #[serde(default)]
    pub relations: Vec<KgRelation>,
}

/// Combined FTS5 match + 1-hop graph neighborhood returned by `query`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KgQueryResult {
    #[serde(default)]
    pub matches: Vec<KgEntity>,
    #[serde(default)]
    pub relations: Vec<KgRelation>,
    #[serde(default)]
    pub neighbors: Vec<KgEntity>,
}

/// Summary statistics for a knowledge graph store.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KgStats {
    pub entity_count: u64,
    pub relation_count: u64,
    pub expired_entity_count: u64,
    pub expired_relation_count: u64,
    #[serde(default)]
    pub kinds: BTreeMap<String, u64>,
    #[serde(default)]
    pub relations: BTreeMap<String, u64>,
}

/// Portable snapshot of all entities and relations in a knowledge graph.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KgSnapshot {
    pub version: u32,
    #[serde(default)]
    pub entities: Vec<KgEntity>,
    #[serde(default)]
    pub relations: Vec<KgRelation>,
}

impl Default for KgSnapshot {
    fn default() -> Self {
        Self {
            version: KG_SNAPSHOT_VERSION,
            entities: Vec::new(),
            relations: Vec::new(),
        }
    }
}
