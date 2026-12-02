//! Schema initialization and pragma setup for [`super::KnowledgeGraphStore`].
#![forbid(unsafe_code)]

use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::Connection;

use super::KgStoreError;

/// Latest SQLite schema version for the dynamic knowledge graph.
pub const CURRENT_KG_SCHEMA_VERSION: u32 = 1;

const KG_SCHEMA_V1: &str = r"
CREATE TABLE IF NOT EXISTS kg_entities (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    properties_json TEXT NOT NULL,
    confidence REAL NOT NULL,
    source_session_id TEXT,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    valid_until_ms INTEGER
);

CREATE INDEX IF NOT EXISTS idx_kg_entities_kind_name
    ON kg_entities(kind, name);

CREATE TABLE IF NOT EXISTS kg_relations (
    id TEXT PRIMARY KEY,
    source_id TEXT NOT NULL REFERENCES kg_entities(id) ON DELETE CASCADE,
    relation TEXT NOT NULL,
    target_id TEXT NOT NULL REFERENCES kg_entities(id) ON DELETE CASCADE,
    properties_json TEXT NOT NULL,
    confidence REAL NOT NULL,
    source_session_id TEXT,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    valid_until_ms INTEGER
);

CREATE INDEX IF NOT EXISTS idx_kg_relations_source
    ON kg_relations(source_id, relation);
CREATE INDEX IF NOT EXISTS idx_kg_relations_target
    ON kg_relations(target_id, relation);

CREATE VIRTUAL TABLE IF NOT EXISTS kg_entities_fts USING fts5(
    entity_id UNINDEXED,
    kind,
    name,
    properties_text,
    tokenize = 'unicode61'
);
";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KgStorageKind {
    File,
    Memory,
}

/// Apply SQLite pragmas (`foreign_keys`, `busy_timeout`, and `WAL` on disk).
pub(crate) fn configure_connection(
    conn: &Connection,
    kind: KgStorageKind,
) -> Result<(), KgStoreError> {
    conn.pragma_update(None, "foreign_keys", "ON")?;
    conn.pragma_update(None, "busy_timeout", 5_000)?;
    if kind == KgStorageKind::File {
        let _mode: String = conn.query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
    }
    Ok(())
}

/// Apply knowledge-graph migrations and validate schema version compatibility.
pub(crate) fn apply_migrations(conn: &mut Connection) -> Result<u32, KgStoreError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS kg_meta (
            version INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            applied_at_ms INTEGER NOT NULL
        );",
    )?;

    let raw_version: i64 =
        conn.query_row("SELECT COALESCE(MAX(version), 0) FROM kg_meta", [], |row| {
            row.get(0)
        })?;
    if raw_version < 0 {
        return Err(KgStoreError::UnsupportedSchemaVersion {
            found: u32::MAX,
            supported: CURRENT_KG_SCHEMA_VERSION,
        });
    }
    let current = u32::try_from(raw_version).unwrap_or(u32::MAX);
    if current > CURRENT_KG_SCHEMA_VERSION {
        return Err(KgStoreError::UnsupportedSchemaVersion {
            found: current,
            supported: CURRENT_KG_SCHEMA_VERSION,
        });
    }

    if current < 1 {
        let tx = conn.transaction()?;
        tx.execute_batch(KG_SCHEMA_V1)?;
        tx.execute(
            "INSERT INTO kg_meta (version, name, applied_at_ms) VALUES (?1, ?2, ?3)",
            (1_i64, "initial_kg_schema", now_unix_ms_i64()),
        )?;
        tx.commit()?;
    }

    Ok(CURRENT_KG_SCHEMA_VERSION)
}

pub(crate) fn now_unix_ms_i64() -> i64 {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    i64::try_from(millis).unwrap_or(i64::MAX)
}
