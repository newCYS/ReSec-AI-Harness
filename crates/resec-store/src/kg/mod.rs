//! Persistent `SQLite` + `FTS5` dynamic knowledge graph store.
//!
//! Stores entities, directed typed relations with temporal validity (`valid_until_ms`),
//! full-text entity search via `FTS5`, bounded multi-hop BFS neighborhoods, and
//! portable snapshots.
#![forbid(unsafe_code)]

mod schema;

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fs;
use std::path::Path;

use resec_types::kg::{
    KgEntity, KgEntityInput, KgNeighborResult, KgQueryFilter, KgQueryResult, KgRelation,
    KgRelationInput, KgSnapshot, KgStats, KG_SNAPSHOT_VERSION,
};
use resec_types::JsonMap;
use rusqlite::{params, Connection, OptionalExtension, Row, Transaction};
use serde_json::Value;
use thiserror::Error;
use uuid::Uuid;

use schema::{apply_migrations, configure_connection, now_unix_ms_i64, KgStorageKind};

const MAX_SEARCH_TERMS: usize = 32;
const DEFAULT_SEARCH_LIMIT: usize = 20;
const MAX_SEARCH_LIMIT: usize = 500;
const MIN_BFS_DEPTH: usize = 1;
const MAX_BFS_DEPTH: usize = 4;

/// Errors returned by [`KnowledgeGraphStore`].
#[derive(Debug, Error)]
pub enum KgStoreError {
    /// Underlying `SQLite` failure.
    #[error("knowledge graph sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// Filesystem failure while creating database parent directory.
    #[error("knowledge graph I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Property map JSON serialization/deserialization error.
    #[error("knowledge graph json error: {0}")]
    Json(#[from] serde_json::Error),
    /// Caller supplied an empty or malformed identifier/field.
    #[error("invalid knowledge graph input: {0}")]
    InvalidInput(String),
    /// Referenced source or target entity does not exist or is inactive.
    #[error("knowledge graph entity not found: {0}")]
    EntityNotFound(String),
    /// Database schema version is newer than this binary supports.
    #[error("unsupported knowledge graph schema version {found} (max supported {supported})")]
    UnsupportedSchemaVersion { found: u32, supported: u32 },
}

/// Persistent dynamic knowledge graph backed by `SQLite` + `FTS5`.
pub struct KnowledgeGraphStore {
    conn: Connection,
}

impl KnowledgeGraphStore {
    /// Opens or creates an on-disk `SQLite` knowledge graph database.
    ///
    /// # Errors
    ///
    /// Returns [`KgStoreError`] when parent directory creation, pragma setup,
    /// or schema migration fails.
    pub fn open(path: &Path) -> Result<Self, KgStoreError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let mut conn = Connection::open(path)?;
        configure_connection(&conn, KgStorageKind::File)?;
        apply_migrations(&mut conn)?;
        Ok(Self { conn })
    }

    /// Creates an ephemeral in-memory knowledge graph database.
    ///
    /// # Errors
    ///
    /// Returns [`KgStoreError`] if `SQLite` initialization or migrations fail.
    pub fn in_memory() -> Result<Self, KgStoreError> {
        let mut conn = Connection::open_in_memory()?;
        configure_connection(&conn, KgStorageKind::Memory)?;
        apply_migrations(&mut conn)?;
        Ok(Self { conn })
    }

    /// Inserts or updates an entity node and refreshes its `FTS5` entry.
    ///
    /// Returns `(entity, created)` where `created` is `true` on initial insert.
    ///
    /// # Errors
    ///
    /// Returns [`KgStoreError::InvalidInput`] on empty `kind`/`name`, or database errors.
    pub fn upsert_entity(
        &mut self,
        input: &KgEntityInput,
    ) -> Result<(KgEntity, bool), KgStoreError> {
        let kind = validate_non_empty(&input.kind, "entity.kind")?;
        let name = validate_non_empty(&input.name, "entity.name")?;
        let explicit_id = normalize_optional_id(input.id.as_deref())?;
        let confidence = clamp_confidence(input.confidence);
        let props_json = serde_json::to_string(&input.properties)?;
        let props_text = flatten_properties_text(&input.properties);
        let now_ms = now_unix_ms_i64();

        let tx = self.conn.transaction()?;
        let existing_id = resolve_existing_entity_id(&tx, explicit_id.as_deref(), kind, name)?;
        let (entity_id, created, created_at_ms) = if let Some((id, created_at)) = existing_id {
            tx.execute(
                "UPDATE kg_entities
                 SET kind = ?2, name = ?3, properties_json = ?4, confidence = ?5,
                     source_session_id = ?6, updated_at_ms = ?7, valid_until_ms = NULL
                 WHERE id = ?1",
                params![
                    id,
                    kind,
                    name,
                    props_json,
                    confidence,
                    input.source_session_id,
                    now_ms
                ],
            )?;
            (id, false, created_at)
        } else {
            let id = explicit_id.unwrap_or_else(|| format!("ent_{}", Uuid::new_v4()));
            tx.execute(
                "INSERT INTO kg_entities
                 (id, kind, name, properties_json, confidence, source_session_id,
                  created_at_ms, updated_at_ms, valid_until_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7, NULL)",
                params![
                    id,
                    kind,
                    name,
                    props_json,
                    confidence,
                    input.source_session_id,
                    now_ms
                ],
            )?;
            (id, true, now_ms)
        };
        refresh_entity_fts(&tx, &entity_id, kind, name, &props_text)?;
        tx.commit()?;

        let entity = KgEntity {
            id: entity_id,
            kind: kind.to_string(),
            name: name.to_string(),
            properties: input.properties.clone(),
            confidence,
            source_session_id: input.source_session_id.clone(),
            created_at_ms: i64_to_u64(created_at_ms),
            updated_at_ms: i64_to_u64(now_ms),
            valid_until_ms: None,
        };
        Ok((entity, created))
    }

    /// Fetches an entity by `id` regardless of active/expired status.
    ///
    /// # Errors
    ///
    /// Returns [`KgStoreError`] on query or JSON decode failure.
    pub fn get_entity(&self, id: &str) -> Result<Option<KgEntity>, KgStoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, kind, name, properties_json, confidence, source_session_id,
                    created_at_ms, updated_at_ms, valid_until_ms
             FROM kg_entities WHERE id = ?1",
        )?;
        stmt.query_row([id], row_to_entity).optional()?.transpose()
    }

    /// Temporally invalidates an entity (`valid_until_ms = now`) and removes it from `FTS5`.
    ///
    /// # Errors
    ///
    /// Returns [`KgStoreError`] if database updates fail.
    pub fn invalidate_entity(&mut self, id: &str) -> Result<bool, KgStoreError> {
        let now_ms = now_unix_ms_i64();
        let tx = self.conn.transaction()?;
        let changed = tx.execute(
            "UPDATE kg_entities SET valid_until_ms = ?2, updated_at_ms = ?2
             WHERE id = ?1 AND valid_until_ms IS NULL",
            params![id, now_ms],
        )?;
        if changed > 0 {
            tx.execute("DELETE FROM kg_entities_fts WHERE entity_id = ?1", [id])?;
            tx.execute(
                "UPDATE kg_relations SET valid_until_ms = ?2, updated_at_ms = ?2
                 WHERE (source_id = ?1 OR target_id = ?1) AND valid_until_ms IS NULL",
                params![id, now_ms],
            )?;
        }
        tx.commit()?;
        Ok(changed > 0)
    }

    /// Inserts or updates an active directed relation between two active entities.
    ///
    /// Returns `(relation, created)`.
    ///
    /// # Errors
    ///
    /// Returns [`KgStoreError::EntityNotFound`] when either endpoint is missing or expired,
    /// or [`KgStoreError::InvalidInput`] on an empty relation label.
    pub fn upsert_relation(
        &mut self,
        input: &KgRelationInput,
    ) -> Result<(KgRelation, bool), KgStoreError> {
        let tx = self.conn.transaction()?;
        let res = upsert_relation_tx(&tx, input)?;
        tx.commit()?;
        Ok(res)
    }

    /// Temporally invalidates active edges matching `(source_id, relation, target_id)`.
    ///
    /// # Errors
    ///
    /// Returns [`KgStoreError`] on database failure.
    pub fn invalidate_relation(
        &mut self,
        source_id: &str,
        relation: &str,
        target_id: &str,
    ) -> Result<usize, KgStoreError> {
        let now_ms = now_unix_ms_i64();
        let changed = self.conn.execute(
            "UPDATE kg_relations SET valid_until_ms = ?4, updated_at_ms = ?4
             WHERE source_id = ?1 AND relation = ?2 AND target_id = ?3
               AND valid_until_ms IS NULL",
            params![source_id, relation, target_id, now_ms],
        )?;
        Ok(changed)
    }

    /// Resolves temporal contradictions for functional relations by expiring prior
    /// active edges with `(source_id, relation)` pointing to other targets, then upserts
    /// the new edge inside a single transaction.
    ///
    /// # Errors
    ///
    /// Returns [`KgStoreError`] when endpoints are missing/inactive or database writes fail.
    pub fn supersede_relation(
        &mut self,
        input: &KgRelationInput,
    ) -> Result<(KgRelation, usize), KgStoreError> {
        let relation_name = validate_non_empty(&input.relation, "relation.relation")?;
        let source_id = validate_non_empty(&input.source_id, "relation.source_id")?;
        let target_id = validate_non_empty(&input.target_id, "relation.target_id")?;
        let now_ms = now_unix_ms_i64();
        let tx = self.conn.transaction()?;
        ensure_active_entity(&tx, source_id)?;
        ensure_active_entity(&tx, target_id)?;
        let expired = tx.execute(
            "UPDATE kg_relations SET valid_until_ms = ?4, updated_at_ms = ?4
             WHERE source_id = ?1 AND relation = ?2 AND target_id != ?3
               AND valid_until_ms IS NULL",
            params![source_id, relation_name, target_id, now_ms],
        )?;
        let (rel, _) = upsert_relation_tx(&tx, input)?;
        tx.commit()?;
        Ok((rel, expired))
    }

    /// Traverses bidirectional neighbors of `entity_id` up to `depth` hops (`1..=4`).
    ///
    /// # Errors
    ///
    /// Returns [`KgStoreError`] on database or JSON decode errors.
    pub fn neighbors(
        &self,
        entity_id: &str,
        relation: Option<&str>,
        depth: usize,
        include_inactive: bool,
    ) -> Result<KgNeighborResult, KgStoreError> {
        let depth = depth.clamp(MIN_BFS_DEPTH, MAX_BFS_DEPTH);
        let mut visited = HashSet::new();
        visited.insert(entity_id.to_string());
        let mut frontier: VecDeque<(String, usize)> = VecDeque::new();
        frontier.push_back((entity_id.to_string(), 0));

        let mut seen_rel_ids = HashSet::new();
        let mut collected_relations = Vec::new();
        let mut collected_entities = Vec::new();
        if let Some(root) = self.get_entity(entity_id)? {
            if include_inactive || root.valid_until_ms.is_none() {
                collected_entities.push(root);
            }
        }

        while let Some((node_id, hop)) = frontier.pop_front() {
            if hop >= depth {
                continue;
            }
            for rel in self.incident_relations(&node_id, relation, include_inactive)? {
                if seen_rel_ids.insert(rel.id.clone()) {
                    collected_relations.push(rel.clone());
                }
                let peer = if rel.source_id == node_id {
                    rel.target_id
                } else {
                    rel.source_id
                };
                if visited.insert(peer.clone()) {
                    if let Some(ent) = self.get_entity(&peer)? {
                        if include_inactive || ent.valid_until_ms.is_none() {
                            collected_entities.push(ent);
                        }
                    }
                    frontier.push_back((peer, hop + 1));
                }
            }
        }

        Ok(KgNeighborResult {
            entity_id: entity_id.to_string(),
            depth,
            entities: collected_entities,
            relations: collected_relations,
        })
    }

    /// Runs `FTS5` search (with punctuation-safe fallback) across active entities.
    ///
    /// # Errors
    ///
    /// Returns [`KgStoreError`] on query failure.
    pub fn search(
        &self,
        text: &str,
        kind: Option<&str>,
        limit: usize,
    ) -> Result<Vec<KgEntity>, KgStoreError> {
        let limit = clamp_limit(limit);
        let kind_filter = kind.map(str::trim).filter(|k| !k.is_empty());
        let Some(fts_expr) = build_kg_match_expression(text) else {
            return self.like_search(text, kind_filter, limit, false);
        };
        let mut stmt = self.conn.prepare(
            "SELECT e.id, e.kind, e.name, e.properties_json, e.confidence, e.source_session_id,
                    e.created_at_ms, e.updated_at_ms, e.valid_until_ms
             FROM kg_entities_fts f
             JOIN kg_entities e ON e.id = f.entity_id
             WHERE kg_entities_fts MATCH ?1
               AND e.valid_until_ms IS NULL
               AND (?2 IS NULL OR e.kind = ?2)
             ORDER BY bm25(kg_entities_fts) ASC, e.updated_at_ms DESC, e.id ASC
             LIMIT ?3",
        )?;
        let rows = stmt.query_map(
            params![
                fts_expr,
                kind_filter,
                i64::try_from(limit).unwrap_or(i64::MAX)
            ],
            row_to_entity,
        )?;
        collect_entities(rows)
    }

    /// Queries matching entities by text and filters, plus their 1-hop relations and neighbors.
    ///
    /// # Errors
    ///
    /// Returns [`KgStoreError`] on query failure.
    pub fn query(
        &self,
        query_text: &str,
        limit: usize,
        filter: &KgQueryFilter,
    ) -> Result<KgQueryResult, KgStoreError> {
        let limit = clamp_limit(limit);
        let kind_filter = filter
            .kind
            .as_deref()
            .map(str::trim)
            .filter(|k| !k.is_empty());
        let raw_matches = if filter.include_inactive {
            self.like_search(query_text, kind_filter, limit, true)?
        } else {
            self.search(query_text, kind_filter, limit)?
        };
        let min_conf = filter.min_confidence.unwrap_or(0.0);
        let matches: Vec<KgEntity> = raw_matches
            .into_iter()
            .filter(|e| e.confidence >= min_conf)
            .collect();

        let rel_filter = filter
            .relation
            .as_deref()
            .map(str::trim)
            .filter(|r| !r.is_empty());
        let mut seen_rels = HashSet::new();
        let mut seen_neighbors: HashSet<String> = matches.iter().map(|e| e.id.clone()).collect();
        let mut relations = Vec::new();
        let mut neighbors = Vec::new();
        for ent in &matches {
            for rel in self.incident_relations(&ent.id, rel_filter, filter.include_inactive)? {
                if rel.confidence < min_conf {
                    continue;
                }
                if seen_rels.insert(rel.id.clone()) {
                    relations.push(rel.clone());
                }
                let peer = if rel.source_id == ent.id {
                    &rel.target_id
                } else {
                    &rel.source_id
                };
                if seen_neighbors.insert(peer.clone()) {
                    if let Some(peer_ent) = self.get_entity(peer)? {
                        if (filter.include_inactive || peer_ent.valid_until_ms.is_none())
                            && peer_ent.confidence >= min_conf
                        {
                            neighbors.push(peer_ent);
                        }
                    }
                }
            }
        }
        Ok(KgQueryResult {
            matches,
            relations,
            neighbors,
        })
    }

    /// Computes active/expired counts and per-kind/per-relation breakdowns.
    ///
    /// # Errors
    ///
    /// Returns [`KgStoreError`] on query failure.
    pub fn stats(&self) -> Result<KgStats, KgStoreError> {
        let entity_count = query_count(
            &self.conn,
            "SELECT COUNT(*) FROM kg_entities WHERE valid_until_ms IS NULL",
        )?;
        let expired_entity_count = query_count(
            &self.conn,
            "SELECT COUNT(*) FROM kg_entities WHERE valid_until_ms IS NOT NULL",
        )?;
        let relation_count = query_count(
            &self.conn,
            "SELECT COUNT(*) FROM kg_relations WHERE valid_until_ms IS NULL",
        )?;
        let expired_relation_count = query_count(
            &self.conn,
            "SELECT COUNT(*) FROM kg_relations WHERE valid_until_ms IS NOT NULL",
        )?;
        let kinds = query_grouped_counts(
            &self.conn,
            "SELECT kind, COUNT(*) FROM kg_entities WHERE valid_until_ms IS NULL GROUP BY kind",
        )?;
        let relations = query_grouped_counts(
            &self.conn,
            "SELECT relation, COUNT(*) FROM kg_relations WHERE valid_until_ms IS NULL GROUP BY relation",
        )?;
        Ok(KgStats {
            entity_count,
            relation_count,
            expired_entity_count,
            expired_relation_count,
            kinds,
            relations,
        })
    }

    /// Exports all entities and relations (including temporal validity) into a snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`KgStoreError`] on query or JSON decode failure.
    pub fn export_snapshot(&self) -> Result<KgSnapshot, KgStoreError> {
        let mut ent_stmt = self.conn.prepare(
            "SELECT id, kind, name, properties_json, confidence, source_session_id,
                    created_at_ms, updated_at_ms, valid_until_ms
             FROM kg_entities ORDER BY created_at_ms ASC, id ASC",
        )?;
        let entities = collect_entities(ent_stmt.query_map([], row_to_entity)?)?;

        let mut rel_stmt = self.conn.prepare(
            "SELECT id, source_id, relation, target_id, properties_json, confidence,
                    source_session_id, created_at_ms, updated_at_ms, valid_until_ms
             FROM kg_relations ORDER BY created_at_ms ASC, id ASC",
        )?;
        let relations = collect_relations(rel_stmt.query_map([], row_to_relation)?)?;
        Ok(KgSnapshot {
            version: KG_SNAPSHOT_VERSION,
            entities,
            relations,
        })
    }

    /// Imports entities and relations from a [`KgSnapshot`], returning total items imported.
    ///
    /// # Errors
    ///
    /// Returns [`KgStoreError::UnsupportedSchemaVersion`] if the snapshot version is newer,
    /// or database/JSON errors.
    pub fn import_snapshot(&mut self, snapshot: &KgSnapshot) -> Result<usize, KgStoreError> {
        if snapshot.version > KG_SNAPSHOT_VERSION {
            return Err(KgStoreError::UnsupportedSchemaVersion {
                found: snapshot.version,
                supported: KG_SNAPSHOT_VERSION,
            });
        }
        let tx = self.conn.transaction()?;
        for ent in &snapshot.entities {
            insert_snapshot_entity(&tx, ent)?;
        }
        for rel in &snapshot.relations {
            insert_snapshot_relation(&tx, rel)?;
        }
        tx.commit()?;
        Ok(snapshot.entities.len() + snapshot.relations.len())
    }

    fn incident_relations(
        &self,
        entity_id: &str,
        relation: Option<&str>,
        include_inactive: bool,
    ) -> Result<Vec<KgRelation>, KgStoreError> {
        let rel_filter = relation.map(str::trim).filter(|r| !r.is_empty());
        let sql = if include_inactive {
            "SELECT id, source_id, relation, target_id, properties_json, confidence,
                    source_session_id, created_at_ms, updated_at_ms, valid_until_ms
             FROM kg_relations
             WHERE (source_id = ?1 OR target_id = ?1)
               AND (?2 IS NULL OR relation = ?2)
             ORDER BY updated_at_ms DESC, id ASC"
        } else {
            "SELECT id, source_id, relation, target_id, properties_json, confidence,
                    source_session_id, created_at_ms, updated_at_ms, valid_until_ms
             FROM kg_relations
             WHERE (source_id = ?1 OR target_id = ?1)
               AND valid_until_ms IS NULL
               AND (?2 IS NULL OR relation = ?2)
             ORDER BY updated_at_ms DESC, id ASC"
        };
        let mut stmt = self.conn.prepare(sql)?;
        let rows = stmt.query_map(params![entity_id, rel_filter], row_to_relation)?;
        collect_relations(rows)
    }

    fn like_search(
        &self,
        text: &str,
        kind: Option<&str>,
        limit: usize,
        include_inactive: bool,
    ) -> Result<Vec<KgEntity>, KgStoreError> {
        let trimmed = text.trim();
        let pattern = format!("%{trimmed}%");
        let sql = if include_inactive {
            "SELECT id, kind, name, properties_json, confidence, source_session_id,
                    created_at_ms, updated_at_ms, valid_until_ms
             FROM kg_entities
             WHERE (?1 = '%%' OR name LIKE ?1 OR kind LIKE ?1 OR properties_json LIKE ?1)
               AND (?2 IS NULL OR kind = ?2)
             ORDER BY updated_at_ms DESC, id ASC
             LIMIT ?3"
        } else {
            "SELECT id, kind, name, properties_json, confidence, source_session_id,
                    created_at_ms, updated_at_ms, valid_until_ms
             FROM kg_entities
             WHERE valid_until_ms IS NULL
               AND (?1 = '%%' OR name LIKE ?1 OR kind LIKE ?1 OR properties_json LIKE ?1)
               AND (?2 IS NULL OR kind = ?2)
             ORDER BY updated_at_ms DESC, id ASC
             LIMIT ?3"
        };
        let mut stmt = self.conn.prepare(sql)?;
        let rows = stmt.query_map(
            params![pattern, kind, i64::try_from(limit).unwrap_or(i64::MAX)],
            row_to_entity,
        )?;
        collect_entities(rows)
    }
}

fn upsert_relation_tx(
    tx: &Transaction<'_>,
    input: &KgRelationInput,
) -> Result<(KgRelation, bool), KgStoreError> {
    let source_id = validate_non_empty(&input.source_id, "relation.source_id")?;
    let relation_name = validate_non_empty(&input.relation, "relation.relation")?;
    let target_id = validate_non_empty(&input.target_id, "relation.target_id")?;
    ensure_active_entity(tx, source_id)?;
    ensure_active_entity(tx, target_id)?;

    let confidence = clamp_confidence(input.confidence);
    let props_json = serde_json::to_string(&input.properties)?;
    let now_ms = now_unix_ms_i64();
    let existing: Option<(String, i64)> = tx
        .query_row(
            "SELECT id, created_at_ms FROM kg_relations
             WHERE source_id = ?1 AND relation = ?2 AND target_id = ?3
               AND valid_until_ms IS NULL
             ORDER BY created_at_ms ASC, id ASC LIMIT 1",
            params![source_id, relation_name, target_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;

    let (rel_id, created, created_at_ms) = if let Some((id, created_at)) = existing {
        tx.execute(
            "UPDATE kg_relations
             SET properties_json = ?2, confidence = ?3, source_session_id = ?4, updated_at_ms = ?5
             WHERE id = ?1",
            params![id, props_json, confidence, input.source_session_id, now_ms],
        )?;
        (id, false, created_at)
    } else {
        let id = format!("rel_{}", Uuid::new_v4());
        tx.execute(
            "INSERT INTO kg_relations
             (id, source_id, relation, target_id, properties_json, confidence,
              source_session_id, created_at_ms, updated_at_ms, valid_until_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8, NULL)",
            params![
                id,
                source_id,
                relation_name,
                target_id,
                props_json,
                confidence,
                input.source_session_id,
                now_ms
            ],
        )?;
        (id, true, now_ms)
    };

    Ok((
        KgRelation {
            id: rel_id,
            source_id: source_id.to_string(),
            relation: relation_name.to_string(),
            target_id: target_id.to_string(),
            properties: input.properties.clone(),
            confidence,
            source_session_id: input.source_session_id.clone(),
            created_at_ms: i64_to_u64(created_at_ms),
            updated_at_ms: i64_to_u64(now_ms),
            valid_until_ms: None,
        },
        created,
    ))
}

fn resolve_existing_entity_id(
    tx: &Transaction<'_>,
    explicit_id: Option<&str>,
    kind: &str,
    name: &str,
) -> Result<Option<(String, i64)>, KgStoreError> {
    if let Some(id) = explicit_id {
        let found = tx
            .query_row(
                "SELECT id, created_at_ms FROM kg_entities WHERE id = ?1",
                [id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        return Ok(found);
    }
    let found = tx
        .query_row(
            "SELECT id, created_at_ms FROM kg_entities
             WHERE kind = ?1 AND name = ?2 AND valid_until_ms IS NULL
             ORDER BY created_at_ms ASC, id ASC LIMIT 1",
            params![kind, name],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    Ok(found)
}

fn ensure_active_entity(tx: &Transaction<'_>, id: &str) -> Result<(), KgStoreError> {
    let active: Option<String> = tx
        .query_row(
            "SELECT id FROM kg_entities WHERE id = ?1 AND valid_until_ms IS NULL",
            [id],
            |row| row.get(0),
        )
        .optional()?;
    if active.is_none() {
        return Err(KgStoreError::EntityNotFound(id.to_string()));
    }
    Ok(())
}

fn refresh_entity_fts(
    tx: &Transaction<'_>,
    entity_id: &str,
    kind: &str,
    name: &str,
    props_text: &str,
) -> Result<(), KgStoreError> {
    tx.execute(
        "DELETE FROM kg_entities_fts WHERE entity_id = ?1",
        [entity_id],
    )?;
    tx.execute(
        "INSERT INTO kg_entities_fts (entity_id, kind, name, properties_text)
         VALUES (?1, ?2, ?3, ?4)",
        params![entity_id, kind, name, props_text],
    )?;
    Ok(())
}

fn insert_snapshot_entity(tx: &Transaction<'_>, ent: &KgEntity) -> Result<(), KgStoreError> {
    let props_json = serde_json::to_string(&ent.properties)?;
    let props_text = flatten_properties_text(&ent.properties);
    let created_ms = u64_to_i64(ent.created_at_ms);
    let updated_ms = u64_to_i64(ent.updated_at_ms);
    let valid_until_ms = ent.valid_until_ms.map(u64_to_i64);
    tx.execute(
        "INSERT OR REPLACE INTO kg_entities
         (id, kind, name, properties_json, confidence, source_session_id,
          created_at_ms, updated_at_ms, valid_until_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            ent.id,
            ent.kind,
            ent.name,
            props_json,
            clamp_confidence(Some(ent.confidence)),
            ent.source_session_id,
            created_ms,
            updated_ms,
            valid_until_ms
        ],
    )?;
    if ent.valid_until_ms.is_none() {
        refresh_entity_fts(tx, &ent.id, &ent.kind, &ent.name, &props_text)?;
    } else {
        tx.execute(
            "DELETE FROM kg_entities_fts WHERE entity_id = ?1",
            [&ent.id],
        )?;
    }
    Ok(())
}

fn insert_snapshot_relation(tx: &Transaction<'_>, rel: &KgRelation) -> Result<(), KgStoreError> {
    let props_json = serde_json::to_string(&rel.properties)?;
    tx.execute(
        "INSERT OR REPLACE INTO kg_relations
         (id, source_id, relation, target_id, properties_json, confidence,
          source_session_id, created_at_ms, updated_at_ms, valid_until_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            rel.id,
            rel.source_id,
            rel.relation,
            rel.target_id,
            props_json,
            clamp_confidence(Some(rel.confidence)),
            rel.source_session_id,
            u64_to_i64(rel.created_at_ms),
            u64_to_i64(rel.updated_at_ms),
            rel.valid_until_ms.map(u64_to_i64)
        ],
    )?;
    Ok(())
}

fn row_to_entity(row: &Row<'_>) -> rusqlite::Result<Result<KgEntity, KgStoreError>> {
    let props_raw: String = row.get(3)?;
    let valid_until: Option<i64> = row.get(8)?;
    let id: String = row.get(0)?;
    let kind: String = row.get(1)?;
    let name: String = row.get(2)?;
    let confidence: f64 = row.get(4)?;
    let source_session_id: Option<String> = row.get(5)?;
    let created_ms: i64 = row.get(6)?;
    let updated_ms: i64 = row.get(7)?;
    Ok(serde_json::from_str::<JsonMap>(&props_raw)
        .map_err(KgStoreError::from)
        .map(|properties| KgEntity {
            id,
            kind,
            name,
            properties,
            confidence,
            source_session_id,
            created_at_ms: i64_to_u64(created_ms),
            updated_at_ms: i64_to_u64(updated_ms),
            valid_until_ms: valid_until.map(i64_to_u64),
        }))
}

fn row_to_relation(row: &Row<'_>) -> rusqlite::Result<Result<KgRelation, KgStoreError>> {
    let props_raw: String = row.get(4)?;
    let valid_until: Option<i64> = row.get(9)?;
    let id: String = row.get(0)?;
    let source_id: String = row.get(1)?;
    let relation: String = row.get(2)?;
    let target_id: String = row.get(3)?;
    let confidence: f64 = row.get(5)?;
    let source_session_id: Option<String> = row.get(6)?;
    let created_ms: i64 = row.get(7)?;
    let updated_ms: i64 = row.get(8)?;
    Ok(serde_json::from_str::<JsonMap>(&props_raw)
        .map_err(KgStoreError::from)
        .map(|properties| KgRelation {
            id,
            source_id,
            relation,
            target_id,
            properties,
            confidence,
            source_session_id,
            created_at_ms: i64_to_u64(created_ms),
            updated_at_ms: i64_to_u64(updated_ms),
            valid_until_ms: valid_until.map(i64_to_u64),
        }))
}

fn collect_entities<I>(rows: I) -> Result<Vec<KgEntity>, KgStoreError>
where
    I: Iterator<Item = rusqlite::Result<Result<KgEntity, KgStoreError>>>,
{
    let mut out = Vec::new();
    for item in rows {
        out.push(item??);
    }
    Ok(out)
}

fn collect_relations<I>(rows: I) -> Result<Vec<KgRelation>, KgStoreError>
where
    I: Iterator<Item = rusqlite::Result<Result<KgRelation, KgStoreError>>>,
{
    let mut out = Vec::new();
    for item in rows {
        out.push(item??);
    }
    Ok(out)
}

fn query_count(conn: &Connection, sql: &str) -> Result<u64, KgStoreError> {
    let raw: i64 = conn.query_row(sql, [], |row| row.get(0))?;
    Ok(i64_to_u64(raw))
}

fn query_grouped_counts(
    conn: &Connection,
    sql: &str,
) -> Result<BTreeMap<String, u64>, KgStoreError> {
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt.query_map([], |row| {
        let key: String = row.get(0)?;
        let count: i64 = row.get(1)?;
        Ok((key, i64_to_u64(count)))
    })?;
    let mut map = BTreeMap::new();
    for item in rows {
        let (key, count) = item?;
        map.insert(key, count);
    }
    Ok(map)
}

fn validate_non_empty<'a>(raw: &'a str, field: &str) -> Result<&'a str, KgStoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(KgStoreError::InvalidInput(format!(
            "{field} must not be empty"
        )));
    }
    Ok(trimmed)
}

fn normalize_optional_id(raw: Option<&str>) -> Result<Option<String>, KgStoreError> {
    match raw {
        None => Ok(None),
        Some(value) => Ok(Some(validate_non_empty(value, "entity.id")?.to_string())),
    }
}

fn clamp_confidence(confidence: Option<f64>) -> f64 {
    match confidence {
        Some(val) if val.is_finite() => val.clamp(0.0, 1.0),
        _ => 1.0,
    }
}

fn clamp_limit(limit: usize) -> usize {
    if limit == 0 {
        DEFAULT_SEARCH_LIMIT
    } else {
        limit.min(MAX_SEARCH_LIMIT)
    }
}

fn i64_to_u64(val: i64) -> u64 {
    u64::try_from(val).unwrap_or(0)
}

fn u64_to_i64(val: u64) -> i64 {
    i64::try_from(val).unwrap_or(i64::MAX)
}

fn build_kg_match_expression(text: &str) -> Option<String> {
    let terms: Vec<String> = text
        .split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .filter(|t| !t.is_empty())
        .take(MAX_SEARCH_TERMS)
        .map(|t| format!("\"{t}\"*"))
        .collect();
    if terms.is_empty() {
        None
    } else {
        Some(terms.join(" OR "))
    }
}

fn flatten_properties_text(props: &JsonMap) -> String {
    let mut parts = Vec::new();
    for (key, value) in props {
        parts.push(key.clone());
        append_json_tokens(value, &mut parts);
    }
    parts.join(" ")
}

fn append_json_tokens(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::Null => {}
        Value::Bool(b) => out.push(b.to_string()),
        Value::Number(n) => out.push(n.to_string()),
        Value::String(s) => out.push(s.clone()),
        Value::Array(items) => {
            for item in items {
                append_json_tokens(item, out);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                out.push(k.clone());
                append_json_tokens(v, out);
            }
        }
    }
}
