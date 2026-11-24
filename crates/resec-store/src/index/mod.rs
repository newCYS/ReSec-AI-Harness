//! Disposable `SQLite` session index (`WAL`, `FTS5`, versioned migrations).
//!
//! The `JSONL` files written by [`crate::jsonl`] are the only authority. Every row in this index
//! is derived from them and can be thrown away and rebuilt with [`SessionIndex::rebuild_from_dir`].

pub mod migrations;
pub mod projector;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use resec_types::session::SessionStateStatus;
use rusqlite::{params, Connection, OptionalExtension, Row, Transaction};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::jsonl::JsonlStoreError;
use migrations::StorageKind;
pub use migrations::CURRENT_SCHEMA_VERSION;
use projector::{canonical_source_path, file_stamp};
pub use projector::{project_session_file, ProjectedMessage, ProjectedProject, ProjectedSession};

/// `FTS5` entry id used for the per-session title row.
const HEADER_ENTRY_ID: &str = "__header__";
const DEFAULT_SEARCH_LIMIT: u32 = 20;
const MAX_SEARCH_LIMIT: u32 = 500;
const MAX_SEARCH_TERMS: usize = 32;

const SESSION_COLUMNS: &str = "id, project_id, parent_session_id, title, cwd, status, \
    source_path, source_mtime_ms, source_size_bytes, created_at_ms, updated_at_ms, \
    message_count, user_message_count, assistant_message_count, tool_call_count, \
    active_leaf_id, last_provider, last_model, input_tokens, output_tokens, \
    cache_read_tokens, cache_write_tokens, total_tokens, total_cost_usd";

/// Errors returned by the session index.
#[derive(Debug, Error)]
pub enum IndexError {
    /// Underlying `SQLite` failure.
    #[error("session index sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// Filesystem failure while discovering or stat-ing session files.
    #[error("session index I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// The authoritative `JSONL` file could not be read.
    #[error("session index source error: {0}")]
    Jsonl(#[from] JsonlStoreError),
    /// The database was written by a newer, unknown schema version.
    #[error("session index schema version {found} is newer than supported version {supported}")]
    UnsupportedSchemaVersion {
        /// Version found in `schema_migrations`.
        found: u32,
        /// Highest version this build understands.
        supported: u32,
    },
}

/// One indexed session row.
#[derive(Debug, Clone, PartialEq)]
pub struct SessionRecord {
    /// Session id.
    pub id: String,
    /// Owning project id.
    pub project_id: String,
    /// Parent session id (forks/subagents).
    pub parent_session_id: Option<String>,
    /// Latest title.
    pub title: Option<String>,
    /// Normalized working directory.
    pub cwd: String,
    /// Lifecycle status.
    pub status: SessionStateStatus,
    /// Canonical source `JSONL` path.
    pub source_path: String,
    /// Source file mtime (Unix ms) at projection time.
    pub source_mtime_ms: u64,
    /// Source file size (bytes) at projection time.
    pub source_size_bytes: u64,
    /// Creation time (Unix ms).
    pub created_at_ms: u64,
    /// Last activity time (Unix ms).
    pub updated_at_ms: u64,
    /// Indexed message/summary rows.
    pub message_count: u64,
    /// User/bash turns.
    pub user_message_count: u64,
    /// Assistant turns.
    pub assistant_message_count: u64,
    /// Assistant tool calls.
    pub tool_call_count: u64,
    /// Default active leaf entry id.
    pub active_leaf_id: Option<String>,
    /// Last provider used.
    pub last_provider: Option<String>,
    /// Last model used.
    pub last_model: Option<String>,
    /// Non-cached input tokens.
    pub input_tokens: u64,
    /// Output tokens.
    pub output_tokens: u64,
    /// Cache-read tokens.
    pub cache_read_tokens: u64,
    /// Cache-write tokens.
    pub cache_write_tokens: u64,
    /// Total tokens.
    pub total_tokens: u64,
    /// Total cost (USD).
    pub total_cost_usd: f64,
}

/// One project with aggregated session totals.
#[derive(Debug, Clone, PartialEq)]
pub struct ProjectRecord {
    /// Project id.
    pub id: String,
    /// Normalized worktree path.
    pub worktree: String,
    /// Git remote URL, if known.
    pub repo_url: Option<String>,
    /// Display name.
    pub name: String,
    /// Number of indexed sessions.
    pub session_count: u64,
    /// Summed tokens across sessions.
    pub total_tokens: u64,
    /// Summed cost across sessions (USD).
    pub total_cost_usd: f64,
    /// Latest session activity (Unix ms).
    pub last_updated_ms: u64,
}

/// Filter for [`SessionIndex::list_sessions`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionListFilter {
    /// Restrict to one project.
    pub project_id: Option<String>,
    /// Restrict to one lifecycle status.
    pub status: Option<SessionStateStatus>,
    /// Restrict to children of one parent session.
    pub parent_session_id: Option<String>,
    /// Maximum rows (unlimited when `None`).
    pub limit: Option<u32>,
    /// Rows to skip.
    pub offset: u32,
}

/// Full-text query for [`SessionIndex::search`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SearchQuery {
    /// Free-form user text; punctuation is treated as a term separator.
    pub text: String,
    /// Restrict to one project.
    pub project_id: Option<String>,
    /// Maximum hits (default 20, capped at 500).
    pub limit: Option<u32>,
}

/// One full-text search hit.
#[derive(Debug, Clone, PartialEq)]
pub struct SearchHit {
    /// Session id.
    pub session_id: String,
    /// Matching entry id (`None` when the session title matched).
    pub entry_id: Option<String>,
    /// Project id.
    pub project_id: String,
    /// Row role (`title` for title hits).
    pub role: String,
    /// Session title, if any.
    pub title: Option<String>,
    /// Highlighted snippet (`[term]`).
    pub snippet: String,
    /// `BM25` rank (lower is better).
    pub rank: f64,
}

/// Filter for [`SessionIndex::usage_summary`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UsageFilter {
    /// Restrict to one project.
    pub project_id: Option<String>,
    /// Inclusive lower bound on message timestamp (Unix ms).
    pub since_ms: Option<u64>,
    /// Inclusive upper bound on message timestamp (Unix ms).
    pub until_ms: Option<u64>,
}

/// Usage aggregated per `(provider, model)`.
#[derive(Debug, Clone, PartialEq)]
pub struct ModelUsageRow {
    /// Provider id.
    pub provider: Option<String>,
    /// Model id.
    pub model: Option<String>,
    /// Rows attributed to this model.
    pub message_count: u64,
    /// Non-cached input tokens.
    pub input_tokens: u64,
    /// Output tokens.
    pub output_tokens: u64,
    /// Cache-read tokens.
    pub cache_read_tokens: u64,
    /// Cache-write tokens.
    pub cache_write_tokens: u64,
    /// Total tokens.
    pub total_tokens: u64,
    /// Cost (USD).
    pub cost_usd: f64,
}

/// Aggregated usage over the rows matching a [`UsageFilter`].
#[derive(Debug, Clone, Default, PartialEq)]
pub struct UsageSummary {
    /// Distinct sessions with matching rows.
    pub session_count: u64,
    /// Matching rows.
    pub message_count: u64,
    /// Tool calls in matching rows.
    pub tool_call_count: u64,
    /// Non-cached input tokens.
    pub input_tokens: u64,
    /// Output tokens.
    pub output_tokens: u64,
    /// Cache-read tokens.
    pub cache_read_tokens: u64,
    /// Cache-write tokens.
    pub cache_write_tokens: u64,
    /// Total tokens.
    pub total_tokens: u64,
    /// Total cost (USD).
    pub total_cost_usd: f64,
    /// Breakdown by `(provider, model)`, highest cost first.
    pub by_model: Vec<ModelUsageRow>,
}

/// Usage aggregated for one invoked tool name across assistant messages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolUsageRow {
    /// Tool identifier as recorded on tool calls.
    pub tool_name: String,
    /// Total number of tool calls recorded for this tool.
    pub call_count: u64,
}

/// Usage aggregated per project across matching message rows.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectUsageRow {
    /// Project identifier.
    pub project_id: String,
    /// Short project name.
    pub project_name: String,
    /// Normalized workspace worktree path.
    pub worktree: String,
    /// Distinct sessions with matching messages in this project.
    pub session_count: u64,
    /// Matching message rows in this project.
    pub message_count: u64,
    /// Assistant tool calls in this project.
    pub tool_call_count: u64,
    /// Total tokens consumed across matching rows in this project.
    pub total_tokens: u64,
    /// Total cost (`USD`) across matching rows in this project.
    pub total_cost_usd: f64,
}

/// Rich usage breakdown over indexed sessions matching a [`UsageFilter`].
#[derive(Debug, Clone, Default, PartialEq)]
pub struct DetailedUsageStats {
    /// Core token, cost, session, message, and per-model summary.
    pub summary: UsageSummary,
    /// Matching user/bash message rows.
    pub user_message_count: u64,
    /// Matching assistant message rows.
    pub assistant_message_count: u64,
    /// Distinct `UTC` calendar days with at least one matching timestamped message.
    pub active_days: u64,
    /// Earliest non-zero matching message timestamp (Unix ms).
    pub earliest_ms: Option<u64>,
    /// Latest non-zero matching message timestamp (Unix ms).
    pub latest_ms: Option<u64>,
    /// Median cost (`USD`) across sessions with matching message rows (`0.0` when empty).
    pub median_session_cost_usd: f64,
    /// Tool call counts aggregated across matching assistant turns, highest count first.
    pub by_tool: Vec<ToolUsageRow>,
    /// Per-project breakdown across matching rows, highest cost first.
    pub by_project: Vec<ProjectUsageRow>,
}

const USAGE_WHERE: &str = "FROM session_messages m JOIN sessions s ON s.id = m.session_id \
    WHERE (?1 IS NULL OR s.project_id = ?1) \
      AND (?2 IS NULL OR m.timestamp_ms >= ?2) \
      AND (?3 IS NULL OR m.timestamp_ms <= ?3)";

struct DetailedCounts {
    user_message_count: u64,
    assistant_message_count: u64,
    active_days: u64,
    earliest_ms: Option<u64>,
    latest_ms: Option<u64>,
}

/// Counters reported by [`SessionIndex::sync_dir`] and [`SessionIndex::rebuild_from_dir`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SyncStats {
    /// `*.jsonl` files discovered.
    pub scanned: usize,
    /// Sessions newly indexed.
    pub added: usize,
    /// Sessions re-projected because their file changed.
    pub updated: usize,
    /// Files skipped because mtime and size were unchanged.
    pub unchanged: usize,
    /// Indexed sessions removed because their file disappeared.
    pub removed: usize,
    /// Files that could not be projected (missing header, unreadable).
    pub skipped_corrupt: usize,
}

/// `SQLite`-backed session index.
#[derive(Debug)]
pub struct SessionIndex {
    conn: Connection,
}

impl SessionIndex {
    /// Opens (creating if needed) a file-backed index in `WAL` mode and applies migrations.
    ///
    /// # Errors
    ///
    /// Returns [`IndexError::UnsupportedSchemaVersion`] for databases from a newer schema, or
    /// I/O / `SQLite` errors when the file cannot be opened or migrated.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, IndexError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let mut conn = Connection::open(path)?;
        migrations::configure_connection(&conn, StorageKind::File)?;
        migrations::apply_migrations(&mut conn)?;
        Ok(Self { conn })
    }

    /// Opens an ephemeral in-memory index.
    ///
    /// # Errors
    ///
    /// Returns `SQLite` errors when the connection or migrations fail.
    pub fn in_memory() -> Result<Self, IndexError> {
        let mut conn = Connection::open_in_memory()?;
        migrations::configure_connection(&conn, StorageKind::Memory)?;
        migrations::apply_migrations(&mut conn)?;
        Ok(Self { conn })
    }

    /// Highest applied schema version.
    ///
    /// # Errors
    ///
    /// Returns `SQLite` errors.
    pub fn schema_version(&self) -> Result<u32, IndexError> {
        let v: i64 = self.conn.query_row(
            "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
            [],
            |r| r.get(0),
        )?;
        Ok(u32::try_from(v).unwrap_or(0))
    }

    /// Current `SQLite` journal mode (`wal` for file-backed indexes).
    ///
    /// # Errors
    ///
    /// Returns `SQLite` errors.
    pub fn journal_mode(&self) -> Result<String, IndexError> {
        let mode: String = self
            .conn
            .query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
        Ok(mode.to_ascii_lowercase())
    }

    /// Projects one `JSONL` file and upserts it.
    ///
    /// # Errors
    ///
    /// Returns projection or `SQLite` errors.
    pub fn upsert_from_jsonl(&mut self, path: &Path) -> Result<SessionRecord, IndexError> {
        let projected = project_session_file(path)?;
        self.upsert_projected(&projected)?;
        self.get_session(&projected.id)?
            .ok_or(IndexError::Sqlite(rusqlite::Error::QueryReturnedNoRows))
    }

    /// Replaces all rows for `projected.id` in one transaction.
    ///
    /// # Errors
    ///
    /// Returns `SQLite` errors; the transaction is rolled back on failure.
    pub fn upsert_projected(&mut self, projected: &ProjectedSession) -> Result<(), IndexError> {
        let tx = self.conn.transaction()?;
        write_projected(&tx, projected)?;
        prune_orphan_projects(&tx)?;
        tx.commit()?;
        Ok(())
    }

    /// Removes a session (and its messages/search rows); prunes projects left empty.
    ///
    /// # Errors
    ///
    /// Returns `SQLite` errors.
    pub fn remove_session(&mut self, session_id: &str) -> Result<bool, IndexError> {
        let tx = self.conn.transaction()?;
        tx.execute(
            "DELETE FROM session_fts WHERE session_id = ?1",
            [session_id],
        )?;
        let removed = tx.execute("DELETE FROM sessions WHERE id = ?1", [session_id])?;
        prune_orphan_projects(&tx)?;
        tx.commit()?;
        Ok(removed > 0)
    }

    /// Drops every indexed row and re-projects all `*.jsonl` files under `sessions_root`.
    ///
    /// Unreadable or header-less files are counted in `skipped_corrupt` and never abort the rebuild.
    ///
    /// # Errors
    ///
    /// Returns directory traversal or `SQLite` errors.
    pub fn rebuild_from_dir(&mut self, sessions_root: &Path) -> Result<SyncStats, IndexError> {
        let files = discover_jsonl_files(sessions_root)?;
        let mut stats = SyncStats {
            scanned: files.len(),
            ..SyncStats::default()
        };
        let mut projected = Vec::with_capacity(files.len());
        for file in &files {
            match project_session_file(file) {
                Ok(p) => projected.push(p),
                Err(err) => {
                    tracing::warn!(path = %file.display(), error = %err, "skipping unindexable session file");
                    stats.skipped_corrupt += 1;
                }
            }
        }
        let tx = self.conn.transaction()?;
        tx.execute_batch(
            "DELETE FROM session_fts; DELETE FROM session_messages; \
             DELETE FROM sessions; DELETE FROM projects;",
        )?;
        for p in &projected {
            write_projected(&tx, p)?;
            stats.added += 1;
        }
        tx.commit()?;
        Ok(stats)
    }

    /// Incrementally syncs the index with `*.jsonl` files under `sessions_root`.
    ///
    /// Files whose `(path, mtime, size)` match the index are skipped; new or changed files are
    /// re-projected; indexed sessions whose source file under `sessions_root` vanished are removed.
    ///
    /// # Errors
    ///
    /// Returns directory traversal or `SQLite` errors.
    pub fn sync_dir(&mut self, sessions_root: &Path) -> Result<SyncStats, IndexError> {
        let canon_root =
            fs::canonicalize(sessions_root).unwrap_or_else(|_| sessions_root.to_path_buf());
        let files = discover_jsonl_files(sessions_root)?;
        let mut stats = SyncStats {
            scanned: files.len(),
            ..SyncStats::default()
        };
        let mut seen: HashSet<String> = HashSet::new();

        for file in &files {
            let source_path = canonical_source_path(file);
            seen.insert(source_path.clone());
            let Ok((mtime, size)) = file_stamp(file) else {
                stats.skipped_corrupt += 1;
                continue;
            };
            let existing: Option<(i64, i64)> = self
                .conn
                .query_row(
                    "SELECT source_mtime_ms, source_size_bytes FROM sessions \
                     WHERE source_path = ?1 LIMIT 1",
                    [&source_path],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            if existing == Some((to_i64(mtime), to_i64(size))) {
                stats.unchanged += 1;
                continue;
            }
            match project_session_file(file) {
                Ok(p) => {
                    let existed = existing.is_some() || self.get_session(&p.id)?.is_some();
                    self.upsert_projected(&p)?;
                    if existed {
                        stats.updated += 1;
                    } else {
                        stats.added += 1;
                    }
                }
                Err(err) => {
                    tracing::warn!(path = %file.display(), error = %err, "skipping unindexable session file");
                    stats.skipped_corrupt += 1;
                }
            }
        }

        let indexed: Vec<(String, String)> = {
            let mut stmt = self.conn.prepare("SELECT id, source_path FROM sessions")?;
            let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
            rows.collect::<Result<Vec<_>, _>>()?
        };
        for (id, source_path) in indexed {
            if !seen.contains(&source_path)
                && Path::new(&source_path).starts_with(&canon_root)
                && self.remove_session(&id)?
            {
                stats.removed += 1;
            }
        }
        Ok(stats)
    }

    /// Fetches one session by id.
    ///
    /// # Errors
    ///
    /// Returns `SQLite` errors.
    pub fn get_session(&self, session_id: &str) -> Result<Option<SessionRecord>, IndexError> {
        let sql = format!("SELECT {SESSION_COLUMNS} FROM sessions WHERE id = ?1");
        Ok(self
            .conn
            .query_row(&sql, [session_id], session_from_row)
            .optional()?)
    }

    /// Lists sessions newest-first (`updated_at_ms DESC, id ASC`).
    ///
    /// # Errors
    ///
    /// Returns `SQLite` errors.
    pub fn list_sessions(
        &self,
        filter: &SessionListFilter,
    ) -> Result<Vec<SessionRecord>, IndexError> {
        let sql = format!(
            "SELECT {SESSION_COLUMNS} FROM sessions \
             WHERE (?1 IS NULL OR project_id = ?1) \
               AND (?2 IS NULL OR status = ?2) \
               AND (?3 IS NULL OR parent_session_id = ?3) \
             ORDER BY updated_at_ms DESC, id ASC LIMIT ?4 OFFSET ?5"
        );
        let limit: i64 = filter.limit.map_or(-1, i64::from);
        let status = filter.status.map(status_str);
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(
            params![
                filter.project_id,
                status,
                filter.parent_session_id,
                limit,
                i64::from(filter.offset)
            ],
            session_from_row,
        )?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// Lists projects with aggregated totals, most recently active first.
    ///
    /// # Errors
    ///
    /// Returns `SQLite` errors.
    pub fn list_projects(&self) -> Result<Vec<ProjectRecord>, IndexError> {
        let mut stmt = self.conn.prepare(
            "SELECT p.id, p.worktree, p.repo_url, p.name, COUNT(s.id), \
                    COALESCE(SUM(s.total_tokens), 0), COALESCE(SUM(s.total_cost_usd), 0.0), \
                    COALESCE(MAX(s.updated_at_ms), 0) \
             FROM projects p LEFT JOIN sessions s ON s.project_id = p.id \
             GROUP BY p.id ORDER BY 8 DESC, p.id ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(ProjectRecord {
                id: r.get(0)?,
                worktree: r.get(1)?,
                repo_url: r.get(2)?,
                name: r.get(3)?,
                session_count: col_u64(r, 4)?,
                total_tokens: col_u64(r, 5)?,
                total_cost_usd: r.get(6)?,
                last_updated_ms: col_u64(r, 7)?,
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// Full-text search over titles and message bodies (`BM25` ranked).
    ///
    /// User text is split into alphanumeric terms that are quoted as prefix tokens, so `FTS5`
    /// operators and punctuation (`foo-bar`, `std::io`, `C++`, unbalanced quotes) never raise
    /// syntax errors. Blank queries return no hits.
    ///
    /// # Errors
    ///
    /// Returns `SQLite` errors.
    pub fn search(&self, query: &SearchQuery) -> Result<Vec<SearchHit>, IndexError> {
        let Some(expr) = build_match_expression(&query.text) else {
            return Ok(Vec::new());
        };
        let limit = query
            .limit
            .unwrap_or(DEFAULT_SEARCH_LIMIT)
            .clamp(1, MAX_SEARCH_LIMIT);
        let mut stmt = self.conn.prepare(
            "SELECT session_fts.session_id, session_fts.entry_id, session_fts.project_id, \
                    session_fts.role, sessions.title, \
                    snippet(session_fts, 5, '[', ']', '...', 16), \
                    snippet(session_fts, 4, '[', ']', '...', 16), \
                    bm25(session_fts) \
             FROM session_fts JOIN sessions ON sessions.id = session_fts.session_id \
             WHERE session_fts MATCH ?1 AND (?2 IS NULL OR session_fts.project_id = ?2) \
             ORDER BY 8 ASC, session_fts.session_id ASC, session_fts.entry_id ASC \
             LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![expr, query.project_id, i64::from(limit)], |r| {
            let entry_id: String = r.get(1)?;
            let body: String = r.get(5)?;
            let title_snip: String = r.get(6)?;
            let snippet = if body.contains('[') || title_snip.is_empty() {
                body
            } else {
                title_snip
            };
            Ok(SearchHit {
                session_id: r.get(0)?,
                entry_id: (entry_id != HEADER_ENTRY_ID).then_some(entry_id),
                project_id: r.get(2)?,
                role: r.get(3)?,
                title: r.get(4)?,
                snippet,
                rank: r.get(7)?,
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// Aggregates usage over message rows matching `filter`.
    ///
    /// # Errors
    ///
    /// Returns `SQLite` errors.
    pub fn usage_summary(&self, filter: &UsageFilter) -> Result<UsageSummary, IndexError> {
        let since = filter.since_ms.map(to_i64);
        let until = filter.until_ms.map(to_i64);

        let totals_sql = format!(
            "SELECT COUNT(DISTINCT m.session_id), COUNT(*), COALESCE(SUM(m.tool_call_count), 0), \
                    COALESCE(SUM(m.input_tokens), 0), COALESCE(SUM(m.output_tokens), 0), \
                    COALESCE(SUM(m.cache_read_tokens), 0), COALESCE(SUM(m.cache_write_tokens), 0), \
                    COALESCE(SUM(m.total_tokens), 0), COALESCE(SUM(m.cost_usd), 0.0) {USAGE_WHERE}"
        );
        let mut summary =
            self.conn
                .query_row(&totals_sql, params![filter.project_id, since, until], |r| {
                    Ok(UsageSummary {
                        session_count: col_u64(r, 0)?,
                        message_count: col_u64(r, 1)?,
                        tool_call_count: col_u64(r, 2)?,
                        input_tokens: col_u64(r, 3)?,
                        output_tokens: col_u64(r, 4)?,
                        cache_read_tokens: col_u64(r, 5)?,
                        cache_write_tokens: col_u64(r, 6)?,
                        total_tokens: col_u64(r, 7)?,
                        total_cost_usd: r.get(8)?,
                        by_model: Vec::new(),
                    })
                })?;

        let by_model_sql = format!(
            "SELECT m.provider, m.model, COUNT(*), COALESCE(SUM(m.input_tokens), 0), \
                    COALESCE(SUM(m.output_tokens), 0), COALESCE(SUM(m.cache_read_tokens), 0), \
                    COALESCE(SUM(m.cache_write_tokens), 0), COALESCE(SUM(m.total_tokens), 0), \
                    COALESCE(SUM(m.cost_usd), 0.0) {USAGE_WHERE} \
               AND (m.provider IS NOT NULL OR m.model IS NOT NULL) \
             GROUP BY m.provider, m.model ORDER BY 9 DESC, 1 ASC, 2 ASC"
        );
        let mut stmt = self.conn.prepare(&by_model_sql)?;
        let rows = stmt.query_map(params![filter.project_id, since, until], |r| {
            Ok(ModelUsageRow {
                provider: r.get(0)?,
                model: r.get(1)?,
                message_count: col_u64(r, 2)?,
                input_tokens: col_u64(r, 3)?,
                output_tokens: col_u64(r, 4)?,
                cache_read_tokens: col_u64(r, 5)?,
                cache_write_tokens: col_u64(r, 6)?,
                total_tokens: col_u64(r, 7)?,
                cost_usd: r.get(8)?,
            })
        })?;
        summary.by_model = rows.collect::<Result<Vec<_>, _>>()?;
        Ok(summary)
    }

    /// Resolves a project selector (`id`, workspace path, or project `name`) to its stored
    /// `project_id`, returning `None` when no indexed project matches.
    ///
    /// # Errors
    ///
    /// Returns `SQLite` errors.
    pub fn resolve_project_id(&self, selector: &str) -> Result<Option<String>, IndexError> {
        let trimmed = selector.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }

        if let Some(id) = self
            .conn
            .query_row(
                "SELECT id FROM projects WHERE id = ?1 LIMIT 1",
                [trimmed],
                |r| r.get::<_, String>(0),
            )
            .optional()?
        {
            return Ok(Some(id));
        }

        let mut candidates = Vec::new();
        let direct_norm = projector::normalize_worktree(trimmed);
        candidates.push(direct_norm.clone());
        if let Ok(canonical) = fs::canonicalize(trimmed) {
            let raw = canonical.to_string_lossy().replace('\\', "/");
            let stripped = raw.strip_prefix("//?/UNC/").map_or_else(
                || raw.strip_prefix("//?/").unwrap_or(&raw).to_string(),
                |s| format!("//{s}"),
            );
            let canon_norm = projector::normalize_worktree(&stripped);
            if canon_norm != direct_norm {
                candidates.push(canon_norm);
            }
        }

        for candidate in candidates {
            let derived = projector::derive_project_id(&candidate);
            if let Some(id) = self
                .conn
                .query_row(
                    "SELECT id FROM projects WHERE worktree = ?1 OR id = ?2 LIMIT 1",
                    params![candidate, derived],
                    |r| r.get::<_, String>(0),
                )
                .optional()?
            {
                return Ok(Some(id));
            }
        }

        Ok(self
            .conn
            .query_row(
                "SELECT id FROM projects WHERE name = ?1 ORDER BY updated_at_ms DESC, id ASC LIMIT 1",
                [trimmed],
                |r| r.get::<_, String>(0),
            )
            .optional()?)
    }

    /// Computes detailed usage statistics (message roles, active `UTC` days, median session
    /// cost, per-tool call counts, and per-project totals) matching `filter`.
    ///
    /// # Errors
    ///
    /// Returns `SQLite` errors.
    pub fn detailed_usage(&self, filter: &UsageFilter) -> Result<DetailedUsageStats, IndexError> {
        let summary = self.usage_summary(filter)?;
        let since = filter.since_ms.map(to_i64);
        let until = filter.until_ms.map(to_i64);

        let counts = self.query_detailed_counts(filter.project_id.as_deref(), since, until)?;
        let median_session_cost_usd =
            self.query_median_session_cost(filter.project_id.as_deref(), since, until)?;
        let by_tool = self.query_tool_usage(filter.project_id.as_deref(), since, until)?;
        let by_project = self.query_project_usage(filter.project_id.as_deref(), since, until)?;

        Ok(DetailedUsageStats {
            summary,
            user_message_count: counts.user_message_count,
            assistant_message_count: counts.assistant_message_count,
            active_days: counts.active_days,
            earliest_ms: counts.earliest_ms,
            latest_ms: counts.latest_ms,
            median_session_cost_usd,
            by_tool,
            by_project,
        })
    }

    fn query_detailed_counts(
        &self,
        project_id: Option<&str>,
        since: Option<i64>,
        until: Option<i64>,
    ) -> Result<DetailedCounts, IndexError> {
        let sql = format!(
            "SELECT COALESCE(SUM(CASE WHEN m.role IN ('user', 'bash') THEN 1 ELSE 0 END), 0), \
                    COALESCE(SUM(CASE WHEN m.role = 'assistant' THEN 1 ELSE 0 END), 0), \
                    COUNT(DISTINCT CASE WHEN m.timestamp_ms > 0 THEN m.timestamp_ms / 86400000 END), \
                    MIN(NULLIF(m.timestamp_ms, 0)), \
                    MAX(NULLIF(m.timestamp_ms, 0)) \
             {USAGE_WHERE}"
        );
        let row = self
            .conn
            .query_row(&sql, params![project_id, since, until], |r| {
                Ok(DetailedCounts {
                    user_message_count: col_u64(r, 0)?,
                    assistant_message_count: col_u64(r, 1)?,
                    active_days: col_u64(r, 2)?,
                    earliest_ms: r
                        .get::<_, Option<i64>>(3)?
                        .and_then(|v| u64::try_from(v).ok()),
                    latest_ms: r
                        .get::<_, Option<i64>>(4)?
                        .and_then(|v| u64::try_from(v).ok()),
                })
            })?;
        Ok(row)
    }

    fn query_median_session_cost(
        &self,
        project_id: Option<&str>,
        since: Option<i64>,
        until: Option<i64>,
    ) -> Result<f64, IndexError> {
        let sql = format!(
            "SELECT COALESCE(SUM(m.cost_usd), 0.0) {USAGE_WHERE} \
             GROUP BY m.session_id ORDER BY 1 ASC"
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(params![project_id, since, until], |r| r.get::<_, f64>(0))?;
        let costs: Vec<f64> = rows.collect::<Result<Vec<_>, _>>()?;
        if costs.is_empty() {
            return Ok(0.0);
        }
        let mid = costs.len() / 2;
        if costs.len().is_multiple_of(2) {
            Ok(f64::midpoint(costs[mid - 1], costs[mid]))
        } else {
            Ok(costs[mid])
        }
    }

    fn query_tool_usage(
        &self,
        project_id: Option<&str>,
        since: Option<i64>,
        until: Option<i64>,
    ) -> Result<Vec<ToolUsageRow>, IndexError> {
        let sql = format!(
            "SELECT m.tool_names {USAGE_WHERE} \
               AND m.role = 'assistant' \
               AND m.tool_names != ''"
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(params![project_id, since, until], |r| r.get::<_, String>(0))?;
        let mut counts: BTreeMap<String, u64> = BTreeMap::new();
        for row_res in rows {
            let names = row_res?;
            for name in names.split_ascii_whitespace() {
                *counts.entry(name.to_string()).or_insert(0) += 1;
            }
        }
        let mut by_tool: Vec<ToolUsageRow> = counts
            .into_iter()
            .map(|(tool_name, call_count)| ToolUsageRow {
                tool_name,
                call_count,
            })
            .collect();
        by_tool.sort_by(|a, b| {
            b.call_count
                .cmp(&a.call_count)
                .then_with(|| a.tool_name.cmp(&b.tool_name))
        });
        Ok(by_tool)
    }

    fn query_project_usage(
        &self,
        project_id: Option<&str>,
        since: Option<i64>,
        until: Option<i64>,
    ) -> Result<Vec<ProjectUsageRow>, IndexError> {
        let mut stmt = self.conn.prepare(
            "SELECT p.id, p.name, p.worktree, COUNT(DISTINCT m.session_id), COUNT(*), \
                    COALESCE(SUM(m.tool_call_count), 0), COALESCE(SUM(m.total_tokens), 0), \
                    COALESCE(SUM(m.cost_usd), 0.0) \
             FROM session_messages m \
             JOIN sessions s ON s.id = m.session_id \
             JOIN projects p ON p.id = s.project_id \
             WHERE (?1 IS NULL OR s.project_id = ?1) \
               AND (?2 IS NULL OR m.timestamp_ms >= ?2) \
               AND (?3 IS NULL OR m.timestamp_ms <= ?3) \
             GROUP BY p.id \
             ORDER BY 8 DESC, 7 DESC, p.id ASC",
        )?;
        let rows = stmt.query_map(params![project_id, since, until], |r| {
            Ok(ProjectUsageRow {
                project_id: r.get(0)?,
                project_name: r.get(1)?,
                worktree: r.get(2)?,
                session_count: col_u64(r, 3)?,
                message_count: col_u64(r, 4)?,
                tool_call_count: col_u64(r, 5)?,
                total_tokens: col_u64(r, 6)?,
                total_cost_usd: r.get(7)?,
            })
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }
}

fn write_projected(tx: &Transaction<'_>, p: &ProjectedSession) -> Result<(), IndexError> {
    let sid = p.id.as_str();
    tx.execute(
        "INSERT INTO projects (id, worktree, repo_url, name, created_at_ms, updated_at_ms) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6) \
         ON CONFLICT(id) DO UPDATE SET \
            repo_url = COALESCE(excluded.repo_url, projects.repo_url), \
            name = excluded.name, \
            created_at_ms = MIN(projects.created_at_ms, excluded.created_at_ms), \
            updated_at_ms = MAX(projects.updated_at_ms, excluded.updated_at_ms)",
        params![
            p.project.id,
            p.project.worktree,
            p.project.repo_url,
            p.project.name,
            to_i64(p.created_at_ms),
            to_i64(p.updated_at_ms)
        ],
    )?;
    tx.execute("DELETE FROM session_fts WHERE session_id = ?1", [sid])?;
    tx.execute("DELETE FROM session_messages WHERE session_id = ?1", [sid])?;
    tx.execute("DELETE FROM sessions WHERE id = ?1", [sid])?;
    let insert_session = format!(
        "INSERT INTO sessions ({SESSION_COLUMNS}) VALUES \
         (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, \
          ?19, ?20, ?21, ?22, ?23, ?24)"
    );
    tx.execute(
        &insert_session,
        params![
            sid,
            p.project.id,
            p.parent_session_id,
            p.title,
            p.cwd,
            status_str(p.status),
            p.source_path,
            to_i64(p.source_mtime_ms),
            to_i64(p.source_size_bytes),
            to_i64(p.created_at_ms),
            to_i64(p.updated_at_ms),
            to_i64(p.message_count),
            to_i64(p.user_message_count),
            to_i64(p.assistant_message_count),
            to_i64(p.tool_call_count),
            p.active_leaf_id,
            p.last_provider,
            p.last_model,
            to_i64(p.input_tokens),
            to_i64(p.output_tokens),
            to_i64(p.cache_read_tokens),
            to_i64(p.cache_write_tokens),
            to_i64(p.total_tokens),
            p.total_cost_usd
        ],
    )?;
    write_messages(tx, p)
}

fn write_messages(tx: &Transaction<'_>, p: &ProjectedSession) -> Result<(), IndexError> {
    let sid = p.id.as_str();
    let mut msg_stmt = tx.prepare(
        "INSERT OR REPLACE INTO session_messages (session_id, entry_id, parent_id, role, \
            timestamp_ms, provider, model, text_content, tool_names, tool_call_count, \
            input_tokens, output_tokens, cache_read_tokens, cache_write_tokens, total_tokens, \
            cost_usd) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
    )?;
    let mut fts_stmt = tx.prepare(
        "INSERT INTO session_fts (session_id, entry_id, project_id, role, title, content) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
    )?;
    if let Some(title) = p.title.as_deref().filter(|t| !t.trim().is_empty()) {
        fts_stmt.execute(params![
            sid,
            HEADER_ENTRY_ID,
            p.project.id,
            "title",
            title,
            ""
        ])?;
    }
    for m in &p.messages {
        msg_stmt.execute(params![
            sid,
            m.entry_id,
            m.parent_id,
            m.role,
            to_i64(m.timestamp_ms),
            m.provider,
            m.model,
            m.text_content,
            m.tool_names,
            to_i64(m.tool_call_count),
            to_i64(m.input_tokens),
            to_i64(m.output_tokens),
            to_i64(m.cache_read_tokens),
            to_i64(m.cache_write_tokens),
            to_i64(m.total_tokens),
            m.cost_usd
        ])?;
        let content = match (
            m.text_content.trim().is_empty(),
            m.tool_names.trim().is_empty(),
        ) {
            (true, true) => continue,
            (false, true) => m.text_content.clone(),
            (true, false) => m.tool_names.clone(),
            (false, false) => format!("{}\n{}", m.text_content, m.tool_names),
        };
        fts_stmt.execute(params![sid, m.entry_id, p.project.id, m.role, "", content])?;
    }
    Ok(())
}

fn prune_orphan_projects(tx: &Transaction<'_>) -> Result<(), IndexError> {
    tx.execute(
        "DELETE FROM projects WHERE id NOT IN (SELECT DISTINCT project_id FROM sessions)",
        [],
    )?;
    Ok(())
}

fn session_from_row(r: &Row<'_>) -> rusqlite::Result<SessionRecord> {
    let status: String = r.get(5)?;
    Ok(SessionRecord {
        id: r.get(0)?,
        project_id: r.get(1)?,
        parent_session_id: r.get(2)?,
        title: r.get(3)?,
        cwd: r.get(4)?,
        status: parse_status(&status),
        source_path: r.get(6)?,
        source_mtime_ms: col_u64(r, 7)?,
        source_size_bytes: col_u64(r, 8)?,
        created_at_ms: col_u64(r, 9)?,
        updated_at_ms: col_u64(r, 10)?,
        message_count: col_u64(r, 11)?,
        user_message_count: col_u64(r, 12)?,
        assistant_message_count: col_u64(r, 13)?,
        tool_call_count: col_u64(r, 14)?,
        active_leaf_id: r.get(15)?,
        last_provider: r.get(16)?,
        last_model: r.get(17)?,
        input_tokens: col_u64(r, 18)?,
        output_tokens: col_u64(r, 19)?,
        cache_read_tokens: col_u64(r, 20)?,
        cache_write_tokens: col_u64(r, 21)?,
        total_tokens: col_u64(r, 22)?,
        total_cost_usd: r.get(23)?,
    })
}

/// Splits user text into alphanumeric terms and quotes each as an `FTS5` prefix token.
fn build_match_expression(text: &str) -> Option<String> {
    let terms: Vec<String> = text
        .split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .filter(|t| !t.is_empty())
        .take(MAX_SEARCH_TERMS)
        .map(|t| format!("\"{t}\"*"))
        .collect();
    if terms.is_empty() {
        None
    } else {
        Some(terms.join(" "))
    }
}

fn discover_jsonl_files(root: &Path) -> Result<Vec<PathBuf>, IndexError> {
    let mut out = Vec::new();
    if !root.exists() {
        return Ok(out);
    }
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let file_type = entry.file_type()?;
            let path = entry.path();
            if file_type.is_dir() {
                stack.push(path);
            } else if file_type.is_file()
                && path
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("jsonl"))
            {
                out.push(path);
            }
        }
    }
    out.sort();
    Ok(out)
}

const fn status_str(status: SessionStateStatus) -> &'static str {
    match status {
        SessionStateStatus::Active => "active",
        SessionStateStatus::Archived => "archived",
        SessionStateStatus::Crash => "crash",
    }
}

fn parse_status(raw: &str) -> SessionStateStatus {
    match raw {
        "archived" => SessionStateStatus::Archived,
        "crash" => SessionStateStatus::Crash,
        _ => SessionStateStatus::Active,
    }
}

fn to_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

fn col_u64(r: &Row<'_>, idx: usize) -> rusqlite::Result<u64> {
    let v: i64 = r.get(idx)?;
    Ok(u64::try_from(v).unwrap_or(0))
}
