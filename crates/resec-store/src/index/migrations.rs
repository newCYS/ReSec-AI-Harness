//! Versioned `SQLite` schema, `WAL` configuration, and `FTS5` setup for [`super::SessionIndex`].

use std::time::{SystemTime, UNIX_EPOCH};

use rusqlite::Connection;

use super::IndexError;

/// Latest `SQLite` schema version supported by this build of `resec-store`.
pub const CURRENT_SCHEMA_VERSION: u32 = 1;

const SCHEMA_V1: &str = r"
CREATE TABLE IF NOT EXISTS projects (
    id TEXT PRIMARY KEY,
    worktree TEXT NOT NULL UNIQUE,
    repo_url TEXT,
    name TEXT NOT NULL,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    parent_session_id TEXT,
    title TEXT,
    cwd TEXT NOT NULL,
    status TEXT NOT NULL,
    source_path TEXT NOT NULL,
    source_mtime_ms INTEGER NOT NULL,
    source_size_bytes INTEGER NOT NULL,
    created_at_ms INTEGER NOT NULL,
    updated_at_ms INTEGER NOT NULL,
    message_count INTEGER NOT NULL,
    user_message_count INTEGER NOT NULL,
    assistant_message_count INTEGER NOT NULL,
    tool_call_count INTEGER NOT NULL,
    active_leaf_id TEXT,
    last_provider TEXT,
    last_model TEXT,
    input_tokens INTEGER NOT NULL,
    output_tokens INTEGER NOT NULL,
    cache_read_tokens INTEGER NOT NULL,
    cache_write_tokens INTEGER NOT NULL,
    total_tokens INTEGER NOT NULL,
    total_cost_usd REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS session_messages (
    session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    entry_id TEXT NOT NULL,
    parent_id TEXT,
    role TEXT NOT NULL,
    timestamp_ms INTEGER NOT NULL,
    provider TEXT,
    model TEXT,
    text_content TEXT NOT NULL,
    tool_names TEXT NOT NULL,
    tool_call_count INTEGER NOT NULL,
    input_tokens INTEGER NOT NULL,
    output_tokens INTEGER NOT NULL,
    cache_read_tokens INTEGER NOT NULL,
    cache_write_tokens INTEGER NOT NULL,
    total_tokens INTEGER NOT NULL,
    cost_usd REAL NOT NULL,
    PRIMARY KEY (session_id, entry_id)
);

CREATE VIRTUAL TABLE IF NOT EXISTS session_fts USING fts5(
    session_id UNINDEXED,
    entry_id UNINDEXED,
    project_id UNINDEXED,
    role UNINDEXED,
    title,
    content,
    tokenize = 'unicode61'
);

CREATE INDEX IF NOT EXISTS idx_sessions_project_updated
    ON sessions(project_id, updated_at_ms DESC, id ASC);
CREATE INDEX IF NOT EXISTS idx_sessions_updated
    ON sessions(updated_at_ms DESC, id ASC);
CREATE INDEX IF NOT EXISTS idx_sessions_source_path
    ON sessions(source_path);
CREATE INDEX IF NOT EXISTS idx_messages_session_ts
    ON session_messages(session_id, timestamp_ms ASC);
CREATE INDEX IF NOT EXISTS idx_messages_model
    ON session_messages(provider, model);
";

/// Backing storage for a [`super::SessionIndex`] connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StorageKind {
    /// On-disk database file (`WAL` journal enabled).
    File,
    /// Ephemeral in-memory database.
    Memory,
}

/// Configures connection pragmas (`foreign_keys`, `busy_timeout`, and `WAL` mode when file-backed).
///
/// # Errors
///
/// Returns [`IndexError::Sqlite`] if any pragma fails to apply.
pub(crate) fn configure_connection(conn: &Connection, kind: StorageKind) -> Result<(), IndexError> {
    conn.pragma_update(None, "foreign_keys", "ON")?;
    conn.pragma_update(None, "busy_timeout", 5_000)?;
    if kind == StorageKind::File {
        let _mode: String = conn.query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
    }
    Ok(())
}

/// Applies any pending versioned schema migrations and rejects unknown newer schema versions.
///
/// # Errors
///
/// Returns [`IndexError::UnsupportedSchemaVersion`] when the database was created by a newer
/// incompatible schema version, or [`IndexError::Sqlite`] if migration statements fail.
pub(crate) fn apply_migrations(conn: &mut Connection) -> Result<u32, IndexError> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            applied_at_ms INTEGER NOT NULL
        );",
    )?;

    let raw_version: i64 = conn.query_row(
        "SELECT COALESCE(MAX(version), 0) FROM schema_migrations",
        [],
        |row| row.get(0),
    )?;
    if raw_version < 0 {
        return Err(IndexError::UnsupportedSchemaVersion {
            found: u32::MAX,
            supported: CURRENT_SCHEMA_VERSION,
        });
    }
    let current = u32::try_from(raw_version).unwrap_or(u32::MAX);
    if current > CURRENT_SCHEMA_VERSION {
        return Err(IndexError::UnsupportedSchemaVersion {
            found: current,
            supported: CURRENT_SCHEMA_VERSION,
        });
    }

    if current < 1 {
        let tx = conn.transaction()?;
        tx.execute_batch(SCHEMA_V1)?;
        let now_ms = current_unix_ms_i64();
        tx.execute(
            "INSERT INTO schema_migrations (version, name, applied_at_ms) VALUES (?1, ?2, ?3)",
            (1_i64, "initial_schema", now_ms),
        )?;
        tx.commit()?;
    }

    Ok(CURRENT_SCHEMA_VERSION)
}

fn current_unix_ms_i64() -> i64 {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    i64::try_from(millis).unwrap_or(i64::MAX)
}
