//! Session usage statistics aggregation over [`SessionIndex`] and formatting
//! (`resec stats`).
//!
//! Reads the rebuildable `SQLite` session index synchronized from authoritative
//! `JSONL` files without mutating session history.

#![forbid(unsafe_code)]

mod format;
#[cfg(test)]
mod tests;

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use thiserror::Error;

use resec_store::index::{DetailedUsageStats, IndexError, SessionIndex, SyncStats, UsageFilter};

pub use format::{format_stats_json, format_stats_text, BreakdownLimit, StatsFormatOptions};

const MILLIS_PER_DAY: u64 = 86_400_000;

/// Errors returned while collecting or formatting session usage statistics.
#[derive(Debug, Error)]
pub enum StatsError {
    /// Underlying `SQLite` index sync or query failure.
    #[error("session index error: {0}")]
    Index(#[from] IndexError),
    /// Caller supplied `since_ms > until_ms`.
    #[error("invalid date range: since_ms ({since_ms}) exceeds until_ms ({until_ms})")]
    InvalidDateRange {
        /// Lower bound (Unix ms).
        since_ms: u64,
        /// Upper bound (Unix ms).
        until_ms: u64,
    },
    /// `JSON` serialization failure.
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

/// How [`collect_stats`] synchronizes `JSONL` files before querying the index.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StatsSyncMode {
    /// Incrementally sync added, modified, and removed session files.
    #[default]
    Incremental,
    /// Rebuild the index from scratch from all session files on disk.
    Rebuild,
    /// Query existing index contents without scanning `sessions_dir`.
    ReadOnly,
}

/// Storage source passed to [`collect_stats`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatsSource {
    /// Root directory containing `JSONL` session files.
    pub sessions_dir: PathBuf,
    /// Optional `SQLite` index database path (`None` opens an ephemeral in-memory index).
    pub index_path: Option<PathBuf>,
    /// Index synchronization strategy prior to querying usage.
    pub sync_mode: StatsSyncMode,
}

/// Filter parameters for [`collect_stats`] and [`collect_stats_from_index`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StatsQuery {
    /// Relative trailing window in whole days (`0` selects today starting at `UTC` midnight).
    pub days: Option<u32>,
    /// Explicit inclusive start timestamp (Unix ms). Takes precedence over `days` when set.
    pub since_ms: Option<u64>,
    /// Explicit inclusive end timestamp (Unix ms).
    pub until_ms: Option<u64>,
    /// Project selector (`project_id`, workspace path, or project name).
    pub project: Option<String>,
}

/// Summary of the index synchronization pass performed before reading statistics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StatsSyncSummary {
    /// `*.jsonl` files discovered during the scan.
    pub scanned: usize,
    /// Sessions newly indexed.
    pub added: usize,
    /// Existing sessions updated due to mtime/size changes.
    pub updated: usize,
    /// Unchanged sessions skipped.
    pub unchanged: usize,
    /// Removed sessions pruned after file deletion.
    pub removed: usize,
    /// Unreadable or corrupt files skipped cleanly.
    pub skipped_corrupt: usize,
}

impl From<SyncStats> for StatsSyncSummary {
    fn from(value: SyncStats) -> Self {
        Self {
            scanned: value.scanned,
            added: value.added,
            updated: value.updated,
            unchanged: value.unchanged,
            removed: value.removed,
            skipped_corrupt: value.skipped_corrupt,
        }
    }
}

/// Concrete filter values applied to produce a [`StatsReport`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AppliedStatsFilter {
    /// Resolved inclusive start bound (Unix ms), if bounded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since_ms: Option<u64>,
    /// Resolved inclusive end bound (Unix ms), if bounded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until_ms: Option<u64>,
    /// Raw project selector supplied by caller, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_selector: Option<String>,
    /// Matched internal `project_id`, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_project_id: Option<String>,
}

/// Per-model token and cost statistics.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ModelStats {
    /// Provider identifier, if recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    /// Model identifier, if recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// Matching message rows for this model.
    pub messages: u64,
    /// Non-cached input tokens.
    pub input_tokens: u64,
    /// Output tokens.
    pub output_tokens: u64,
    /// Cache-read tokens.
    pub cache_read_tokens: u64,
    /// Cache-write tokens.
    pub cache_write_tokens: u64,
    /// Total tokens across all categories.
    pub total_tokens: u64,
    /// Total cost (`USD`).
    pub cost_usd: f64,
    /// Share of total `USD` cost (`0.0..=100.0`).
    pub cost_share_pct: f64,
}

/// Per-tool call statistics.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolStats {
    /// Tool name as recorded on assistant tool calls.
    pub tool_name: String,
    /// Number of invocations matching the query.
    pub calls: u64,
    /// Share of all tool calls (`0.0..=100.0`).
    pub share_pct: f64,
}

/// Per-project usage statistics.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProjectStats {
    /// Deterministic project id.
    pub project_id: String,
    /// Short project display name.
    pub project_name: String,
    /// Normalized worktree path.
    pub worktree: String,
    /// Matching sessions in this project.
    pub sessions: u64,
    /// Matching messages in this project.
    pub messages: u64,
    /// Tool calls in this project.
    pub tool_calls: u64,
    /// Total tokens consumed in this project.
    pub total_tokens: u64,
    /// Total cost (`USD`) in this project.
    pub total_cost_usd: f64,
    /// Share of total `USD` cost (`0.0..=100.0`).
    pub cost_share_pct: f64,
}

/// Complete session usage report produced by [`collect_stats`] and [`collect_stats_from_index`].
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StatsReport {
    /// Resolved filter metadata.
    pub filter: AppliedStatsFilter,
    /// Optional index sync counters from the run that built this report.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync: Option<StatsSyncSummary>,
    /// Distinct sessions with at least one matching row.
    pub sessions: u64,
    /// Total matching message/summary rows.
    pub messages: u64,
    /// Matching user/bash message rows.
    pub user_messages: u64,
    /// Matching assistant message rows.
    pub assistant_messages: u64,
    /// Matching assistant tool call count.
    pub tool_calls: u64,
    /// Distinct `UTC` calendar days with matching activity.
    pub active_days: u64,
    /// Earliest matching non-zero message timestamp (Unix ms).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub earliest_ms: Option<u64>,
    /// Latest matching non-zero message timestamp (Unix ms).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latest_ms: Option<u64>,
    /// Non-cached input tokens.
    pub input_tokens: u64,
    /// Output tokens.
    pub output_tokens: u64,
    /// Cache-read tokens.
    pub cache_read_tokens: u64,
    /// Cache-write tokens.
    pub cache_write_tokens: u64,
    /// Total tokens consumed.
    pub total_tokens: u64,
    /// Total `USD` cost.
    pub total_cost_usd: f64,
    /// Mean `USD` cost per matching session (`0.0` when empty).
    pub avg_cost_per_session_usd: f64,
    /// Mean `USD` cost per active `UTC` day (`0.0` when empty).
    pub avg_cost_per_day_usd: f64,
    /// Median `USD` cost across matching sessions (`0.0` when empty).
    pub median_session_cost_usd: f64,
    /// Cache-hit fraction `cache_read / (input + cache_read)` in `0.0..=1.0`.
    pub cache_hit_ratio: f64,
    /// Breakdown by `(provider, model)`, highest cost first.
    pub by_model: Vec<ModelStats>,
    /// Breakdown by tool name, highest call count first.
    pub by_tool: Vec<ToolStats>,
    /// Breakdown by project, highest cost first.
    pub by_project: Vec<ProjectStats>,
}

impl StatsReport {
    fn empty(filter: AppliedStatsFilter, sync: Option<StatsSyncSummary>) -> Self {
        Self {
            filter,
            sync,
            ..Self::default()
        }
    }
}

/// Resolves the session storage root (`env_override` wins over `agent_dir/sessions`).
#[must_use]
pub fn default_sessions_dir(agent_dir: &Path, env_override: Option<&Path>) -> PathBuf {
    env_override.map_or_else(|| agent_dir.join("sessions"), Path::to_path_buf)
}

/// Returns the default `SQLite` session index database path under `agent_dir`.
#[must_use]
pub fn default_index_path(agent_dir: &Path) -> PathBuf {
    agent_dir.join("sessions-index.db")
}

/// Opens (or builds in memory) a [`SessionIndex`], synchronizes it according to `source.sync_mode`,
/// and computes aggregated statistics matching `query`.
///
/// # Errors
///
/// Returns [`StatsError::Index`] on storage or `SQLite` failures, or
/// [`StatsError::InvalidDateRange`] if the resolved `since_ms` exceeds `until_ms`.
pub fn collect_stats(
    source: &StatsSource,
    query: &StatsQuery,
    now_ms: u64,
) -> Result<StatsReport, StatsError> {
    let mut index = match source.index_path.as_deref() {
        Some(path) => SessionIndex::open(path)?,
        None => SessionIndex::in_memory()?,
    };
    let sync = match source.sync_mode {
        StatsSyncMode::Incremental => Some(StatsSyncSummary::from(
            index.sync_dir(&source.sessions_dir)?,
        )),
        StatsSyncMode::Rebuild => Some(StatsSyncSummary::from(
            index.rebuild_from_dir(&source.sessions_dir)?,
        )),
        StatsSyncMode::ReadOnly => None,
    };
    collect_stats_from_index(&index, query, now_ms, sync)
}

/// Computes a [`StatsReport`] against an already open [`SessionIndex`] without touching disk.
///
/// # Errors
///
/// Returns [`StatsError::Index`] on `SQLite` failures or [`StatsError::InvalidDateRange`] when
/// `since_ms > until_ms`.
pub fn collect_stats_from_index(
    index: &SessionIndex,
    query: &StatsQuery,
    now_ms: u64,
    sync: Option<StatsSyncSummary>,
) -> Result<StatsReport, StatsError> {
    let since_ms = if query.since_ms.is_some() {
        query.since_ms
    } else {
        query.days.map(|days| {
            if days == 0 {
                now_ms - (now_ms % MILLIS_PER_DAY)
            } else {
                now_ms.saturating_sub(u64::from(days).saturating_mul(MILLIS_PER_DAY))
            }
        })
    };
    let until_ms = query.until_ms;

    if let (Some(since), Some(until)) = (since_ms, until_ms) {
        if since > until {
            return Err(StatsError::InvalidDateRange {
                since_ms: since,
                until_ms: until,
            });
        }
    }

    let project_selector = query
        .project
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let resolved_project_id = if let Some(ref selector) = project_selector {
        let Some(pid) = index.resolve_project_id(selector)? else {
            return Ok(StatsReport::empty(
                AppliedStatsFilter {
                    since_ms,
                    until_ms,
                    project_selector,
                    resolved_project_id: None,
                },
                sync,
            ));
        };
        Some(pid)
    } else {
        None
    };

    let usage_filter = UsageFilter {
        project_id: resolved_project_id.clone(),
        since_ms,
        until_ms,
    };
    let detailed = index.detailed_usage(&usage_filter)?;
    Ok(build_report(
        detailed,
        AppliedStatsFilter {
            since_ms,
            until_ms,
            project_selector,
            resolved_project_id,
        },
        sync,
    ))
}

fn build_report(
    detailed: DetailedUsageStats,
    filter: AppliedStatsFilter,
    sync: Option<StatsSyncSummary>,
) -> StatsReport {
    let summary = detailed.summary;
    let total_cost = finite_non_negative(summary.total_cost_usd);
    let cache_denom = summary
        .input_tokens
        .saturating_add(summary.cache_read_tokens);
    let total_tool_calls: u64 = detailed.by_tool.iter().map(|t| t.call_count).sum();

    let by_model = summary
        .by_model
        .into_iter()
        .map(|row| {
            let cost = finite_non_negative(row.cost_usd);
            ModelStats {
                provider: row.provider,
                model: row.model,
                messages: row.message_count,
                input_tokens: row.input_tokens,
                output_tokens: row.output_tokens,
                cache_read_tokens: row.cache_read_tokens,
                cache_write_tokens: row.cache_write_tokens,
                total_tokens: row.total_tokens,
                cost_usd: cost,
                cost_share_pct: safe_pct(cost, total_cost),
            }
        })
        .collect();

    let by_tool = detailed
        .by_tool
        .into_iter()
        .map(|row| ToolStats {
            tool_name: row.tool_name,
            calls: row.call_count,
            share_pct: safe_pct_u64(row.call_count, total_tool_calls),
        })
        .collect();

    let by_project = detailed
        .by_project
        .into_iter()
        .map(|row| {
            let cost = finite_non_negative(row.total_cost_usd);
            ProjectStats {
                project_id: row.project_id,
                project_name: row.project_name,
                worktree: row.worktree,
                sessions: row.session_count,
                messages: row.message_count,
                tool_calls: row.tool_call_count,
                total_tokens: row.total_tokens,
                total_cost_usd: cost,
                cost_share_pct: safe_pct(cost, total_cost),
            }
        })
        .collect();

    StatsReport {
        filter,
        sync,
        sessions: summary.session_count,
        messages: summary.message_count,
        user_messages: detailed.user_message_count,
        assistant_messages: detailed.assistant_message_count,
        tool_calls: summary.tool_call_count,
        active_days: detailed.active_days,
        earliest_ms: detailed.earliest_ms,
        latest_ms: detailed.latest_ms,
        input_tokens: summary.input_tokens,
        output_tokens: summary.output_tokens,
        cache_read_tokens: summary.cache_read_tokens,
        cache_write_tokens: summary.cache_write_tokens,
        total_tokens: summary.total_tokens,
        total_cost_usd: total_cost,
        avg_cost_per_session_usd: safe_avg(total_cost, summary.session_count),
        avg_cost_per_day_usd: safe_avg(total_cost, detailed.active_days),
        median_session_cost_usd: finite_non_negative(detailed.median_session_cost_usd),
        cache_hit_ratio: safe_ratio_u64(summary.cache_read_tokens, cache_denom),
        by_model,
        by_tool,
        by_project,
    }
}

const fn finite_non_negative(value: f64) -> f64 {
    if value.is_finite() && value >= 0.0 {
        value
    } else {
        0.0
    }
}

fn safe_pct(part: f64, total: f64) -> f64 {
    if total > 0.0 && total.is_finite() && part.is_finite() {
        ((part / total) * 100.0).clamp(0.0, 100.0)
    } else {
        0.0
    }
}

fn safe_pct_u64(part: u64, total: u64) -> f64 {
    if total > 0 {
        ((part as f64 / total as f64) * 100.0).clamp(0.0, 100.0)
    } else {
        0.0
    }
}

fn safe_ratio_u64(part: u64, total: u64) -> f64 {
    if total > 0 {
        (part as f64 / total as f64).clamp(0.0, 1.0)
    } else {
        0.0
    }
}

fn safe_avg(total: f64, count: u64) -> f64 {
    if count > 0 && total.is_finite() {
        total / count as f64
    } else {
        0.0
    }
}
