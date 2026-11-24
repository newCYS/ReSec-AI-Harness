//! Human-readable and `JSON` formatters for [`StatsReport`].

#![forbid(unsafe_code)]

use std::fmt::Write as _;

use super::{StatsError, StatsReport, MILLIS_PER_DAY};

/// Controls how many entries are shown in breakdown tables (`models`, `tools`, `projects`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BreakdownLimit {
    /// Hide the breakdown completely.
    Hidden,
    /// Show at most `n` highest-ranked entries.
    Top(usize),
    /// Show every entry without truncation.
    All,
}

/// Formatting options for [`format_stats_text`] and [`format_stats_json`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StatsFormatOptions {
    /// Limit for the model breakdown.
    pub models: BreakdownLimit,
    /// Limit for the tool breakdown.
    pub tools: BreakdownLimit,
    /// Limit for the project breakdown.
    pub projects: BreakdownLimit,
}

impl Default for StatsFormatOptions {
    fn default() -> Self {
        Self {
            models: BreakdownLimit::Top(10),
            tools: BreakdownLimit::Top(10),
            projects: BreakdownLimit::Top(10),
        }
    }
}

/// Formats `report` as pretty-printed `JSON`, respecting `options` limits.
///
/// # Errors
///
/// Returns [`StatsError::Json`] if serialization fails.
pub fn format_stats_json(
    report: &StatsReport,
    options: &StatsFormatOptions,
) -> Result<String, StatsError> {
    let mut shaped = report.clone();
    apply_limit(&mut shaped.by_model, options.models);
    apply_limit(&mut shaped.by_tool, options.tools);
    apply_limit(&mut shaped.by_project, options.projects);
    Ok(serde_json::to_string_pretty(&shaped)?)
}

/// Formats `report` as a plain-text terminal report.
#[must_use]
pub fn format_stats_text(report: &StatsReport, options: &StatsFormatOptions) -> String {
    let mut out = String::from("Session Usage Statistics\n");

    let filter_desc = describe_filters(report);
    if !filter_desc.is_empty() {
        let _ = writeln!(out, "Filter: {filter_desc}");
    }
    if let Some(sync) = report.sync.filter(|s| s.skipped_corrupt > 0) {
        let _ = writeln!(
            out,
            "Note: skipped {} unreadable/corrupt session file(s).",
            sync.skipped_corrupt
        );
    }

    if report.sessions == 0 {
        out.push_str("\nNo matching sessions found.");
        return out;
    }

    out.push_str("\nOverview\n");
    let _ = writeln!(out, "  Sessions      : {}", format_u64(report.sessions));
    let _ = writeln!(out, "  Active days   : {}", format_u64(report.active_days));
    let _ = writeln!(
        out,
        "  Messages      : {} ({} user, {} assistant)",
        format_u64(report.messages),
        format_u64(report.user_messages),
        format_u64(report.assistant_messages)
    );
    let _ = writeln!(out, "  Tool calls    : {}", format_u64(report.tool_calls));
    if let (Some(earliest), Some(latest)) = (report.earliest_ms, report.latest_ms) {
        let _ = writeln!(
            out,
            "  Date range    : {} .. {} UTC",
            format_utc_date(earliest),
            format_utc_date(latest)
        );
    }

    out.push_str("\nCost & Tokens\n");
    let _ = writeln!(
        out,
        "  Total cost    : {}",
        format_usd(report.total_cost_usd)
    );
    let _ = writeln!(
        out,
        "  Avg / session : {}  (median {})",
        format_usd(report.avg_cost_per_session_usd),
        format_usd(report.median_session_cost_usd)
    );
    let _ = writeln!(
        out,
        "  Avg / day     : {}",
        format_usd(report.avg_cost_per_day_usd)
    );
    let _ = writeln!(
        out,
        "  Total tokens  : {} ({} in / {} out)",
        format_compact_tokens(report.total_tokens),
        format_compact_tokens(report.input_tokens),
        format_compact_tokens(report.output_tokens)
    );
    let _ = writeln!(
        out,
        "  Cache tokens  : {} read / {} write ({:.1}% hit rate)",
        format_compact_tokens(report.cache_read_tokens),
        format_compact_tokens(report.cache_write_tokens),
        report.cache_hit_ratio * 100.0
    );

    render_models_section(&mut out, report, options.models);
    render_tools_section(&mut out, report, options.tools);

    let show_projects = matches!(options.projects, BreakdownLimit::All)
        || (!matches!(options.projects, BreakdownLimit::Hidden) && report.by_project.len() > 1);
    if show_projects {
        render_projects_section(&mut out, report, options.projects);
    }

    out.trim_end().to_string()
}

fn apply_limit<T>(rows: &mut Vec<T>, limit: BreakdownLimit) {
    match limit {
        BreakdownLimit::Hidden => rows.clear(),
        BreakdownLimit::Top(n) => rows.truncate(n),
        BreakdownLimit::All => {}
    }
}

fn visible_count(len: usize, limit: BreakdownLimit) -> usize {
    match limit {
        BreakdownLimit::Hidden => 0,
        BreakdownLimit::Top(n) => len.min(n),
        BreakdownLimit::All => len,
    }
}

fn describe_filters(report: &StatsReport) -> String {
    let mut parts = Vec::new();
    if let Some(ref project) = report.filter.project_selector {
        parts.push(format!("project={project}"));
    }
    match (report.filter.since_ms, report.filter.until_ms) {
        (Some(since), Some(until)) => parts.push(format!(
            "range={}..{} UTC",
            format_utc_date(since),
            format_utc_date(until)
        )),
        (Some(since), None) => parts.push(format!("since={} UTC", format_utc_date(since))),
        (None, Some(until)) => parts.push(format!("until={} UTC", format_utc_date(until))),
        (None, None) => {}
    }
    parts.join(", ")
}

fn render_models_section(out: &mut String, report: &StatsReport, limit: BreakdownLimit) {
    let count = visible_count(report.by_model.len(), limit);
    if count == 0 {
        return;
    }
    let rows: Vec<[String; 5]> = report.by_model[..count]
        .iter()
        .map(|row| {
            let label = match (row.provider.as_deref(), row.model.as_deref()) {
                (Some(p), Some(m)) => format!("{p}/{m}"),
                (None, Some(m)) => m.to_string(),
                (Some(p), None) => p.to_string(),
                (None, None) => "unknown".to_string(),
            };
            [
                label,
                format_u64(row.messages),
                format_compact_tokens(row.total_tokens),
                format_usd(row.cost_usd),
                format!("{:.1}%", row.cost_share_pct),
            ]
        })
        .collect();
    out.push_str("\nModels\n");
    write_table(out, &["Model", "Msgs", "Tokens", "Cost", "Share"], &rows);
    if count < report.by_model.len() {
        let _ = writeln!(
            out,
            "  ... and {} more model(s) (--models to show all)",
            report.by_model.len() - count
        );
    }
}

fn render_tools_section(out: &mut String, report: &StatsReport, limit: BreakdownLimit) {
    let count = visible_count(report.by_tool.len(), limit);
    if count == 0 {
        return;
    }
    let rows: Vec<[String; 3]> = report.by_tool[..count]
        .iter()
        .map(|row| {
            [
                row.tool_name.clone(),
                format_u64(row.calls),
                format!("{:.1}%", row.share_pct),
            ]
        })
        .collect();
    out.push_str("\nTools\n");
    write_table(out, &["Tool", "Calls", "Share"], &rows);
    if count < report.by_tool.len() {
        let _ = writeln!(
            out,
            "  ... and {} more tool(s) (--tools to show all)",
            report.by_tool.len() - count
        );
    }
}

fn render_projects_section(out: &mut String, report: &StatsReport, limit: BreakdownLimit) {
    let count = visible_count(report.by_project.len(), limit);
    if count == 0 {
        return;
    }
    let rows: Vec<[String; 5]> = report.by_project[..count]
        .iter()
        .map(|row| {
            [
                row.project_name.clone(),
                format_u64(row.sessions),
                format_compact_tokens(row.total_tokens),
                format_usd(row.total_cost_usd),
                format!("{:.1}%", row.cost_share_pct),
            ]
        })
        .collect();
    out.push_str("\nProjects\n");
    write_table(
        out,
        &["Project", "Sessions", "Tokens", "Cost", "Share"],
        &rows,
    );
    if count < report.by_project.len() {
        let _ = writeln!(
            out,
            "  ... and {} more project(s) (--projects to show all)",
            report.by_project.len() - count
        );
    }
}

fn write_table<const COLS: usize>(
    out: &mut String,
    headers: &[&str; COLS],
    rows: &[[String; COLS]],
) {
    let mut widths = [0usize; COLS];
    for i in 0..COLS {
        widths[i] = headers[i].chars().count();
    }
    for row in rows {
        for i in 0..COLS {
            widths[i] = widths[i].max(row[i].chars().count());
        }
    }

    let write_row = |out: &mut String, cells: &[String; COLS]| {
        out.push_str("  ");
        for (i, cell) in cells.iter().enumerate() {
            if i > 0 {
                out.push_str("  ");
            }
            if i == 0 {
                let _ = write!(out, "{cell:<width$}", width = widths[i]);
            } else {
                let _ = write!(out, "{cell:>width$}", width = widths[i]);
            }
        }
        out.push('\n');
    };

    let header_owned: [String; COLS] = std::array::from_fn(|i| headers[i].to_string());
    write_row(out, &header_owned);

    out.push_str("  ");
    for (i, width) in widths.iter().enumerate() {
        if i > 0 {
            out.push_str("  ");
        }
        for _ in 0..*width {
            out.push('-');
        }
    }
    out.push('\n');

    for row in rows {
        write_row(out, row);
    }
}

fn format_usd(amount: f64) -> String {
    if !amount.is_finite() || amount <= 0.0 {
        "$0.00".to_string()
    } else if amount < 0.01 {
        format!("${amount:.4}")
    } else {
        format!("${amount:.2}")
    }
}

fn format_compact_tokens(tokens: u64) -> String {
    if tokens >= 1_000_000_000 {
        format!("{:.2}B", tokens as f64 / 1_000_000_000.0)
    } else if tokens >= 1_000_000 {
        format!("{:.2}M", tokens as f64 / 1_000_000.0)
    } else if tokens >= 10_000 {
        format!("{:.1}K", tokens as f64 / 1_000.0)
    } else {
        format_u64(tokens)
    }
}

fn format_u64(value: u64) -> String {
    let digits = value.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (idx, ch) in digits.chars().rev().enumerate() {
        if idx > 0 && idx % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out.chars().rev().collect()
}

fn format_utc_date(timestamp_ms: u64) -> String {
    let days_since_epoch = i64::try_from(timestamp_ms / MILLIS_PER_DAY).unwrap_or(0);
    // Howard Hinnant civil-from-days algorithm in UTC.
    let z = days_since_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + i64::from(m <= 2);
    format!("{year:04}-{m:02}-{d:02}")
}
