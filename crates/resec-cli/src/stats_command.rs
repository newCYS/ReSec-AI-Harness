//! `resec stats`: inspect session usage, token/cache breakdowns, costs,
//! model shares, tool counts, and per-project summaries without mutating
//! session history.

#![forbid(unsafe_code)]

use std::path::PathBuf;

use resec_core::stats::{
    collect_stats, default_index_path, default_sessions_dir, format_stats_json, format_stats_text,
    BreakdownLimit, StatsFormatOptions, StatsQuery, StatsSource, StatsSyncMode,
};

use crate::command_registry::format_command_help;
use crate::config::{get_agent_dir, get_session_dir_env_override};
use crate::incident::time::parse_incident_time_bound;
use crate::util_time::now_ms;

const MILLIS_PER_DAY_MINUS_ONE: u64 = 86_399_999;

#[derive(Debug, Default, PartialEq, Eq)]
struct StatsCommandArgs {
    days: Option<u32>,
    since: Option<String>,
    until: Option<String>,
    project: Option<String>,
    session_dir: Option<PathBuf>,
    index_path: Option<PathBuf>,
    rebuild: bool,
    json: bool,
    help: bool,
    format: StatsFormatOptions,
}

fn take_required_value<'a, I>(
    inline: Option<&'a str>,
    iter: &mut std::iter::Peekable<I>,
    flag: &str,
) -> Result<String, String>
where
    I: Iterator<Item = &'a String>,
{
    if let Some(value) = inline {
        return Ok(value.to_string());
    }
    let Some(next) = iter.next() else {
        return Err(format!("{flag} requires a value"));
    };
    Ok((*next).clone())
}

fn take_optional_value<'a, I>(
    inline: Option<&'a str>,
    iter: &mut std::iter::Peekable<I>,
) -> Option<String>
where
    I: Iterator<Item = &'a String>,
{
    if let Some(value) = inline {
        return Some(value.to_string());
    }
    if iter.peek().is_some_and(|next| !next.starts_with('-')) {
        return iter.next().cloned();
    }
    None
}

fn parse_limit_arg<'a, I>(
    inline: Option<&'a str>,
    iter: &mut std::iter::Peekable<I>,
    flag: &str,
) -> Result<BreakdownLimit, String>
where
    I: Iterator<Item = &'a String>,
{
    let Some(raw) = take_optional_value(inline, iter) else {
        return Ok(BreakdownLimit::All);
    };
    let n: usize = raw
        .parse()
        .map_err(|_| format!("{flag} expects a non-negative integer, got {raw:?}"))?;
    if n == 0 {
        Ok(BreakdownLimit::Hidden)
    } else {
        Ok(BreakdownLimit::Top(n))
    }
}

fn parse_args(args: &[String]) -> Result<StatsCommandArgs, String> {
    let mut parsed = StatsCommandArgs::default();
    let mut iter = args.iter().peekable();

    while let Some(arg) = iter.next() {
        let (flag, inline) = match arg.split_once('=') {
            Some((left, right)) if left.starts_with("--") => (left, Some(right)),
            _ => (arg.as_str(), None),
        };

        match flag {
            "--help" | "-h" => {
                parsed.help = true;
                return Ok(parsed);
            }
            "--json" => {
                if inline.is_some() {
                    return Err("--json does not accept a value".to_string());
                }
                parsed.json = true;
            }
            "--rebuild" => {
                if inline.is_some() {
                    return Err("--rebuild does not accept a value".to_string());
                }
                parsed.rebuild = true;
            }
            "--days" => {
                let raw = take_required_value(inline, &mut iter, "--days")?;
                let days: u32 = raw
                    .parse()
                    .map_err(|_| format!("--days expects a non-negative integer, got {raw:?}"))?;
                parsed.days = Some(days);
            }
            "--since" => {
                let raw = take_required_value(inline, &mut iter, "--since")?;
                parsed.since = Some(raw);
            }
            "--until" => {
                let raw = take_required_value(inline, &mut iter, "--until")?;
                parsed.until = Some(raw);
            }
            "--project" => {
                let raw = take_optional_value(inline, &mut iter).unwrap_or_default();
                let trimmed = raw.trim();
                let resolved = if trimmed.is_empty() || trimmed == "." {
                    std::env::current_dir()
                        .map_err(|err| format!("cannot resolve current directory: {err}"))?
                        .to_string_lossy()
                        .into_owned()
                } else {
                    trimmed.to_string()
                };
                parsed.project = Some(resolved);
            }
            "--models" => {
                parsed.format.models = parse_limit_arg(inline, &mut iter, "--models")?;
            }
            "--tools" => {
                parsed.format.tools = parse_limit_arg(inline, &mut iter, "--tools")?;
            }
            "--projects" => {
                parsed.format.projects = parse_limit_arg(inline, &mut iter, "--projects")?;
            }
            "--session-dir" => {
                let raw = take_required_value(inline, &mut iter, "--session-dir")?;
                parsed.session_dir = Some(PathBuf::from(raw));
            }
            "--index" => {
                let raw = take_required_value(inline, &mut iter, "--index")?;
                parsed.index_path = Some(PathBuf::from(raw));
            }
            other if other.starts_with('-') => return Err(format!("unknown option {other:?}")),
            unexpected => return Err(format!("unexpected argument {unexpected:?}")),
        }
    }

    if parsed.days.is_some() && parsed.since.is_some() {
        return Err("--days cannot be combined with --since".to_string());
    }

    Ok(parsed)
}

fn is_bare_iso_date(value: &str) -> bool {
    let bytes = value.trim().as_bytes();
    bytes.len() == 10
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes[..4].iter().all(u8::is_ascii_digit)
        && bytes[5..7].iter().all(u8::is_ascii_digit)
        && bytes[8..10].iter().all(u8::is_ascii_digit)
}

fn parse_time_bound_u64(raw: &str, now_ms: u64, flag: &str) -> Result<u64, String> {
    let now_i64 = i64::try_from(now_ms).unwrap_or(i64::MAX);
    let parsed_i64 = parse_incident_time_bound(raw, now_i64, flag).map_err(|err| err.0)?;
    let base_u64 = u64::try_from(parsed_i64)
        .map_err(|_| format!("{flag} timestamp \"{raw}\" precedes the Unix epoch"))?;
    if flag == "--until" && is_bare_iso_date(raw) {
        Ok(base_u64.saturating_add(MILLIS_PER_DAY_MINUS_ONE))
    } else {
        Ok(base_u64)
    }
}

/// Runs `resec stats` and writes the formatted output or error diagnostics to stdout/stderr.
#[must_use]
pub fn run_stats_command(args: &[String]) -> i32 {
    match render_stats_command(args, now_ms()) {
        Ok(output) => {
            println!("{output}");
            0
        }
        Err(err) => {
            eprintln!("Error: {err}");
            eprintln!("Run `resec help stats` for usage.");
            1
        }
    }
}

/// Evaluates `resec stats` against `args` using `now_ms` as the reference clock and returns the
/// rendered text or `JSON` string.
///
/// # Errors
///
/// Returns an operator-facing error message on invalid arguments, invalid time ranges, or `SQLite`
/// index failures.
pub fn render_stats_command(args: &[String], now_ms: u64) -> Result<String, String> {
    let parsed = parse_args(args)?;
    if parsed.help {
        return Ok(format_command_help(&["stats"])
            .unwrap_or_else(|| "Usage: resec stats [options]".to_string()));
    }

    let since_ms = parsed
        .since
        .as_deref()
        .map(|s| parse_time_bound_u64(s, now_ms, "--since"))
        .transpose()?;
    let until_ms = parsed
        .until
        .as_deref()
        .map(|u| parse_time_bound_u64(u, now_ms, "--until"))
        .transpose()?;

    let agent_dir = get_agent_dir();
    let env_sessions_dir = get_session_dir_env_override();
    let custom_sessions_dir = parsed.session_dir.is_some() || env_sessions_dir.is_some();

    let sessions_dir = parsed
        .session_dir
        .unwrap_or_else(|| default_sessions_dir(&agent_dir, env_sessions_dir.as_deref()));
    let index_path = if let Some(explicit) = parsed.index_path {
        Some(explicit)
    } else if custom_sessions_dir {
        // Never overwrite the user's default index DB when inspecting an alternate session dir.
        None
    } else {
        Some(default_index_path(&agent_dir))
    };

    let sync_mode = if parsed.rebuild {
        StatsSyncMode::Rebuild
    } else {
        StatsSyncMode::Incremental
    };

    let source = StatsSource {
        sessions_dir,
        index_path,
        sync_mode,
    };
    let query = StatsQuery {
        days: parsed.days,
        since_ms,
        until_ms,
        project: parsed.project,
    };

    let report = collect_stats(&source, &query, now_ms).map_err(|err| err.to_string())?;
    if parsed.json {
        format_stats_json(&report, &parsed.format).map_err(|err| err.to_string())
    } else {
        Ok(format_stats_text(&report, &parsed.format))
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use resec_core::stats::StatsReport;
    use resec_types::ai::{
        AssistantContentBlock, AssistantMessage, StopReason, TextContent, ToolCall, Usage,
        UsageCost, UserContent, UserMessage,
    };
    use resec_types::session::{AgentMessage, EntryBase, FileEntry, SessionHeader};
    use resec_types::JsonMap;
    use tempfile::TempDir;

    use super::*;

    fn to_args(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn parses_flags_and_rejects_conflicts() {
        let parsed = parse_args(&to_args(&[
            "--days",
            "7",
            "--project",
            "/tmp/proj",
            "--models",
            "5",
            "--tools",
            "--projects=0",
            "--rebuild",
            "--json",
        ]))
        .expect("parse valid args");
        assert_eq!(parsed.days, Some(7));
        assert_eq!(parsed.project.as_deref(), Some("/tmp/proj"));
        assert_eq!(parsed.format.models, BreakdownLimit::Top(5));
        assert_eq!(parsed.format.tools, BreakdownLimit::All);
        assert_eq!(parsed.format.projects, BreakdownLimit::Hidden);
        assert!(parsed.rebuild);
        assert!(parsed.json);

        let bare_project =
            parse_args(&to_args(&["--project", "--json"])).expect("bare project + flag");
        assert!(bare_project.project.is_some());
        assert!(bare_project.json);

        let conflict = parse_args(&to_args(&["--days", "3", "--since", "2026-01-01"]))
            .expect_err("days + since conflict");
        assert!(conflict.contains("--days cannot be combined with --since"));

        let bad_days =
            parse_args(&to_args(&["--days", "abc"])).expect_err("non-numeric days error");
        assert!(bad_days.contains("--days"));

        let unknown = parse_args(&to_args(&["--bogus"])).expect_err("unknown flag error");
        assert!(unknown.contains("--bogus"));
    }

    #[test]
    fn bare_until_date_expands_to_end_of_utc_day() {
        let ts = parse_time_bound_u64("2026-01-10", 1_768_100_000_000, "--until")
            .expect("parse bare until date");
        // 2026-01-10T23:59:59.999Z
        assert_eq!(ts % 86_400_000, MILLIS_PER_DAY_MINUS_ONE);

        let since = parse_time_bound_u64("2026-01-10", 1_768_100_000_000, "--since")
            .expect("parse bare since date");
        assert_eq!(since + MILLIS_PER_DAY_MINUS_ONE, ts);
    }

    #[test]
    fn render_stats_command_supports_text_and_json_against_temp_sessions_dir() {
        let dir = TempDir::new().expect("tempdir");
        let sessions_dir = dir.path().join("sessions");
        fs::create_dir_all(&sessions_dir).expect("mkdir sessions");

        let msg_ts = 1_769_940_000_000_u64;
        let entries = [
            FileEntry::Header {
                header: SessionHeader {
                    version: Some(3),
                    id: "s1".to_string(),
                    timestamp: "2026-02-01T10:00:00.000Z".to_string(),
                    cwd: "/work/demo".to_string(),
                    parent_session: None,
                    rlm_depth: None,
                    git: None,
                    rest: JsonMap::new(),
                },
            },
            FileEntry::Message {
                message: AgentMessage::User(UserMessage {
                    content: UserContent::Text("hello".to_string()),
                    timestamp: msg_ts - 1_000,
                    rest: JsonMap::new(),
                }),
                base: EntryBase {
                    id: Some("e1".to_string()),
                    parent_id: None,
                    timestamp: Some("2026-02-01T10:00:00.000Z".to_string()),
                    rest: JsonMap::new(),
                },
            },
            FileEntry::Message {
                message: AgentMessage::Assistant(AssistantMessage {
                    content: vec![
                        AssistantContentBlock::Text(TextContent {
                            text: "hi".to_string(),
                            text_signature: None,
                            rest: JsonMap::new(),
                        }),
                        AssistantContentBlock::ToolCall(ToolCall {
                            id: "tc1".to_string(),
                            name: "read".to_string(),
                            arguments: JsonMap::new(),
                            thought_signature: None,
                            rest: JsonMap::new(),
                        }),
                    ],
                    api: "test".to_string(),
                    provider: "openai".to_string(),
                    model: "gpt-5".to_string(),
                    response_model: None,
                    response_id: None,
                    diagnostics: None,
                    usage: Usage {
                        input: 100,
                        output: 50,
                        cache_read: 0,
                        cache_write: 0,
                        total_tokens: 150,
                        cost: UsageCost {
                            total: 0.25.into(),
                            ..UsageCost::default()
                        },
                    },
                    stop_reason: StopReason::Stop,
                    stop_reason_raw: None,
                    error_message: None,
                    timestamp: msg_ts,
                    rest: JsonMap::new(),
                }),
                base: EntryBase {
                    id: Some("e2".to_string()),
                    parent_id: Some("e1".to_string()),
                    timestamp: Some("2026-02-01T10:00:01.000Z".to_string()),
                    rest: JsonMap::new(),
                },
            },
        ];
        let body = entries
            .iter()
            .map(|entry| serde_json::to_string(entry).expect("serialize entry"))
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        fs::write(sessions_dir.join("s1.jsonl"), body).expect("write session jsonl");

        let dir_str = sessions_dir.to_string_lossy().into_owned();
        let text = render_stats_command(
            &to_args(&["--session-dir", &dir_str, "--project", "demo"]),
            msg_ts + 5_000,
        )
        .expect("render text");
        assert!(text.contains("Session Usage Statistics"));
        assert!(text.contains("openai/gpt-5"));
        assert!(text.contains("read"));

        let json_out = render_stats_command(
            &to_args(&["--session-dir", &dir_str, "--models", "1", "--json"]),
            msg_ts + 5_000,
        )
        .expect("render json");
        let report: StatsReport = serde_json::from_str(&json_out).expect("parse json");
        assert_eq!(report.sessions, 1);
        assert_eq!(report.tool_calls, 1);
        assert!((report.total_cost_usd - 0.25).abs() < 1e-9);
    }
}
