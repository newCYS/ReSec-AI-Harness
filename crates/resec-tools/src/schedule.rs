//! `OpenCode`-parity session-scoped schedule tools (`schedule_create`,
//! `schedule_list`, `schedule_pause`, `schedule_resume`, `schedule_delete`).

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::error::ToolError;
use crate::tool_def::{schema_of, Tool, ToolContext, ToolFuture, ToolOutput};

const MIN_INTERVAL_MS: u64 = 60_000;
const MIN_CHECK_INTERVAL_MS: u64 = 15_000;

/// Stored trigger schedule definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum ScheduleWhen {
    /// Fire once after a duration (e.g., `"20 minutes"`).
    In {
        /// Relative duration string.
        #[serde(rename = "in")]
        duration: String,
    },
    /// Fire once at a specific timestamp (ISO-8601 / wall-clock).
    At {
        /// Target timestamp string.
        at: String,
    },
    /// Repeat on a fixed interval (e.g., `"1 hour"`).
    Every {
        /// Interval duration string.
        every: String,
    },
    /// Repeat on a cron schedule expression.
    Cron {
        /// 5-field cron expression.
        cron: String,
    },
}

/// Caller-supplied trigger specification (exactly one of `in`, `at`, `every`, or `cron`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct ScheduleWhenInput {
    /// Relative delay such as `"20 minutes"`.
    #[serde(default, rename = "in")]
    pub delay: Option<String>,
    /// Absolute instant or local wall-clock timestamp such as `"2026-10-27T09:00"`.
    #[serde(default)]
    pub at: Option<String>,
    /// Repeating interval such as `"1 hour"`.
    #[serde(default)]
    pub every: Option<String>,
    /// Cron expression such as `"0 9 * * 1-5"`.
    #[serde(default)]
    pub cron: Option<String>,
    /// IANA timezone (defaults to UTC unless specified).
    #[serde(default)]
    pub tz: Option<String>,
}

/// Gate condition checked before waking a session on schedule slot due.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum ScheduleCondition {
    /// Shell command gate run in session workspace without model invocation.
    Shell {
        /// Shell command string.
        run: String,
        /// Wake when exit is 0 and trimmed stdout equals this string.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        is: Option<String>,
        /// Wake when exit is 0 and stdout matches this pattern.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        matches: Option<String>,
        /// Wake when exit is 0 and stdout differs from the previous run.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        changes: Option<bool>,
    },
    /// Confined script gate evaluated before waking the session.
    Code {
        /// JavaScript/Code Mode check source.
        code: String,
    },
}

/// Caller-supplied gate condition (`{ run, ... }` or `{ code }`, mutually exclusive).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct ScheduleConditionInput {
    /// Shell command string.
    #[serde(default)]
    pub run: Option<String>,
    /// Expected exact trimmed stdout.
    #[serde(default)]
    pub is: Option<String>,
    /// Regex pattern stdout must match.
    #[serde(default)]
    pub matches: Option<String>,
    /// Require stdout to change from previous check.
    #[serde(default)]
    pub changes: Option<bool>,
    /// Code Mode script check source.
    #[serde(default)]
    pub code: Option<String>,
}

/// Optional stopping boundary for repeating or gated schedules.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct ScheduleEnds {
    /// Stop after this duration from creation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<String>,
    /// Stop after reaching this timestamp.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<String>,
    /// Stop after at most this many firings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub times: Option<u32>,
}

/// Lifecycle state of a stored schedule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ScheduleStatus {
    /// Enabled and scheduled for upcoming firings.
    Active,
    /// Paused by the caller; retains configuration without firing.
    Paused,
    /// Terminal state after one-shot firing or end boundary reached.
    Done,
}

impl ScheduleStatus {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Paused => "paused",
            Self::Done => "done",
        }
    }
}

/// Last execution outcome recorded on a schedule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ScheduleOutcome {
    /// Schedule woke session on time.
    Fired,
    /// Schedule woke session after grace window.
    Late,
    /// Gate check ran without waking session.
    Checked,
    /// Ending condition (`ends`) expired.
    Expired,
    /// Trigger was skipped.
    Skipped,
    /// Disabled by workspace configuration at due time.
    Disabled,
    /// Condition or prompt dispatch failed.
    Failed,
}

/// Model-facing schedule snapshot (`OpenCode` `ScheduleTools.View`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "camelCase")]
pub struct ScheduleView {
    /// Unique schedule identifier (`sch_...`).
    pub id: String,
    /// Optional human-readable label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Parsed trigger specification.
    pub when: ScheduleWhen,
    /// Zone used when rendering local timestamps.
    pub tz: String,
    /// Optional recurring gate condition.
    #[serde(default, rename = "if", skip_serializing_if = "Option::is_none")]
    pub if_cond: Option<ScheduleCondition>,
    /// Optional one-shot `until` gate condition.
    #[serde(default, rename = "until", skip_serializing_if = "Option::is_none")]
    pub until_cond: Option<ScheduleCondition>,
    /// Message injected into the session when firing.
    pub prompt: String,
    /// Current lifecycle state (`active`, `paused`, `done`).
    pub status: ScheduleStatus,
    /// Next scheduled UTC ISO-8601 firing timestamp, if active.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_due_at: Option<String>,
    /// Expiration timestamp if constrained by `ends`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ends_at: Option<String>,
    /// Remaining firing count if `ends.times` was specified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remaining_runs: Option<u32>,
    /// Number of completed firings so far.
    pub run_count: u64,
    /// Timestamp of last firing or check, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_fired_at: Option<String>,
    /// Outcome of last firing/check.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_outcome: Option<ScheduleOutcome>,
    /// Last output captured by condition check.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_output: Option<String>,
}

/// Parameters accepted by [`ScheduleCreateTool`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScheduleCreateParams {
    /// Optional short label for the schedule.
    #[serde(default)]
    pub name: Option<String>,
    /// When to fire (`in`, `at`, `every`, or `cron`). Optional with `until`.
    #[serde(default)]
    pub when: Option<ScheduleWhenInput>,
    /// Recurring condition gate (`{ run }` or `{ code }`).
    #[serde(default, rename = "if")]
    pub if_cond: Option<ScheduleConditionInput>,
    /// One-shot polling condition gate (`{ run }` or `{ code }`).
    #[serde(default)]
    pub until: Option<ScheduleConditionInput>,
    /// Optional termination limits (`after`, `at`, `times`).
    #[serde(default)]
    pub ends: Option<ScheduleEnds>,
    /// Message injected into the session when the schedule wakes.
    pub prompt: String,
}

/// Parameters accepted by [`ScheduleListTool`].
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
pub struct ScheduleListParams {}

/// Parameters accepted by [`SchedulePauseTool`], [`ScheduleResumeTool`],
/// and [`ScheduleDeleteTool`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ScheduleIdParams {
    /// Schedule identifier from `schedule_list`.
    pub id: String,
}

struct StoredSchedule {
    session_id: String,
    view: ScheduleView,
}

struct StoreInner {
    enabled: bool,
    default_tz: String,
    next_seq: u64,
    schedules: HashMap<String, StoredSchedule>,
}

impl Default for StoreInner {
    fn default() -> Self {
        Self {
            enabled: true,
            default_tz: String::from("UTC"),
            next_seq: 1,
            schedules: HashMap::new(),
        }
    }
}

/// Thread-safe session-scoped repository managing [`ScheduleView`] records.
#[derive(Clone, Default)]
pub struct ScheduleStore {
    inner: Arc<Mutex<StoreInner>>,
}

impl fmt::Debug for ScheduleStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        f.debug_struct("ScheduleStore")
            .field("enabled", &guard.enabled)
            .field("count", &guard.schedules.len())
            .finish()
    }
}

impl ScheduleStore {
    /// Create an enabled [`ScheduleStore`] defaulting to `"UTC"`.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Enable or disable scheduled tasks globally on this store.
    pub fn set_enabled(&self, enabled: bool) {
        self.inner
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .enabled = enabled;
    }

    /// Create and persist a schedule scoped to `session_id`.
    ///
    /// # Errors
    ///
    /// Returns [`ToolError`] if scheduling is disabled, `prompt` is empty, `when`
    /// or condition inputs are malformed/ambiguous, or intervals fall below bounds.
    pub fn create(
        &self,
        session_id: &str,
        params: &ScheduleCreateParams,
    ) -> Result<ScheduleView, ToolError> {
        if params.prompt.trim().is_empty() {
            return Err(ToolError::invalid("Schedule prompt must not be empty"));
        }

        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if !guard.enabled {
            return Err(ToolError::no_permission(
                "Scheduled tasks are disabled; set experimental.schedules in config",
            ));
        }

        let if_cond = params
            .if_cond
            .as_ref()
            .map(validate_condition)
            .transpose()?;
        let until_cond = params.until.as_ref().map(validate_condition).transpose()?;
        if if_cond.is_some() && until_cond.is_some() {
            return Err(ToolError::invalid(
                "Cannot combine `if` and `until` on the same schedule",
            ));
        }
        let has_condition = if_cond.is_some() || until_cond.is_some();

        let (when, tz_opt) = match &params.when {
            Some(input) => validate_when(input, has_condition)?,
            None if until_cond.is_some() => (
                ScheduleWhen::Every {
                    every: String::from("30 seconds"),
                },
                None,
            ),
            None => {
                return Err(ToolError::invalid(
                    "Schedule `when` is required unless `until` is set",
                ));
            }
        };

        let tz = tz_opt.unwrap_or_else(|| guard.default_tz.clone());
        let now_ms = now_epoch_ms();
        let next_due_at = compute_initial_due_iso(&when, now_ms)?;
        let ends_at = compute_ends_at_iso(params.ends.as_ref(), now_ms)?;
        let remaining_runs = match &when {
            ScheduleWhen::In { .. } | ScheduleWhen::At { .. } => Some(1),
            _ => params.ends.as_ref().and_then(|e| e.times),
        };

        let seq = guard.next_seq;
        guard.next_seq = seq.saturating_add(1);
        let id = format!("sch_{seq:06}");

        let view = ScheduleView {
            id: id.clone(),
            name: params.name.clone().filter(|n| !n.trim().is_empty()),
            when,
            tz,
            if_cond,
            until_cond,
            prompt: params.prompt.clone(),
            status: ScheduleStatus::Active,
            next_due_at: Some(next_due_at),
            ends_at,
            remaining_runs,
            run_count: 0,
            last_fired_at: None,
            last_outcome: None,
            last_output: None,
        };

        guard.schedules.insert(
            id,
            StoredSchedule {
                session_id: session_id.to_string(),
                view: view.clone(),
            },
        );
        Ok(view)
    }

    /// Return all schedules owned by `session_id` sorted by ID.
    ///
    /// # Errors
    ///
    /// Returns [`ToolError::no_permission`] if scheduling is disabled.
    pub fn list(&self, session_id: &str) -> Result<Vec<ScheduleView>, ToolError> {
        let guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if !guard.enabled {
            return Err(ToolError::no_permission(
                "Scheduled tasks are disabled; set experimental.schedules in config",
            ));
        }
        let mut items: Vec<ScheduleView> = guard
            .schedules
            .values()
            .filter(|s| s.session_id == session_id)
            .map(|s| s.view.clone())
            .collect();
        items.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(items)
    }

    /// Pause a schedule belonging to `session_id`.
    ///
    /// # Errors
    ///
    /// Returns [`ToolError::no_permission`] when disabled or [`ToolError::not_found`]
    /// when missing or owned by another session.
    pub fn pause(&self, session_id: &str, id: &str) -> Result<ScheduleView, ToolError> {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if !guard.enabled {
            return Err(ToolError::no_permission(
                "Scheduled tasks are disabled; set experimental.schedules in config",
            ));
        }
        let entry = guard
            .schedules
            .get_mut(id)
            .filter(|s| s.session_id == session_id)
            .ok_or_else(|| ToolError::not_found(format!("Schedule not found: {id}")))?;
        if entry.view.status == ScheduleStatus::Active {
            entry.view.status = ScheduleStatus::Paused;
        }
        Ok(entry.view.clone())
    }

    /// Resume a paused schedule belonging to `session_id`.
    ///
    /// # Errors
    ///
    /// Returns [`ToolError::no_permission`] when disabled or [`ToolError::not_found`]
    /// when missing or owned by another session.
    pub fn resume(&self, session_id: &str, id: &str) -> Result<ScheduleView, ToolError> {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if !guard.enabled {
            return Err(ToolError::no_permission(
                "Scheduled tasks are disabled; set experimental.schedules in config",
            ));
        }
        let entry = guard
            .schedules
            .get_mut(id)
            .filter(|s| s.session_id == session_id)
            .ok_or_else(|| ToolError::not_found(format!("Schedule not found: {id}")))?;
        if entry.view.status == ScheduleStatus::Paused {
            entry.view.status = ScheduleStatus::Active;
            if entry.view.next_due_at.is_none() {
                entry.view.next_due_at = Some(format_iso_utc(now_epoch_ms()));
            }
        }
        Ok(entry.view.clone())
    }

    /// Delete a schedule belonging to `session_id`.
    ///
    /// # Errors
    ///
    /// Returns [`ToolError::no_permission`] when disabled or [`ToolError::not_found`]
    /// when missing or owned by another session.
    pub fn delete(&self, session_id: &str, id: &str) -> Result<bool, ToolError> {
        let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if !guard.enabled {
            return Err(ToolError::no_permission(
                "Scheduled tasks are disabled; set experimental.schedules in config",
            ));
        }
        let owned = guard
            .schedules
            .get(id)
            .is_some_and(|s| s.session_id == session_id);
        if !owned {
            return Err(ToolError::not_found(format!("Schedule not found: {id}")));
        }
        guard.schedules.remove(id);
        Ok(true)
    }
}

/// Format a one-line summary of a [`ScheduleView`], matching `OpenCode` `ScheduleTools.summary`.
#[must_use]
pub fn summarize_schedule(view: &ScheduleView) -> String {
    let trigger = match &view.when {
        ScheduleWhen::In { duration } => format!("in {duration}"),
        ScheduleWhen::At { at } => format!("at {at}"),
        ScheduleWhen::Every { every } => format!("every {every}"),
        ScheduleWhen::Cron { cron } => format!("cron \"{cron}\""),
    };
    let label = view
        .name
        .as_deref()
        .map_or_else(String::new, |n| format!(" \"{n}\""));
    let mut parts = vec![format!("{}{label}: {trigger} ({})", view.id, view.tz)];

    if let Some(cond) = &view.until_cond {
        parts.push(format!("until {}", format_condition(cond)));
    } else if let Some(cond) = &view.if_cond {
        parts.push(format!("if {}", format_condition(cond)));
    }

    parts.push(view.status.as_str().to_string());
    if let Some(next) = &view.next_due_at {
        parts.push(format!("next {next}"));
    }

    let prompt_snippet = if view.prompt.chars().count() > 80 {
        let prefix: String = view.prompt.chars().take(79).collect();
        format!("{prefix}\u{2026}")
    } else {
        view.prompt.clone()
    };
    let quoted_prompt =
        serde_json::to_string(&prompt_snippet).unwrap_or_else(|_| format!("\"{prompt_snippet}\""));
    parts.push(format!("prompt: {quoted_prompt}"));

    if let Some(out) = &view.last_output {
        let quoted_out = serde_json::to_string(out).unwrap_or_else(|_| format!("\"{out}\""));
        parts.push(format!("output: {quoted_out}"));
    }

    parts.join(", ")
}

fn format_condition(cond: &ScheduleCondition) -> String {
    match cond {
        ScheduleCondition::Shell { run, .. } => {
            serde_json::to_string(run).unwrap_or_else(|_| format!("\"{run}\""))
        }
        ScheduleCondition::Code { code } => {
            let first = code
                .lines()
                .map(str::trim)
                .find(|l| !l.is_empty())
                .unwrap_or("");
            let prefix: String = first.chars().take(60).collect();
            let quoted = serde_json::to_string(&prefix).unwrap_or_else(|_| format!("\"{prefix}\""));
            format!("code {quoted}")
        }
    }
}

/// Parse a positive human duration such as `"90 seconds"`, `"5 minutes"`, `"2 hours"`,
/// `"1 day"` into milliseconds.
///
/// # Errors
///
/// Returns [`ToolError::invalid`] if the syntax, unit, or magnitude is invalid.
pub fn parse_duration_ms(raw: &str) -> Result<u64, ToolError> {
    let parts: Vec<&str> = raw.split_whitespace().collect();
    if parts.len() != 2 {
        return Err(ToolError::invalid(format!("Invalid duration: {raw}")));
    }
    let count = parts[0]
        .parse::<u64>()
        .ok()
        .filter(|&n| n > 0)
        .ok_or_else(|| ToolError::invalid(format!("Duration must be positive: {raw}")))?;

    let unit_ms: u64 = match parts[1].to_ascii_lowercase().as_str() {
        "ms" | "millisecond" | "milliseconds" => 1,
        "s" | "sec" | "secs" | "second" | "seconds" => 1_000,
        "m" | "min" | "mins" | "minute" | "minutes" => 60_000,
        "h" | "hr" | "hrs" | "hour" | "hours" => 3_600_000,
        "d" | "day" | "days" => 86_400_000,
        "w" | "week" | "weeks" => 604_800_000,
        _ => return Err(ToolError::invalid(format!("Invalid duration: {raw}"))),
    };
    count
        .checked_mul(unit_ms)
        .ok_or_else(|| ToolError::invalid(format!("Duration out of range: {raw}")))
}

fn validate_when(
    input: &ScheduleWhenInput,
    has_condition: bool,
) -> Result<(ScheduleWhen, Option<String>), ToolError> {
    let variants = usize::from(input.delay.is_some())
        + usize::from(input.at.is_some())
        + usize::from(input.every.is_some())
        + usize::from(input.cron.is_some());
    if variants != 1 {
        return Err(ToolError::invalid(
            "Schedule `when` must set exactly one of `in`, `at`, `every`, or `cron`",
        ));
    }

    let when = if let Some(delay) = &input.delay {
        parse_duration_ms(delay)?;
        ScheduleWhen::In {
            duration: delay.clone(),
        }
    } else if let Some(at) = &input.at {
        if at.trim().is_empty() {
            return Err(ToolError::invalid(
                "Schedule `at` timestamp must not be empty",
            ));
        }
        ScheduleWhen::At { at: at.clone() }
    } else if let Some(every) = &input.every {
        let ms = parse_duration_ms(every)?;
        let floor = if has_condition {
            MIN_CHECK_INTERVAL_MS
        } else {
            MIN_INTERVAL_MS
        };
        if ms < floor {
            return Err(ToolError::invalid(format!(
                "Interval `{every}` is shorter than minimum {}s",
                floor / 1_000
            )));
        }
        ScheduleWhen::Every {
            every: every.clone(),
        }
    } else if let Some(cron) = &input.cron {
        let fields: Vec<&str> = cron.split_whitespace().collect();
        if fields.len() != 5 {
            return Err(ToolError::invalid(format!(
                "Invalid 5-field cron expression: {cron}"
            )));
        }
        ScheduleWhen::Cron { cron: cron.clone() }
    } else {
        return Err(ToolError::invalid("Invalid schedule `when`"));
    };

    Ok((when, input.tz.clone().filter(|z| !z.trim().is_empty())))
}

fn validate_condition(input: &ScheduleConditionInput) -> Result<ScheduleCondition, ToolError> {
    match (&input.run, &input.code) {
        (Some(_), Some(_)) | (None, None) => Err(ToolError::invalid(
            "Condition must provide either `run` (shell) or `code`, not both",
        )),
        (Some(run), None) => {
            if run.trim().is_empty() {
                return Err(ToolError::invalid(
                    "Shell condition `run` must not be empty",
                ));
            }
            Ok(ScheduleCondition::Shell {
                run: run.clone(),
                is: input.is.clone(),
                matches: input.matches.clone(),
                changes: input.changes,
            })
        }
        (None, Some(code)) => {
            if code.trim().is_empty() {
                return Err(ToolError::invalid(
                    "Code condition `code` must not be empty",
                ));
            }
            if input.is.is_some() || input.matches.is_some() || input.changes.is_some() {
                return Err(ToolError::invalid(
                    "Code condition cannot include `is`, `matches`, or `changes`",
                ));
            }
            Ok(ScheduleCondition::Code { code: code.clone() })
        }
    }
}

fn compute_initial_due_iso(when: &ScheduleWhen, now_ms: i64) -> Result<String, ToolError> {
    match when {
        ScheduleWhen::In { duration } => {
            let ms = i64::try_from(parse_duration_ms(duration)?)
                .map_err(|_| ToolError::invalid("Schedule delay out of range"))?;
            Ok(format_iso_utc(now_ms.saturating_add(ms)))
        }
        ScheduleWhen::At { at } => Ok(at.clone()),
        ScheduleWhen::Every { every } => {
            let ms = i64::try_from(parse_duration_ms(every)?)
                .map_err(|_| ToolError::invalid("Schedule interval out of range"))?;
            Ok(format_iso_utc(now_ms.saturating_add(ms)))
        }
        ScheduleWhen::Cron { .. } => Ok(format_iso_utc(now_ms.saturating_add(60_000))),
    }
}

fn compute_ends_at_iso(
    ends: Option<&ScheduleEnds>,
    now_ms: i64,
) -> Result<Option<String>, ToolError> {
    let Some(e) = ends else {
        return Ok(None);
    };
    if let Some(after) = &e.after {
        let ms = i64::try_from(parse_duration_ms(after)?)
            .map_err(|_| ToolError::invalid("Schedule end duration out of range"))?;
        return Ok(Some(format_iso_utc(now_ms.saturating_add(ms))));
    }
    Ok(e.at.clone())
}

fn session_id_from_ctx(ctx: &ToolContext) -> &str {
    ctx.metadata
        .get("sessionID")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("default")
}

/// Tool creating a session-scoped schedule (`schedule_create`).
#[derive(Debug, Clone, Default)]
pub struct ScheduleCreateTool {
    store: ScheduleStore,
}

impl ScheduleCreateTool {
    /// Construct a [`ScheduleCreateTool`] backed by `store`.
    #[must_use]
    pub const fn with_store(store: ScheduleStore) -> Self {
        Self { store }
    }
}

impl Tool for ScheduleCreateTool {
    fn id(&self) -> &'static str {
        "schedule_create"
    }

    fn description(&self) -> &'static str {
        "Schedule a prompt that wakes this session later: once after a delay, at a time, every interval, on a cron, or gated by an `if` / `until` shell (`{ run }`) or Code Mode (`{ code }`) check."
    }

    fn parameters_schema(&self) -> serde_json::Value {
        schema_of::<ScheduleCreateParams>()
    }

    fn run<'a>(&'a self, ctx: &'a ToolContext, args: serde_json::Value) -> ToolFuture<'a> {
        Box::pin(async move {
            ctx.cancel.check().map_err(ToolError::from)?;
            let params: ScheduleCreateParams = serde_json::from_value(args).map_err(|err| {
                ToolError::invalid(format!("Invalid schedule_create arguments: {err}"))
            })?;
            let view = self.store.create(session_id_from_ctx(ctx), &params)?;
            let prefix = if view.status == ScheduleStatus::Done && view.until_cond.is_some() {
                "Matched immediately"
            } else {
                "Scheduled"
            };
            let content = format!("{prefix}: {}", summarize_schedule(&view));
            let details = serde_json::to_value(&view)
                .map_err(|err| ToolError::internal(format!("Failed to serialize view: {err}")))?;
            Ok(ToolOutput::text(content).with_details(details))
        })
    }
}

/// Tool listing schedules owned by the calling session (`schedule_list`).
#[derive(Debug, Clone, Default)]
pub struct ScheduleListTool {
    store: ScheduleStore,
}

impl ScheduleListTool {
    /// Construct a [`ScheduleListTool`] backed by `store`.
    #[must_use]
    pub const fn with_store(store: ScheduleStore) -> Self {
        Self { store }
    }
}

impl Tool for ScheduleListTool {
    fn id(&self) -> &'static str {
        "schedule_list"
    }

    fn description(&self) -> &'static str {
        "List this session's schedules with their status and next run, and the current time."
    }

    fn parameters_schema(&self) -> serde_json::Value {
        schema_of::<ScheduleListParams>()
    }

    fn run<'a>(&'a self, ctx: &'a ToolContext, _args: serde_json::Value) -> ToolFuture<'a> {
        Box::pin(async move {
            ctx.cancel.check().map_err(ToolError::from)?;
            let now = format_iso_utc(now_epoch_ms());
            let list = self.store.list(session_id_from_ctx(ctx))?;
            let mut lines = vec![format!("Now: {now}")];
            if list.is_empty() {
                lines.push(String::from("No schedules."));
            } else {
                for item in &list {
                    lines.push(summarize_schedule(item));
                }
            }
            Ok(
                ToolOutput::text(lines.join("\n")).with_details(serde_json::json!({
                    "now": now,
                    "schedules": list,
                })),
            )
        })
    }
}

/// Tool pausing an active session schedule (`schedule_pause`).
#[derive(Debug, Clone, Default)]
pub struct SchedulePauseTool {
    store: ScheduleStore,
}

impl SchedulePauseTool {
    /// Construct a [`SchedulePauseTool`] backed by `store`.
    #[must_use]
    pub const fn with_store(store: ScheduleStore) -> Self {
        Self { store }
    }
}

impl Tool for SchedulePauseTool {
    fn id(&self) -> &'static str {
        "schedule_pause"
    }

    fn description(&self) -> &'static str {
        "Pause a schedule. It keeps its settings and does not fire until resumed."
    }

    fn parameters_schema(&self) -> serde_json::Value {
        schema_of::<ScheduleIdParams>()
    }

    fn run<'a>(&'a self, ctx: &'a ToolContext, args: serde_json::Value) -> ToolFuture<'a> {
        Box::pin(async move {
            ctx.cancel.check().map_err(ToolError::from)?;
            let params: ScheduleIdParams = serde_json::from_value(args).map_err(|err| {
                ToolError::invalid(format!("Invalid schedule_pause arguments: {err}"))
            })?;
            let view = self.store.pause(session_id_from_ctx(ctx), &params.id)?;
            let details = serde_json::to_value(&view)
                .map_err(|err| ToolError::internal(format!("Failed to serialize view: {err}")))?;
            Ok(
                ToolOutput::text(format!("Paused: {}", summarize_schedule(&view)))
                    .with_details(details),
            )
        })
    }
}

/// Tool resuming a paused session schedule (`schedule_resume`).
#[derive(Debug, Clone, Default)]
pub struct ScheduleResumeTool {
    store: ScheduleStore,
}

impl ScheduleResumeTool {
    /// Construct a [`ScheduleResumeTool`] backed by `store`.
    #[must_use]
    pub const fn with_store(store: ScheduleStore) -> Self {
        Self { store }
    }
}

impl Tool for ScheduleResumeTool {
    fn id(&self) -> &'static str {
        "schedule_resume"
    }

    fn description(&self) -> &'static str {
        "Resume a paused schedule. A one-shot that fell due while paused fires once now; a repeating one resumes at its next slot."
    }

    fn parameters_schema(&self) -> serde_json::Value {
        schema_of::<ScheduleIdParams>()
    }

    fn run<'a>(&'a self, ctx: &'a ToolContext, args: serde_json::Value) -> ToolFuture<'a> {
        Box::pin(async move {
            ctx.cancel.check().map_err(ToolError::from)?;
            let params: ScheduleIdParams = serde_json::from_value(args).map_err(|err| {
                ToolError::invalid(format!("Invalid schedule_resume arguments: {err}"))
            })?;
            let view = self.store.resume(session_id_from_ctx(ctx), &params.id)?;
            let details = serde_json::to_value(&view)
                .map_err(|err| ToolError::internal(format!("Failed to serialize view: {err}")))?;
            Ok(
                ToolOutput::text(format!("Resumed: {}", summarize_schedule(&view)))
                    .with_details(details),
            )
        })
    }
}

/// Tool deleting a session schedule (`schedule_delete`).
#[derive(Debug, Clone, Default)]
pub struct ScheduleDeleteTool {
    store: ScheduleStore,
}

impl ScheduleDeleteTool {
    /// Construct a [`ScheduleDeleteTool`] backed by `store`.
    #[must_use]
    pub const fn with_store(store: ScheduleStore) -> Self {
        Self { store }
    }
}

impl Tool for ScheduleDeleteTool {
    fn id(&self) -> &'static str {
        "schedule_delete"
    }

    fn description(&self) -> &'static str {
        "Delete a schedule for good."
    }

    fn parameters_schema(&self) -> serde_json::Value {
        schema_of::<ScheduleIdParams>()
    }

    fn run<'a>(&'a self, ctx: &'a ToolContext, args: serde_json::Value) -> ToolFuture<'a> {
        Box::pin(async move {
            ctx.cancel.check().map_err(ToolError::from)?;
            let params: ScheduleIdParams = serde_json::from_value(args).map_err(|err| {
                ToolError::invalid(format!("Invalid schedule_delete arguments: {err}"))
            })?;
            let removed = self.store.delete(session_id_from_ctx(ctx), &params.id)?;
            Ok(
                ToolOutput::text(format!("Deleted schedule {}.", params.id)).with_details(
                    serde_json::json!({
                        "id": params.id,
                        "removed": removed,
                    }),
                ),
            )
        })
    }
}

fn now_epoch_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(0))
}

fn format_iso_utc(epoch_ms: i64) -> String {
    let total_secs = epoch_ms.div_euclid(1_000);
    let millis = epoch_ms.rem_euclid(1_000);
    let days = total_secs.div_euclid(86_400);
    let secs_of_day = total_secs.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let min = (secs_of_day % 3_600) / 60;
    let sec = secs_of_day % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}.{millis:03}Z")
}

#[allow(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap
)]
const fn civil_from_days(days_since_unix: i64) -> (i32, u32, u32) {
    let z = days_since_unix + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = (y + if m <= 2 { 1 } else { 0 }) as i32;
    (year, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use crate::error::ErrorCode;

    use super::*;

    fn ctx_for(session: &str) -> ToolContext {
        ToolContext {
            cwd: std::path::PathBuf::from("."),
            cancel: resec_sandbox::CancelToken::new(),
            on_update: None,
            metadata: serde_json::json!({ "sessionID": session }),
        }
    }

    #[tokio::test]
    async fn schedule_crud_lifecycle_conditions_ownership_and_cancellation() {
        let store = ScheduleStore::new();
        let create = ScheduleCreateTool::with_store(store.clone());
        let list = ScheduleListTool::with_store(store.clone());
        let pause = SchedulePauseTool::with_store(store.clone());
        let resume = ScheduleResumeTool::with_store(store.clone());
        let delete = ScheduleDeleteTool::with_store(store.clone());

        let ctx_a = ctx_for("sess-1");
        let ctx_b = ctx_for("sess-2");

        // `until` defaults `when` to `{ every: "30 seconds" }`.
        let created = create
            .run(
                &ctx_a,
                serde_json::json!({
                    "name": "Wait build",
                    "until": { "run": "cargo check", "is": "ok" },
                    "ends": { "times": 3 },
                    "prompt": "Build succeeded"
                }),
            )
            .await
            .unwrap();
        let sch_id = created.details.as_ref().unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(sch_id.starts_with("sch_"));
        assert!(created
            .first_text()
            .unwrap()
            .contains("Scheduled: sch_000001 \"Wait build\": every 30 seconds"));

        // List scoped to sess-1 vs empty sess-2
        let list_a = list.run(&ctx_a, serde_json::json!({})).await.unwrap();
        assert_eq!(
            list_a.details.as_ref().unwrap()["schedules"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        let list_b = list.run(&ctx_b, serde_json::json!({})).await.unwrap();
        assert!(list_b.first_text().unwrap().contains("No schedules."));

        // Cross-session pause rejected with NotFound
        let wrong_pause = pause
            .run(&ctx_b, serde_json::json!({ "id": sch_id }))
            .await
            .unwrap_err();
        assert_eq!(wrong_pause.code, ErrorCode::NotFound);

        // Pause -> Resume -> Delete lifecycle
        let paused = pause
            .run(&ctx_a, serde_json::json!({ "id": sch_id }))
            .await
            .unwrap();
        assert_eq!(paused.details.as_ref().unwrap()["status"], "paused");

        let resumed = resume
            .run(&ctx_a, serde_json::json!({ "id": sch_id }))
            .await
            .unwrap();
        assert_eq!(resumed.details.as_ref().unwrap()["status"], "active");

        let deleted = delete
            .run(&ctx_a, serde_json::json!({ "id": sch_id }))
            .await
            .unwrap();
        assert_eq!(deleted.details.as_ref().unwrap()["removed"], true);
        assert!(store.list("sess-1").unwrap().is_empty());

        // Reject mutually exclusive `in` + `every` and sub-minute unconditioned interval
        let ambig_err = create
            .run(
                &ctx_a,
                serde_json::json!({
                    "when": { "in": "5 minutes", "every": "1 hour" },
                    "prompt": "Invalid"
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(ambig_err.code, ErrorCode::BadInput);

        let short_err = create
            .run(
                &ctx_a,
                serde_json::json!({
                    "when": { "every": "30 seconds" },
                    "prompt": "Too frequent"
                }),
            )
            .await
            .unwrap_err();
        assert_eq!(short_err.code, ErrorCode::BadInput);

        // Cancellation stops before execution
        ctx_a.cancel.cancel();
        let cancel_err = list.run(&ctx_a, serde_json::json!({})).await.unwrap_err();
        assert_eq!(cancel_err.code, ErrorCode::Cancelled);
    }
}
