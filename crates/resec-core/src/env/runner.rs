#![forbid(unsafe_code)]

//! Core `EvalEnv`, `EvalAgent`, bounded `EpisodeRunner`, JSONL trace persistence, and verification.

use std::collections::VecDeque;
use std::fs::File;
use std::future::Future;
use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Context};
use resec_types::eval::{
    AgentAction, EpisodeStatus, EpisodeTrace, StepObservation, TraceEvent, TraceEventKind,
};
use resec_types::JsonMap;
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::context_compiler::estimate_tokens;

/// Evaluation environment interface yielding observations and applying agent actions.
pub trait EvalEnv: Send {
    /// Stable identifier for this environment instance.
    fn env_id(&self) -> &str;

    /// Resets the environment for `task_id` and emits the initial observation.
    fn reset(
        &mut self,
        task_id: &str,
    ) -> impl Future<Output = anyhow::Result<StepObservation>> + Send;

    /// Applies `action` to the environment and returns the resulting observation.
    fn step(
        &mut self,
        action: &AgentAction,
    ) -> impl Future<Output = anyhow::Result<StepObservation>> + Send;
}

/// Agent interface evaluated inside an [`EvalEnv`] episode.
pub trait EvalAgent: Send {
    /// Stable identifier for this agent under evaluation.
    fn agent_id(&self) -> &str;

    /// Chooses the next [`AgentAction`] given the latest observation and episode history.
    fn act(
        &mut self,
        observation: &StepObservation,
        history: &[TraceEvent],
    ) -> impl Future<Output = anyhow::Result<AgentAction>> + Send;
}

/// Bounds and error-handling policy for [`EpisodeRunner`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EpisodeConfig {
    /// Maximum action-step transitions permitted before timing out.
    pub max_steps: u32,
    /// Maximum number of [`TraceEvent`] items retained in [`EpisodeTrace::events`].
    pub max_trace_events: usize,
    /// When `true`, an agent or environment error ends the episode immediately as `Failed`.
    pub stop_on_error: bool,
}

impl Default for EpisodeConfig {
    fn default() -> Self {
        Self {
            max_steps: 32,
            max_trace_events: 512,
            stop_on_error: true,
        }
    }
}

/// Bounded asynchronous episode runner producing an [`EpisodeTrace`].
#[derive(Debug, Clone, Default)]
pub struct EpisodeRunner {
    config: EpisodeConfig,
}

impl EpisodeRunner {
    /// Constructs a runner with explicit [`EpisodeConfig`] bounds.
    #[must_use]
    pub const fn new(config: EpisodeConfig) -> Self {
        Self { config }
    }

    /// Returns the active [`EpisodeConfig`].
    #[must_use]
    pub const fn config(&self) -> &EpisodeConfig {
        &self.config
    }

    /// Executes `agent` in `env` on `task_id` and returns the recorded [`EpisodeTrace`].
    ///
    /// # Errors
    ///
    /// Returns an error if [`EvalEnv::reset`] fails or if `stop_on_error` is `false` and a fatal
    /// transition prevents progress.
    pub async fn run<E, A>(
        &self,
        env: &mut E,
        agent: &mut A,
        task_id: &str,
    ) -> anyhow::Result<EpisodeTrace>
    where
        E: EvalEnv,
        A: EvalAgent,
    {
        let mut state = TraceRecorder::start(
            env.env_id(),
            agent.agent_id(),
            task_id,
            self.config.max_trace_events,
        );
        let mut obs = env
            .reset(task_id)
            .await
            .context("episode env reset failed")?;
        state.record_observation(&obs);

        if obs.done {
            state.finalize(EpisodeStatus::Succeeded);
            return Ok(state.trace);
        }

        for _ in 0..self.config.max_steps {
            let action = match agent.act(&obs, &state.trace.events).await {
                Ok(act) => act,
                Err(err) => {
                    state.record_error("agent", &err);
                    if self.config.stop_on_error {
                        state.finalize(EpisodeStatus::Failed);
                        return Ok(state.trace);
                    }
                    continue;
                }
            };
            state.record_action(&action);

            match env.step(&action).await {
                Ok(next_obs) => {
                    state.record_observation(&next_obs);
                    if next_obs.done {
                        state.finalize(EpisodeStatus::Succeeded);
                        return Ok(state.trace);
                    }
                    obs = next_obs;
                }
                Err(err) => {
                    state.record_error("env", &err);
                    if self.config.stop_on_error {
                        state.finalize(EpisodeStatus::Failed);
                        return Ok(state.trace);
                    }
                }
            }
        }

        state.finalize(EpisodeStatus::TimedOut);
        Ok(state.trace)
    }
}

struct TraceRecorder {
    trace: EpisodeTrace,
    next_seq: u64,
    max_events: usize,
    truncated_events: usize,
}

impl TraceRecorder {
    fn start(env_id: &str, agent_id: &str, task_id: &str, max_events: usize) -> Self {
        Self {
            trace: EpisodeTrace {
                episode_id: format!("ep_{}", Uuid::new_v4()),
                env_id: env_id.to_owned(),
                agent_id: agent_id.to_owned(),
                task_id: task_id.to_owned(),
                status: EpisodeStatus::Running,
                started_at_ms: now_unix_ms(),
                finished_at_ms: None,
                total_reward: 0.0,
                events: Vec::new(),
                metadata: JsonMap::new(),
            },
            next_seq: 1,
            max_events,
            truncated_events: 0,
        }
    }

    fn record_observation(&mut self, obs: &StepObservation) {
        if obs.reward.is_finite() {
            self.trace.total_reward += obs.reward;
        }
        let payload = json!({
            "stepIndex": obs.step_index,
            "content": obs.content,
            "done": obs.done,
            "reward": obs.reward,
            "info": obs.info,
        });
        self.push("env", TraceEventKind::Observation, payload);
        if obs.reward.is_finite() && obs.reward != 0.0 {
            self.push(
                "env",
                TraceEventKind::Reward,
                json!({ "reward": obs.reward, "totalReward": self.trace.total_reward }),
            );
        }
    }

    fn record_action(&mut self, action: &AgentAction) {
        let kind = if action.kind == "tool" {
            TraceEventKind::ToolCall
        } else {
            TraceEventKind::Action
        };
        let payload = json!({
            "kind": action.kind,
            "content": action.content,
            "arguments": action.arguments,
        });
        self.push("agent", kind, payload);
    }

    fn record_error(&mut self, actor: &str, err: &anyhow::Error) {
        self.push(
            actor,
            TraceEventKind::Error,
            json!({ "message": format!("{err:#}") }),
        );
    }

    fn push(&mut self, actor: &str, kind: TraceEventKind, payload: serde_json::Value) {
        if self.trace.events.len() >= self.max_events {
            self.truncated_events = self.truncated_events.saturating_add(1);
            return;
        }
        let serialized = payload.to_string();
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.trace.events.push(TraceEvent {
            seq,
            timestamp_ms: now_unix_ms(),
            actor: actor.to_owned(),
            kind,
            payload,
            token_count: estimate_tokens(&serialized, 4),
        });
    }

    fn finalize(&mut self, status: EpisodeStatus) {
        self.trace.status = status;
        let now = now_unix_ms();
        self.trace.finished_at_ms = Some(now.max(self.trace.started_at_ms));
        if self.truncated_events > 0 {
            self.trace
                .metadata
                .insert("truncatedEvents".to_owned(), json!(self.truncated_events));
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct TraceJsonlHeader {
    episode_id: String,
    env_id: String,
    agent_id: String,
    task_id: String,
    status: EpisodeStatus,
    started_at_ms: u64,
    finished_at_ms: Option<u64>,
    total_reward: f64,
    metadata: JsonMap,
}

/// Persists `trace` as JSON Lines (`header` line followed by one line per [`TraceEvent`]).
///
/// # Errors
///
/// Returns an error if parent directories or the target file cannot be written, or if JSON
/// serialization fails.
pub fn write_trace_jsonl(trace: &EpisodeTrace, path: &Path) -> anyhow::Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create trace dir {}", parent.display()))?;
    }
    let file = File::create(path).with_context(|| format!("create {}", path.display()))?;
    let mut writer = BufWriter::new(file);
    let header = TraceJsonlHeader {
        episode_id: trace.episode_id.clone(),
        env_id: trace.env_id.clone(),
        agent_id: trace.agent_id.clone(),
        task_id: trace.task_id.clone(),
        status: trace.status,
        started_at_ms: trace.started_at_ms,
        finished_at_ms: trace.finished_at_ms,
        total_reward: trace.total_reward,
        metadata: trace.metadata.clone(),
    };
    serde_json::to_writer(&mut writer, &header)?;
    writer.write_all(b"\n")?;
    for event in &trace.events {
        serde_json::to_writer(&mut writer, event)?;
        writer.write_all(b"\n")?;
    }
    writer.flush()?;
    Ok(())
}

/// Reads an [`EpisodeTrace`] previously serialized by [`write_trace_jsonl`].
///
/// # Errors
///
/// Returns an error if the file is missing, empty, or contains malformed JSON lines.
pub fn read_trace_jsonl(path: &Path) -> anyhow::Result<EpisodeTrace> {
    let file = File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut lines = BufReader::new(file).lines();
    let header_line = lines
        .next()
        .ok_or_else(|| anyhow!("trace file {} is empty", path.display()))??;
    let header: TraceJsonlHeader =
        serde_json::from_str(&header_line).context("parse trace JSONL header")?;
    let mut events = Vec::new();
    for line_res in lines {
        let line = line_res?;
        if line.trim().is_empty() {
            continue;
        }
        let ev: TraceEvent = serde_json::from_str(&line).context("parse trace JSONL event")?;
        events.push(ev);
    }
    Ok(EpisodeTrace {
        episode_id: header.episode_id,
        env_id: header.env_id,
        agent_id: header.agent_id,
        task_id: header.task_id,
        status: header.status,
        started_at_ms: header.started_at_ms,
        finished_at_ms: header.finished_at_ms,
        total_reward: header.total_reward,
        events,
        metadata: header.metadata,
    })
}

/// Validates structural and ordering invariants on `trace`.
///
/// # Errors
///
/// Returns a descriptive failure string if required IDs are blank, rewards are non-finite,
/// timestamps are inverted, or event sequence numbers are not strictly increasing.
pub fn verify_trace_integrity(trace: &EpisodeTrace) -> Result<(), String> {
    for (label, val) in [
        ("episode_id", trace.episode_id.as_str()),
        ("env_id", trace.env_id.as_str()),
        ("agent_id", trace.agent_id.as_str()),
        ("task_id", trace.task_id.as_str()),
    ] {
        if val.trim().is_empty() {
            return Err(format!("trace {label} must not be empty"));
        }
    }
    if !trace.total_reward.is_finite() {
        return Err("trace total_reward must be finite".to_owned());
    }
    if let Some(finished) = trace.finished_at_ms {
        if finished < trace.started_at_ms {
            return Err("trace finished_at_ms precedes started_at_ms".to_owned());
        }
    }
    let mut prev_seq = 0_u64;
    for ev in &trace.events {
        if ev.seq <= prev_seq {
            return Err(format!(
                "trace event seq {} is not strictly increasing after {prev_seq}",
                ev.seq
            ));
        }
        prev_seq = ev.seq;
    }
    Ok(())
}

/// Deterministic scripted environment yielding predefined [`StepObservation`]s.
#[derive(Debug, Clone)]
pub struct ScriptedEnv {
    env_id: String,
    initial: StepObservation,
    steps: VecDeque<StepObservation>,
    fallback: StepObservation,
}

impl ScriptedEnv {
    /// Creates a deterministic scripted environment from an initial observation and step queue.
    #[must_use]
    pub fn new(
        env_id: impl Into<String>,
        initial: StepObservation,
        steps: Vec<StepObservation>,
    ) -> Self {
        Self {
            env_id: env_id.into(),
            initial,
            steps: steps.into_iter().collect(),
            fallback: StepObservation {
                step_index: 0,
                content: "exhausted".to_owned(),
                done: false,
                reward: 0.0,
                info: JsonMap::new(),
            },
        }
    }
}

impl EvalEnv for ScriptedEnv {
    fn env_id(&self) -> &str {
        &self.env_id
    }

    fn reset(&mut self, _task_id: &str) -> impl Future<Output = anyhow::Result<StepObservation>> {
        std::future::ready(Ok(self.initial.clone()))
    }

    fn step(
        &mut self,
        _action: &AgentAction,
    ) -> impl Future<Output = anyhow::Result<StepObservation>> {
        std::future::ready(Ok(self.steps.pop_front().unwrap_or_else(|| {
            self.fallback.step_index = self.fallback.step_index.saturating_add(1);
            self.fallback.clone()
        })))
    }
}

/// Deterministic scripted agent returning queued [`AgentAction`] items.
#[derive(Debug, Clone)]
pub struct ScriptedEvalAgent {
    agent_id: String,
    actions: VecDeque<AgentAction>,
    fallback: AgentAction,
}

impl ScriptedEvalAgent {
    /// Creates a scripted agent replaying `actions`.
    #[must_use]
    pub fn new(agent_id: impl Into<String>, actions: Vec<AgentAction>) -> Self {
        Self {
            agent_id: agent_id.into(),
            actions: actions.into_iter().collect(),
            fallback: AgentAction {
                kind: "message".to_owned(),
                content: "noop".to_owned(),
                arguments: JsonMap::new(),
            },
        }
    }
}

impl EvalAgent for ScriptedEvalAgent {
    fn agent_id(&self) -> &str {
        &self.agent_id
    }

    fn act(
        &mut self,
        _observation: &StepObservation,
        _history: &[TraceEvent],
    ) -> impl Future<Output = anyhow::Result<AgentAction>> {
        std::future::ready(Ok(self
            .actions
            .pop_front()
            .unwrap_or_else(|| self.fallback.clone())))
    }
}

#[must_use]
pub(crate) fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obs(step_index: u32, content: &str, done: bool, reward: f64) -> StepObservation {
        StepObservation {
            step_index,
            content: content.to_owned(),
            done,
            reward,
            info: JsonMap::new(),
        }
    }

    fn act(kind: &str, content: &str) -> AgentAction {
        AgentAction {
            kind: kind.to_owned(),
            content: content.to_owned(),
            arguments: JsonMap::new(),
        }
    }

    #[tokio::test]
    async fn scripted_episode_completes_and_passes_integrity_check() {
        let mut env = ScriptedEnv::new(
            "env-unit",
            obs(0, "ready", false, 0.0),
            vec![obs(1, "done", true, 1.0)],
        );
        let mut agent = ScriptedEvalAgent::new("agent-unit", vec![act("submit", "ok")]);
        let runner = EpisodeRunner::default();
        let trace = runner
            .run(&mut env, &mut agent, "t-unit")
            .await
            .expect("run");
        assert_eq!(trace.status, EpisodeStatus::Succeeded);
        assert!((trace.total_reward - 1.0).abs() < f64::EPSILON);
        assert!(verify_trace_integrity(&trace).is_ok());
    }
}
