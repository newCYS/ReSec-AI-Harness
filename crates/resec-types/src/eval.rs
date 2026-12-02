#![forbid(unsafe_code)]

//! Evaluation environment, episode trace, rubric judge, self-play, and user simulation types.

use serde::{Deserialize, Serialize};

use crate::JsonMap;

/// Lifecycle completion status of an evaluation episode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EpisodeStatus {
    /// Episode is currently executing.
    Running,
    /// Environment reported terminal completion cleanly.
    Succeeded,
    /// Episode terminated due to an agent/environment error or failure condition.
    Failed,
    /// Episode was aborted externally prior to completion.
    Aborted,
    /// Episode reached its maximum allowed step limit without finishing.
    TimedOut,
}

/// Kind tag classifying a [`TraceEvent`] inside an [`EpisodeTrace`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TraceEventKind {
    /// Observation emitted by the environment.
    Observation,
    /// Action chosen by the agent.
    Action,
    /// Tool invocation emitted during an agent turn.
    ToolCall,
    /// Tool execution output returned to the agent.
    ToolResult,
    /// Scalar reward signal emitted by the environment.
    Reward,
    /// Evaluation verdict produced by an isolated judge.
    JudgeVerdict,
    /// Simulated user dialogue turn.
    UserTurn,
    /// Intermediate checkpoint or state digest.
    Checkpoint,
    /// Execution or protocol error event.
    Error,
}

/// Single ordered event recorded within an [`EpisodeTrace`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TraceEvent {
    /// Strictly increasing per-episode event sequence number.
    pub seq: u64,
    /// Event timestamp in Unix epoch milliseconds.
    pub timestamp_ms: u64,
    /// Actor emitting this event (`env`, `agent`, `judge`, `user`, `runner`).
    pub actor: String,
    /// Event category.
    pub kind: TraceEventKind,
    /// Structured JSON event payload.
    pub payload: serde_json::Value,
    /// Estimated token size associated with this event payload.
    pub token_count: usize,
}

/// Complete audit trace of a single `(env, agent, task)` evaluation episode.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EpisodeTrace {
    /// Unique identifier of this episode run.
    pub episode_id: String,
    /// Identifier of the environment evaluated.
    pub env_id: String,
    /// Identifier of the agent under evaluation.
    pub agent_id: String,
    /// Task identifier executed in this episode.
    pub task_id: String,
    /// Final or current lifecycle status.
    pub status: EpisodeStatus,
    /// Episode start time in Unix epoch milliseconds.
    pub started_at_ms: u64,
    /// Episode completion time in Unix epoch milliseconds, if finished.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at_ms: Option<u64>,
    /// Sum of finite rewards observed during this episode.
    pub total_reward: f64,
    /// Ordered trace events recorded up to configured bounds.
    #[serde(default)]
    pub events: Vec<TraceEvent>,
    /// Additional structured episode metadata.
    #[serde(default)]
    pub metadata: JsonMap,
}

/// Observation returned from an evaluation environment on reset or step.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StepObservation {
    /// Zero-based environment step index.
    pub step_index: u32,
    /// Human- and agent-readable observation text.
    pub content: String,
    /// Whether this observation marks terminal completion of the episode.
    pub done: bool,
    /// Incremental reward emitted for the transition.
    pub reward: f64,
    /// Structured side-channel metadata emitted by the environment.
    #[serde(default)]
    pub info: JsonMap,
}

/// Structured action returned by an evaluation agent for a single step.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentAction {
    /// Action category (`message`, `tool`, `submit`, `finish`, etc.).
    pub kind: String,
    /// Primary action text or command body.
    pub content: String,
    /// Optional structured arguments for the action.
    #[serde(default)]
    pub arguments: JsonMap,
}

/// Single scoring criterion within a [`JudgeRubric`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JudgeCriterion {
    /// Unique criterion name within the rubric.
    pub name: String,
    /// Human-readable description of what this criterion evaluates.
    pub description: String,
    /// Positive finite weight contributing to normalized weighted score.
    pub weight: f64,
    /// If `true`, failing this criterion forces overall verdict failure regardless of score.
    pub required: bool,
}

/// Validated scoring rubric applied by a trace judge.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JudgeRubric {
    /// Unique rubric identifier.
    pub rubric_id: String,
    /// Ordered list of rubric criteria.
    pub criteria: Vec<JudgeCriterion>,
    /// Minimum normalized overall score in `[0.0, 1.0]` required to pass.
    pub pass_threshold: f64,
}

/// Score produced for one [`JudgeCriterion`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CriterionScore {
    /// Criterion name matching [`JudgeCriterion::name`].
    pub criterion: String,
    /// Normalized criterion score in `[0.0, 1.0]`.
    pub score: f64,
    /// Whether this criterion satisfied its pass bar.
    pub passed: bool,
    /// Concise explanation justifying the score.
    pub rationale: String,
    /// Trace sequence numbers cited as evidence.
    #[serde(default)]
    pub evidence_seqs: Vec<u64>,
}

/// Final verdict issued by a judge after inspecting an [`EpisodeTrace`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JudgeVerdict {
    /// Unique verdict identifier.
    pub verdict_id: String,
    /// Evaluated episode ID.
    pub episode_id: String,
    /// Rubric ID applied.
    pub rubric_id: String,
    /// Normalized weighted score across all criteria in `[0.0, 1.0]`.
    pub overall_score: f64,
    /// Final pass/fail determination (accounting for required criteria and threshold).
    pub passed: bool,
    /// Individual criterion breakdown.
    pub scores: Vec<CriterionScore>,
    /// Concise overall judgment summary.
    pub summary: String,
    /// Confirms judge identity is isolated from the evaluated agent.
    pub isolated_from_agent: bool,
}

/// Task generated by a proposer during curriculum self-play.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfPlayTask {
    /// Unique task identifier.
    pub task_id: String,
    /// Target difficulty tier (typically `1..=10`).
    pub difficulty: u8,
    /// Task instruction / prompt presented to the solver.
    pub prompt: String,
    /// Explicit acceptance check descriptions expected in solutions.
    #[serde(default)]
    pub acceptance_checks: Vec<String>,
    /// Deterministic generation seed.
    pub seed: u64,
    /// Self-play round index that produced this task.
    pub origin_round: u32,
}

/// Recorded outcome of one proposer-solver self-play round.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SelfPlayRound {
    /// Zero-based self-play round index.
    pub round: u32,
    /// Task proposed for this round.
    pub task: SelfPlayTask,
    /// Executed solver episode ID.
    pub episode_id: String,
    /// Isolated judge verdict for this round's episode.
    pub verdict: JudgeVerdict,
    /// Solver score in `[0.0, 1.0]`.
    pub solver_score: f64,
    /// Frontier learnability reward awarded to the proposer in `[0.0, 1.0]`.
    pub proposer_reward: f64,
    /// Difficulty tier selected for the subsequent round.
    pub next_difficulty: u8,
}

/// Persona profile driving a simulated user in multi-turn evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserPersona {
    /// Unique persona identifier.
    pub persona_id: String,
    /// Persona display name.
    pub name: String,
    /// Underlying goal the simulated user wants the agent to satisfy.
    pub goal: String,
    /// Incremental constraints disclosed across turns.
    #[serde(default)]
    pub constraints: Vec<String>,
    /// Maximum turns before the simulated user gives up.
    pub patience_turns: u32,
    /// Cooperation level in `[0, 1000]` controlling verbosity and hint clarity.
    pub cooperation_milli: u16,
}

/// Single dialogue exchange recorded during user simulation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SimulatedTurn {
    /// Zero-based turn index.
    pub turn_index: u32,
    /// Message sent by the simulated user.
    pub user_message: String,
    /// Reply generated by the evaluated agent.
    pub agent_reply: String,
    /// Whether this exchange satisfied the simulated user's goal.
    pub goal_satisfied: bool,
}

/// Aggregate summary returned at the end of a simulated-user evaluation episode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserSimulationReport {
    /// Persona identifier evaluated.
    pub persona_id: String,
    /// Episode trace identifier.
    pub episode_id: String,
    /// Ordered simulated dialogue turns.
    pub turns: Vec<SimulatedTurn>,
    /// Whether the simulated user reported goal completion.
    pub goal_achieved: bool,
    /// Human-readable reason the interaction terminated.
    pub termination_reason: String,
}
