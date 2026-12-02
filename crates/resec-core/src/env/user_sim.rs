#![forbid(unsafe_code)]

//! Persona-driven simulated users, `EvalEnv` bridge, and multi-turn simulation runner.

use std::future::Future;

use anyhow::anyhow;
use resec_types::eval::{
    AgentAction, EpisodeTrace, SimulatedTurn, StepObservation, TraceEvent, TraceEventKind,
    UserPersona, UserSimulationReport,
};
use resec_types::JsonMap;
use serde_json::json;

use crate::context_compiler::estimate_tokens;
use crate::env::runner::now_unix_ms;
use crate::env::{EpisodeConfig, EpisodeRunner, EvalAgent, EvalEnv};

/// Decision emitted by a [`SimulatedUser`] after inspecting the agent's latest reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UserSimDecision {
    /// Continue the conversation with another user message.
    Continue(String),
    /// The agent satisfied the simulated user's goal cleanly.
    GoalAchieved(String),
    /// The simulated user lost patience or encountered an unrecoverable blocker.
    GiveUp(String),
}

/// Interactive simulated user interface driving multi-turn agent evaluation.
pub trait SimulatedUser: Send {
    /// Returns the persona governing this simulated user's behavior.
    fn persona(&self) -> &UserPersona;

    /// Produces the next user decision for `turn_index` given optional `last_agent_reply`.
    fn next_message(
        &mut self,
        turn_index: u32,
        last_agent_reply: Option<&str>,
    ) -> impl Future<Output = anyhow::Result<UserSimDecision>> + Send;
}

/// Rule-based deterministic [`SimulatedUser`] revealing constraints progressively across turns.
#[derive(Debug, Clone)]
pub struct RuleBasedSimulatedUser {
    persona: UserPersona,
    required_tokens: Vec<String>,
    disclosed_constraints: usize,
}

impl RuleBasedSimulatedUser {
    /// Constructs a rule-based simulated user checking for `required_tokens` in agent replies.
    #[must_use]
    pub const fn new(persona: UserPersona, required_tokens: Vec<String>) -> Self {
        Self {
            persona,
            required_tokens,
            disclosed_constraints: 0,
        }
    }

    fn all_tokens_satisfied(&self, reply: &str) -> bool {
        let lower = reply.to_lowercase();
        !self.required_tokens.is_empty()
            && self
                .required_tokens
                .iter()
                .all(|tok| lower.contains(&tok.to_lowercase()))
    }
}

impl SimulatedUser for RuleBasedSimulatedUser {
    fn persona(&self) -> &UserPersona {
        &self.persona
    }

    fn next_message(
        &mut self,
        turn_index: u32,
        last_agent_reply: Option<&str>,
    ) -> impl Future<Output = anyhow::Result<UserSimDecision>> + Send {
        if let Some(reply) = last_agent_reply {
            if self.all_tokens_satisfied(reply) {
                return std::future::ready(Ok(UserSimDecision::GoalAchieved(format!(
                    "Goal '{}' achieved.",
                    self.persona.goal
                ))));
            }
        }
        if turn_index >= self.persona.patience_turns {
            return std::future::ready(Ok(UserSimDecision::GiveUp(format!(
                "User '{}' gave up after {} turn(s) without satisfying '{}'",
                self.persona.name, turn_index, self.persona.goal
            ))));
        }

        let cooperative = self.persona.cooperation_milli >= 500;
        let msg = if turn_index == 0 {
            if cooperative {
                if let Some(first) = self.persona.constraints.first() {
                    self.disclosed_constraints = 1;
                    format!(
                        "Please help with: {}. Constraint: {first}",
                        self.persona.goal
                    )
                } else {
                    format!("Please help with: {}", self.persona.goal)
                }
            } else {
                format!("Need help with: {}", self.persona.goal)
            }
        } else if let Some(next_c) = self.persona.constraints.get(self.disclosed_constraints) {
            self.disclosed_constraints += 1;
            if cooperative {
                format!("Also ensure this constraint is satisfied: {next_c}")
            } else {
                format!("Wrong. Requirement: {next_c}")
            }
        } else if cooperative {
            "Please include every required detail before finishing.".to_owned()
        } else {
            "Still incomplete.".to_owned()
        };

        std::future::ready(Ok(UserSimDecision::Continue(msg)))
    }
}

/// Adapter wrapping any [`SimulatedUser`] as an [`EvalEnv`] compatible with [`EpisodeRunner`].
pub struct UserSimEnv<U> {
    user: U,
    turns: Vec<SimulatedTurn>,
    pending_user_message: Option<String>,
    turn_index: u32,
    goal_achieved: bool,
    termination_reason: String,
}

impl<U: SimulatedUser> UserSimEnv<U> {
    /// Wraps `user` in a fresh [`UserSimEnv`].
    #[must_use]
    pub fn new(user: U) -> Self {
        Self {
            user,
            turns: Vec::new(),
            pending_user_message: None,
            turn_index: 0,
            goal_achieved: false,
            termination_reason: "not_started".to_owned(),
        }
    }

    /// Consumes the environment and produces a [`UserSimulationReport`].
    #[must_use]
    pub fn into_report(self, episode_id: String) -> UserSimulationReport {
        UserSimulationReport {
            persona_id: self.user.persona().persona_id.clone(),
            episode_id,
            turns: self.turns,
            goal_achieved: self.goal_achieved,
            termination_reason: self.termination_reason,
        }
    }
}

impl<U: SimulatedUser> EvalEnv for UserSimEnv<U> {
    fn env_id(&self) -> &str {
        &self.user.persona().persona_id
    }

    async fn reset(&mut self, _task_id: &str) -> anyhow::Result<StepObservation> {
        self.turns.clear();
        self.turn_index = 0;
        self.goal_achieved = false;
        let decision = self.user.next_message(0, None).await?;
        let mut info = JsonMap::new();
        info.insert("persona".to_owned(), json!(self.user.persona().persona_id));
        match decision {
            UserSimDecision::Continue(msg) => {
                self.pending_user_message = Some(msg.clone());
                "running".clone_into(&mut self.termination_reason);
                Ok(StepObservation {
                    step_index: 0,
                    content: msg,
                    done: false,
                    reward: 0.0,
                    info,
                })
            }
            UserSimDecision::GoalAchieved(msg) => {
                self.goal_achieved = true;
                "goal_achieved_initial".clone_into(&mut self.termination_reason);
                Ok(StepObservation {
                    step_index: 0,
                    content: msg,
                    done: true,
                    reward: 1.0,
                    info,
                })
            }
            UserSimDecision::GiveUp(reason) => {
                self.termination_reason.clone_from(&reason);
                Err(anyhow!("{reason}"))
            }
        }
    }

    async fn step(&mut self, action: &AgentAction) -> anyhow::Result<StepObservation> {
        let user_msg = self.pending_user_message.take().unwrap_or_default();
        let current_turn = self.turn_index;
        self.turn_index = self.turn_index.saturating_add(1);
        let decision = self
            .user
            .next_message(self.turn_index, Some(&action.content))
            .await?;

        let mut info = JsonMap::new();
        info.insert("turnIndex".to_owned(), json!(current_turn));
        match decision {
            UserSimDecision::GoalAchieved(msg) => {
                self.turns.push(SimulatedTurn {
                    turn_index: current_turn,
                    user_message: user_msg,
                    agent_reply: action.content.clone(),
                    goal_satisfied: true,
                });
                self.goal_achieved = true;
                "goal_achieved".clone_into(&mut self.termination_reason);
                Ok(StepObservation {
                    step_index: self.turn_index,
                    content: msg,
                    done: true,
                    reward: 1.0,
                    info,
                })
            }
            UserSimDecision::Continue(msg) => {
                self.turns.push(SimulatedTurn {
                    turn_index: current_turn,
                    user_message: user_msg,
                    agent_reply: action.content.clone(),
                    goal_satisfied: false,
                });
                self.pending_user_message = Some(msg.clone());
                Ok(StepObservation {
                    step_index: self.turn_index,
                    content: msg,
                    done: false,
                    reward: 0.0,
                    info,
                })
            }
            UserSimDecision::GiveUp(reason) => {
                self.turns.push(SimulatedTurn {
                    turn_index: current_turn,
                    user_message: user_msg,
                    agent_reply: action.content.clone(),
                    goal_satisfied: false,
                });
                self.goal_achieved = false;
                self.termination_reason.clone_from(&reason);
                Err(anyhow!("{reason}"))
            }
        }
    }
}

/// Runs `agent` against `user` under `config` and records `UserTurn` trace events.
///
/// # Errors
///
/// Returns an error if [`EpisodeRunner::run`] fails unexpectedly (such as `reset` failure).
pub async fn run_user_simulation<U, A>(
    user: U,
    agent: &mut A,
    config: &EpisodeConfig,
) -> anyhow::Result<(EpisodeTrace, UserSimulationReport)>
where
    U: SimulatedUser,
    A: EvalAgent,
{
    let task_id = format!("user-sim:{}", user.persona().persona_id);
    let mut env = UserSimEnv::new(user);
    let runner = EpisodeRunner::new(config.clone());
    let mut trace = runner.run(&mut env, agent, &task_id).await?;
    let report = env.into_report(trace.episode_id.clone());
    append_user_turn_events(&mut trace, &report.turns, config.max_trace_events);
    Ok((trace, report))
}

fn append_user_turn_events(trace: &mut EpisodeTrace, turns: &[SimulatedTurn], max_events: usize) {
    let mut next_seq = trace.events.last().map_or(1, |ev| ev.seq.saturating_add(1));
    for turn in turns {
        if trace.events.len() >= max_events {
            break;
        }
        let payload = json!({
            "turnIndex": turn.turn_index,
            "userMessage": turn.user_message,
            "agentReply": turn.agent_reply,
            "goalSatisfied": turn.goal_satisfied,
        });
        let token_count = estimate_tokens(&payload.to_string(), 4);
        trace.events.push(TraceEvent {
            seq: next_seq,
            timestamp_ms: now_unix_ms(),
            actor: "user".to_owned(),
            kind: TraceEventKind::UserTurn,
            payload,
            token_count,
        });
        next_seq = next_seq.saturating_add(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::ScriptedEvalAgent;
    use resec_types::eval::EpisodeStatus;

    #[tokio::test]
    async fn cooperative_user_achieves_goal_across_turns() {
        let persona = UserPersona {
            persona_id: "coop-1".to_owned(),
            name: "Alice".to_owned(),
            goal: "export JSON report".to_owned(),
            constraints: vec!["include SHA256".to_owned()],
            patience_turns: 4,
            cooperation_milli: 900,
        };
        let user =
            RuleBasedSimulatedUser::new(persona, vec!["JSON".to_owned(), "SHA256".to_owned()]);
        let mut agent = ScriptedEvalAgent::new(
            "assistant-a",
            vec![
                AgentAction {
                    kind: "message".to_owned(),
                    content: "Working on JSON export".to_owned(),
                    arguments: JsonMap::new(),
                },
                AgentAction {
                    kind: "message".to_owned(),
                    content: "Exported JSON report with SHA256 digest.".to_owned(),
                    arguments: JsonMap::new(),
                },
            ],
        );
        let (trace, report) = run_user_simulation(user, &mut agent, &EpisodeConfig::default())
            .await
            .expect("sim");
        assert_eq!(trace.status, EpisodeStatus::Succeeded);
        assert!(report.goal_achieved);
        assert_eq!(report.turns.len(), 2);
    }
}
