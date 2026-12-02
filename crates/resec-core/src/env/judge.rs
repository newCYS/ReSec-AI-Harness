#![forbid(unsafe_code)]

//! Isolated rubric validation, deterministic trace judging, and multi-judge panel consensus.

use std::collections::{HashMap, HashSet};
use std::future::Future;

use anyhow::anyhow;
use resec_types::eval::{
    CriterionScore, EpisodeStatus, EpisodeTrace, JudgeCriterion, JudgeRubric, JudgeVerdict,
    TraceEventKind,
};
use uuid::Uuid;

/// Disagreement spread threshold above which [`PanelVerdict::high_disagreement`] is flagged.
pub const PANEL_DISAGREEMENT_THRESHOLD: f64 = 0.25;

/// Validates a [`JudgeRubric`] before evaluation.
///
/// # Errors
///
/// Returns an error string when IDs are blank, criteria are empty or duplicated, weights are
/// non-positive or non-finite, or `pass_threshold` falls outside `[0.0, 1.0]`.
pub fn validate_rubric(rubric: &JudgeRubric) -> Result<(), String> {
    if rubric.rubric_id.trim().is_empty() {
        return Err("rubric_id must not be empty".to_owned());
    }
    if rubric.criteria.is_empty() {
        return Err("rubric must define at least one criterion".to_owned());
    }
    if !rubric.pass_threshold.is_finite() || !(0.0..=1.0).contains(&rubric.pass_threshold) {
        return Err("rubric pass_threshold must be finite within [0.0, 1.0]".to_owned());
    }
    let mut seen_names = HashSet::with_capacity(rubric.criteria.len());
    for criterion in &rubric.criteria {
        if criterion.name.trim().is_empty() {
            return Err("criterion name must not be empty".to_owned());
        }
        if !seen_names.insert(criterion.name.as_str()) {
            return Err(format!("duplicate criterion name '{}'", criterion.name));
        }
        if !criterion.weight.is_finite() || criterion.weight <= 0.0 {
            return Err(format!(
                "criterion '{}' weight must be positive and finite",
                criterion.name
            ));
        }
    }
    Ok(())
}

/// Independent judge interface inspecting an immutable [`EpisodeTrace`].
pub trait TraceJudge: Send + Sync {
    /// Unique identifier for this judge instance (must differ from evaluated `agent_id`).
    fn judge_id(&self) -> &str;

    /// Evaluates `trace` under `rubric` without mutating either input.
    fn evaluate(
        &self,
        trace: &EpisodeTrace,
        rubric: &JudgeRubric,
    ) -> impl Future<Output = anyhow::Result<JudgeVerdict>> + Send;
}

/// Rule variant evaluated against read-only [`EpisodeTrace`] records.
#[derive(Debug, Clone, PartialEq)]
pub enum CriterionRule {
    /// Requires `trace.status == EpisodeStatus::Succeeded`.
    EpisodeSucceeded,
    /// Requires `trace.total_reward >= threshold`.
    MinTotalReward(f64),
    /// Requires agent action/tool count `<= max_steps`.
    MaxSteps(usize),
    /// Requires zero [`TraceEventKind::Error`] events in the trace.
    NoErrorEvents,
    /// Requires at least one action/tool event whose payload `kind` matches the given string.
    ContainsActionKind(String),
    /// Requires at least one event whose serialized payload contains the given substring.
    ContainsPayloadSubstring(String),
}

/// Deterministic rule-driven [`TraceJudge`] enforcing agent-judge isolation.
#[derive(Debug, Clone)]
pub struct DeterministicRubricJudge {
    judge_id: String,
    rules: HashMap<String, CriterionRule>,
}

impl DeterministicRubricJudge {
    /// Creates an isolated deterministic judge with the given `judge_id`.
    #[must_use]
    pub fn new(judge_id: impl Into<String>) -> Self {
        Self {
            judge_id: judge_id.into(),
            rules: HashMap::new(),
        }
    }

    /// Binds an explicit [`CriterionRule`] to `criterion_name`.
    #[must_use]
    pub fn with_rule(mut self, criterion_name: impl Into<String>, rule: CriterionRule) -> Self {
        self.rules.insert(criterion_name.into(), rule);
        self
    }

    fn rule_for(&self, criterion: &JudgeCriterion) -> CriterionRule {
        if let Some(rule) = self.rules.get(&criterion.name) {
            return rule.clone();
        }
        match criterion.name.as_str() {
            "episode_succeeded" | "completion" | "success" => CriterionRule::EpisodeSucceeded,
            "no_errors" => CriterionRule::NoErrorEvents,
            other => CriterionRule::ContainsPayloadSubstring(other.to_owned()),
        }
    }
}

impl TraceJudge for DeterministicRubricJudge {
    fn judge_id(&self) -> &str {
        &self.judge_id
    }

    fn evaluate(
        &self,
        trace: &EpisodeTrace,
        rubric: &JudgeRubric,
    ) -> impl Future<Output = anyhow::Result<JudgeVerdict>> + Send {
        std::future::ready(evaluate_deterministic(self, trace, rubric))
    }
}

fn evaluate_deterministic(
    judge: &DeterministicRubricJudge,
    trace: &EpisodeTrace,
    rubric: &JudgeRubric,
) -> anyhow::Result<JudgeVerdict> {
    if judge.judge_id.trim().is_empty() {
        return Err(anyhow!("judge_id must not be empty"));
    }
    if judge.judge_id == trace.agent_id {
        return Err(anyhow!(
            "judge '{}' is not isolated from evaluated agent '{}'",
            judge.judge_id,
            trace.agent_id
        ));
    }
    validate_rubric(rubric).map_err(anyhow::Error::msg)?;

    let mut scores = Vec::with_capacity(rubric.criteria.len());
    let mut weighted_sum = 0.0_f64;
    let mut total_weight = 0.0_f64;
    let mut required_failed = false;

    for criterion in &rubric.criteria {
        let rule = judge.rule_for(criterion);
        let item = evaluate_rule(criterion, &rule, trace);
        if criterion.required && !item.passed {
            required_failed = true;
        }
        weighted_sum += item.score * criterion.weight;
        total_weight += criterion.weight;
        scores.push(item);
    }

    let overall_score = if total_weight > 0.0 {
        (weighted_sum / total_weight).clamp(0.0, 1.0)
    } else {
        0.0
    };
    let passed = !required_failed && overall_score >= rubric.pass_threshold;
    let summary = format!(
        "score={overall_score:.3} threshold={:.3} required_failed={required_failed} passed={passed}",
        rubric.pass_threshold
    );

    Ok(JudgeVerdict {
        verdict_id: format!("vrd_{}", Uuid::new_v4()),
        episode_id: trace.episode_id.clone(),
        rubric_id: rubric.rubric_id.clone(),
        overall_score,
        passed,
        scores,
        summary,
        isolated_from_agent: true,
    })
}

fn evaluate_rule(
    criterion: &JudgeCriterion,
    rule: &CriterionRule,
    trace: &EpisodeTrace,
) -> CriterionScore {
    match rule {
        CriterionRule::EpisodeSucceeded => {
            let passed = trace.status == EpisodeStatus::Succeeded;
            let evidence_seqs = trace.events.last().map_or_else(Vec::new, |ev| vec![ev.seq]);
            CriterionScore {
                criterion: criterion.name.clone(),
                score: if passed { 1.0 } else { 0.0 },
                passed,
                rationale: format!("episode status is {:?}", trace.status),
                evidence_seqs,
            }
        }
        CriterionRule::MinTotalReward(min_reward) => {
            let passed = trace.total_reward.is_finite() && trace.total_reward >= *min_reward;
            let evidence_seqs: Vec<u64> = trace
                .events
                .iter()
                .filter(|ev| ev.kind == TraceEventKind::Reward)
                .map(|ev| ev.seq)
                .collect();
            CriterionScore {
                criterion: criterion.name.clone(),
                score: if passed { 1.0 } else { 0.0 },
                passed,
                rationale: format!(
                    "total_reward={:.3} vs min_required={min_reward:.3}",
                    trace.total_reward
                ),
                evidence_seqs,
            }
        }
        CriterionRule::MaxSteps(limit) => score_max_steps(criterion, *limit, trace),
        CriterionRule::NoErrorEvents => score_no_errors(criterion, trace),
        CriterionRule::ContainsActionKind(kind) => score_action_kind(criterion, kind, trace),
        CriterionRule::ContainsPayloadSubstring(needle) => {
            score_payload_substring(criterion, needle, trace)
        }
    }
}

fn score_max_steps(
    criterion: &JudgeCriterion,
    limit: usize,
    trace: &EpisodeTrace,
) -> CriterionScore {
    let action_seqs: Vec<u64> = trace
        .events
        .iter()
        .filter(|ev| matches!(ev.kind, TraceEventKind::Action | TraceEventKind::ToolCall))
        .map(|ev| ev.seq)
        .collect();
    let passed = action_seqs.len() <= limit;
    CriterionScore {
        criterion: criterion.name.clone(),
        score: if passed { 1.0 } else { 0.0 },
        passed,
        rationale: format!(
            "observed {} action steps (limit {limit})",
            action_seqs.len()
        ),
        evidence_seqs: action_seqs,
    }
}

fn score_no_errors(criterion: &JudgeCriterion, trace: &EpisodeTrace) -> CriterionScore {
    let error_seqs: Vec<u64> = trace
        .events
        .iter()
        .filter(|ev| ev.kind == TraceEventKind::Error)
        .map(|ev| ev.seq)
        .collect();
    let passed = error_seqs.is_empty();
    CriterionScore {
        criterion: criterion.name.clone(),
        score: if passed { 1.0 } else { 0.0 },
        passed,
        rationale: format!("found {} error events", error_seqs.len()),
        evidence_seqs: error_seqs,
    }
}

fn score_action_kind(
    criterion: &JudgeCriterion,
    target_kind: &str,
    trace: &EpisodeTrace,
) -> CriterionScore {
    let seqs: Vec<u64> = trace
        .events
        .iter()
        .filter(|ev| {
            matches!(ev.kind, TraceEventKind::Action | TraceEventKind::ToolCall)
                && ev
                    .payload
                    .get("kind")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|k| k == target_kind)
        })
        .map(|ev| ev.seq)
        .collect();
    let passed = !seqs.is_empty();
    CriterionScore {
        criterion: criterion.name.clone(),
        score: if passed { 1.0 } else { 0.0 },
        passed,
        rationale: format!("matched {} action(s) with kind '{target_kind}'", seqs.len()),
        evidence_seqs: seqs,
    }
}

fn score_payload_substring(
    criterion: &JudgeCriterion,
    needle: &str,
    trace: &EpisodeTrace,
) -> CriterionScore {
    let seqs: Vec<u64> = trace
        .events
        .iter()
        .filter(|ev| ev.payload.to_string().contains(needle))
        .map(|ev| ev.seq)
        .collect();
    let passed = !seqs.is_empty();
    CriterionScore {
        criterion: criterion.name.clone(),
        score: if passed { 1.0 } else { 0.0 },
        passed,
        rationale: format!("matched {} event(s) containing '{needle}'", seqs.len()),
        evidence_seqs: seqs,
    }
}

/// Consensus and disagreement envelope produced by [`PanelJudge`].
#[derive(Debug, Clone, PartialEq)]
pub struct PanelVerdict {
    /// Consensus verdict synthesized from panel members.
    pub consensus: JudgeVerdict,
    /// Individual verdicts emitted by each panel judge.
    pub individual: Vec<JudgeVerdict>,
    /// Maximum pairwise score difference (`max - min`) across panel judges.
    pub max_spread: f64,
    /// `true` when `max_spread > PANEL_DISAGREEMENT_THRESHOLD` (`0.25`).
    pub high_disagreement: bool,
}

/// Multi-judge panel computing median consensus scores and flagging disagreement.
#[derive(Debug, Clone)]
pub struct PanelJudge<J> {
    judge_id: String,
    judges: Vec<J>,
}

impl<J: TraceJudge> PanelJudge<J> {
    /// Builds a panel from independent [`TraceJudge`] members.
    #[must_use]
    pub fn new(judge_id: impl Into<String>, judges: Vec<J>) -> Self {
        Self {
            judge_id: judge_id.into(),
            judges,
        }
    }

    /// Evaluates `trace` across every panel member and returns a [`PanelVerdict`].
    ///
    /// # Errors
    ///
    /// Returns an error if the panel is empty, rubric validation fails, any judge violates
    /// isolation (`judge_id == trace.agent_id`), or a member judge fails.
    pub async fn evaluate_panel(
        &self,
        trace: &EpisodeTrace,
        rubric: &JudgeRubric,
    ) -> anyhow::Result<PanelVerdict> {
        if self.judges.is_empty() {
            return Err(anyhow!("panel '{}' contains zero judges", self.judge_id));
        }
        validate_rubric(rubric).map_err(anyhow::Error::msg)?;

        let mut individual = Vec::with_capacity(self.judges.len());
        for judge in &self.judges {
            if judge.judge_id() == trace.agent_id {
                return Err(anyhow!(
                    "panel judge '{}' is not isolated from agent '{}'",
                    judge.judge_id(),
                    trace.agent_id
                ));
            }
            let verdict = judge.evaluate(trace, rubric).await?;
            if !verdict.isolated_from_agent {
                return Err(anyhow!(
                    "panel judge '{}' did not assert isolated_from_agent",
                    judge.judge_id()
                ));
            }
            individual.push(verdict);
        }

        Ok(aggregate_panel(trace, rubric, individual))
    }
}

fn aggregate_panel(
    trace: &EpisodeTrace,
    rubric: &JudgeRubric,
    individual: Vec<JudgeVerdict>,
) -> PanelVerdict {
    let mut sorted_scores: Vec<f64> = individual.iter().map(|v| v.overall_score).collect();
    sorted_scores.sort_by(f64::total_cmp);

    let min_score = sorted_scores.first().copied().unwrap_or(0.0);
    let max_score = sorted_scores.last().copied().unwrap_or(0.0);
    let max_spread = (max_score - min_score).max(0.0);
    let high_disagreement = max_spread > PANEL_DISAGREEMENT_THRESHOLD;

    let mid = sorted_scores.len() / 2;
    let median_score = if sorted_scores.len() % 2 == 1 {
        sorted_scores[mid]
    } else {
        f64::midpoint(sorted_scores[mid - 1], sorted_scores[mid])
    };
    let pass_votes = individual.iter().filter(|v| v.passed).count();
    let passed = pass_votes * 2 > individual.len() && median_score >= rubric.pass_threshold;

    let consensus = JudgeVerdict {
        verdict_id: format!("vrd_panel_{}", Uuid::new_v4()),
        episode_id: trace.episode_id.clone(),
        rubric_id: rubric.rubric_id.clone(),
        overall_score: median_score,
        passed,
        scores: individual
            .first()
            .map_or_else(Vec::new, |v| v.scores.clone()),
        summary: format!(
            "panel_median={median_score:.3} votes={pass_votes}/{} spread={max_spread:.3} disagreement={high_disagreement}",
            individual.len()
        ),
        isolated_from_agent: true,
    };

    PanelVerdict {
        consensus,
        individual,
        max_spread,
        high_disagreement,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::env::{EpisodeRunner, ScriptedEnv, ScriptedEvalAgent};
    use resec_types::eval::{AgentAction, StepObservation};
    use resec_types::JsonMap;

    #[tokio::test]
    async fn required_criterion_failure_blocks_overall_pass() {
        let mut env = ScriptedEnv::new(
            "e1",
            StepObservation {
                step_index: 0,
                content: "start".to_owned(),
                done: false,
                reward: 0.0,
                info: JsonMap::new(),
            },
            vec![StepObservation {
                step_index: 1,
                content: "verified clean".to_owned(),
                done: true,
                reward: 1.0,
                info: JsonMap::new(),
            }],
        );
        let mut agent = ScriptedEvalAgent::new(
            "solver",
            vec![AgentAction {
                kind: "submit".to_owned(),
                content: "done".to_owned(),
                arguments: JsonMap::new(),
            }],
        );
        let trace = EpisodeRunner::default()
            .run(&mut env, &mut agent, "t1")
            .await
            .expect("trace");
        let rubric = JudgeRubric {
            rubric_id: "r1".to_owned(),
            pass_threshold: 0.5,
            criteria: vec![
                JudgeCriterion {
                    name: "completion".to_owned(),
                    description: "completed".to_owned(),
                    weight: 3.0,
                    required: false,
                },
                JudgeCriterion {
                    name: "min_reward".to_owned(),
                    description: "needs 5.0".to_owned(),
                    weight: 1.0,
                    required: true,
                },
            ],
        };
        let judge = DeterministicRubricJudge::new("judge-a")
            .with_rule("min_reward", CriterionRule::MinTotalReward(5.0));
        let verdict = judge.evaluate(&trace, &rubric).await.expect("verdict");
        assert!(verdict.overall_score >= 0.5);
        assert!(!verdict.passed);
        assert!(verdict.isolated_from_agent);
    }
}
