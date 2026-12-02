#![forbid(unsafe_code)]

//! Curriculum task proposer, frontier learnability reward, difficulty adaptation, and self-play arena.

use std::future::Future;

use resec_types::eval::{EpisodeTrace, JudgeRubric, SelfPlayRound, SelfPlayTask};

use crate::env::{EpisodeRunner, EvalAgent, EvalEnv, TraceJudge};
use crate::kg::{extract_facts_from_text, ingest_extracted_facts, SharedKgStore};

/// Interface generating curriculum tasks for solver self-play rounds.
pub trait TaskProposer: Send {
    /// Proposes the next [`SelfPlayTask`] at `target_difficulty` given `prior_rounds`.
    fn propose(
        &mut self,
        round: u32,
        target_difficulty: u8,
        prior_rounds: &[SelfPlayRound],
    ) -> impl Future<Output = anyhow::Result<SelfPlayTask>> + Send;
}

/// Configuration controlling curriculum bounds and target solver pass band.
#[derive(Debug, Clone, PartialEq)]
pub struct SelfPlayConfig {
    /// Total number of self-play rounds to run.
    pub rounds: u32,
    /// Starting difficulty tier.
    pub initial_difficulty: u8,
    /// Minimum clamped difficulty tier.
    pub min_difficulty: u8,
    /// Maximum clamped difficulty tier.
    pub max_difficulty: u8,
    /// Lower score bound of the frontier learnability band.
    pub target_solve_low: f64,
    /// Upper score bound of the frontier learnability band.
    pub target_solve_high: f64,
}

impl Default for SelfPlayConfig {
    fn default() -> Self {
        Self {
            rounds: 4,
            initial_difficulty: 3,
            min_difficulty: 1,
            max_difficulty: 10,
            target_solve_low: 0.35,
            target_solve_high: 0.75,
        }
    }
}

/// Computes proposer learnability reward in `[0.0, 1.0]`.
///
/// Peaks at `1.0` inside `[low, high]` and decays linearly toward `0.0` at both `0.0`
/// (unsolvable) and `1.0` (trivial) extremes.
#[must_use]
pub fn proposer_learnability_reward(solver_score: f64, low: f64, high: f64) -> f64 {
    if !solver_score.is_finite() {
        return 0.0;
    }
    let s = solver_score.clamp(0.0, 1.0);
    let lo = low.clamp(0.0, 1.0);
    let hi = high.clamp(lo, 1.0);
    if (lo..=hi).contains(&s) {
        return 1.0;
    }
    if s < lo {
        if lo <= f64::EPSILON {
            return 1.0;
        }
        return (s / lo).clamp(0.0, 1.0);
    }
    let denom = 1.0 - hi;
    if denom <= f64::EPSILON {
        return 1.0;
    }
    ((1.0 - s) / denom).clamp(0.0, 1.0)
}

/// Adjusts difficulty upward above `target_solve_high`, downward below `target_solve_low`, and
/// holds steady inside `[target_solve_low, target_solve_high]`.
#[must_use]
pub fn adapt_difficulty(current: u8, solver_score: f64, config: &SelfPlayConfig) -> u8 {
    let min_d = config.min_difficulty.min(config.max_difficulty);
    let max_d = config.max_difficulty.max(min_d);
    let clamped = current.clamp(min_d, max_d);
    if !solver_score.is_finite() || solver_score < config.target_solve_low {
        return clamped.saturating_sub(1).max(min_d);
    }
    if solver_score > config.target_solve_high {
        return clamped.saturating_add(1).min(max_d);
    }
    clamped
}

/// Deterministic template-backed [`TaskProposer`] scaling acceptance checks with difficulty.
#[derive(Debug, Clone)]
pub struct CurriculumProposer {
    base_seed: u64,
    domains: Vec<String>,
}

impl CurriculumProposer {
    /// Creates a deterministic curriculum proposer seeded with `base_seed` and `domains`.
    #[must_use]
    pub fn new(base_seed: u64, domains: Vec<String>) -> Self {
        let domains = if domains.is_empty() {
            vec![
                "parser".to_owned(),
                "storage".to_owned(),
                "routing".to_owned(),
                "verifier".to_owned(),
            ]
        } else {
            domains
        };
        Self { base_seed, domains }
    }
}

impl TaskProposer for CurriculumProposer {
    fn propose(
        &mut self,
        round: u32,
        target_difficulty: u8,
        prior_rounds: &[SelfPlayRound],
    ) -> impl Future<Output = anyhow::Result<SelfPlayTask>> + Send {
        let idx = usize::try_from(round).unwrap_or(0) % self.domains.len();
        let domain = &self.domains[idx];
        let seed = self
            .base_seed
            .wrapping_add(u64::from(round).saturating_mul(7_919))
            .wrapping_add(u64::from(target_difficulty));
        let check_count = usize::from(target_difficulty.clamp(1, 5));
        let acceptance_checks: Vec<String> = (1..=check_count)
            .map(|c| format!("{domain}-check-{c}-tier-{target_difficulty}"))
            .collect();
        let prior_count = prior_rounds.len();
        let task = SelfPlayTask {
            task_id: format!("sp-r{round}-d{target_difficulty}-{seed:x}"),
            difficulty: target_difficulty,
            prompt: format!(
                "Round {round} ({domain}, difficulty={target_difficulty}, prior={prior_count}): satisfy checks {}",
                acceptance_checks.join(", ")
            ),
            acceptance_checks,
            seed,
            origin_round: round,
        };
        std::future::ready(Ok(task))
    }
}

/// Aggregate metrics and trace outputs returned by [`SelfPlayArena::run_arena`].
#[derive(Debug, Clone, PartialEq)]
pub struct SelfPlaySummary {
    /// Detailed per-round outcomes.
    pub rounds: Vec<SelfPlayRound>,
    /// Recorded episode traces matching `rounds`.
    pub traces: Vec<EpisodeTrace>,
    /// Mean solver overall score across rounds.
    pub avg_solver_score: f64,
    /// Mean proposer frontier learnability reward across rounds.
    pub avg_proposer_reward: f64,
    /// Difficulty computed for the round immediately following the run.
    pub final_difficulty: u8,
    /// Fraction of rounds where the isolated judge verdict passed.
    pub pass_rate: f64,
}

/// Orchestrator driving multi-round `Proposer -> Solver -> Isolated Judge` self-play.
#[derive(Clone, Default)]
pub struct SelfPlayArena {
    config: SelfPlayConfig,
    runner: EpisodeRunner,
    kg_store: Option<SharedKgStore>,
}

impl SelfPlayArena {
    /// Creates an arena with `config` and `runner`.
    #[must_use]
    pub const fn new(config: SelfPlayConfig, runner: EpisodeRunner) -> Self {
        Self {
            config,
            runner,
            kg_store: None,
        }
    }

    /// Attaches a shared [`resec_store::kg::KnowledgeGraphStore`] to persist round outcome facts.
    #[must_use]
    pub fn with_kg_store(mut self, store: SharedKgStore) -> Self {
        self.kg_store = Some(store);
        self
    }

    /// Executes `config.rounds` self-play iterations and returns a [`SelfPlaySummary`].
    ///
    /// # Errors
    ///
    /// Returns an error if proposing a task, running an episode, judging a trace, or ingesting
    /// facts into the optional knowledge graph fails.
    pub async fn run_arena<P, E, FEnv, A, J, FRub>(
        &self,
        proposer: &mut P,
        mut env_factory: FEnv,
        solver: &mut A,
        judge: &J,
        mut rubric_factory: FRub,
    ) -> anyhow::Result<SelfPlaySummary>
    where
        P: TaskProposer,
        E: EvalEnv,
        FEnv: FnMut(&SelfPlayTask) -> E,
        A: EvalAgent,
        J: TraceJudge,
        FRub: FnMut(&SelfPlayTask) -> JudgeRubric,
    {
        let total_rounds = usize::try_from(self.config.rounds).unwrap_or(0);
        let mut rounds = Vec::with_capacity(total_rounds);
        let mut traces = Vec::with_capacity(total_rounds);
        let min_d = self.config.min_difficulty.min(self.config.max_difficulty);
        let max_d = self.config.max_difficulty.max(min_d);
        let mut difficulty = self.config.initial_difficulty.clamp(min_d, max_d);

        for round_idx in 0..self.config.rounds {
            let task = proposer.propose(round_idx, difficulty, &rounds).await?;
            let mut env = env_factory(&task);
            let trace = self.runner.run(&mut env, solver, &task.task_id).await?;
            let rubric = rubric_factory(&task);
            let verdict = judge.evaluate(&trace, &rubric).await?;

            let solver_score = verdict.overall_score.clamp(0.0, 1.0);
            let proposer_reward = proposer_learnability_reward(
                solver_score,
                self.config.target_solve_low,
                self.config.target_solve_high,
            );
            difficulty = adapt_difficulty(difficulty, solver_score, &self.config);
            self.record_kg_outcome(round_idx, &task, verdict.passed)?;

            traces.push(trace.clone());
            rounds.push(SelfPlayRound {
                round: round_idx,
                task,
                episode_id: trace.episode_id,
                verdict,
                solver_score,
                proposer_reward,
                next_difficulty: difficulty,
            });
        }

        Ok(summarize_arena(rounds, traces, difficulty))
    }

    fn record_kg_outcome(
        &self,
        round_idx: u32,
        task: &SelfPlayTask,
        passed: bool,
    ) -> anyhow::Result<()> {
        let Some(store) = &self.kg_store else {
            return Ok(());
        };
        let state = if passed { "passed" } else { "failed" };
        let text = format!(
            "FACT: selfplay-round-{round_idx} status {state}\nFACT: {} targets tier-{}",
            task.task_id, task.difficulty
        );
        let facts = extract_facts_from_text(&text, None);
        let mut guard = store
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        ingest_extracted_facts(&mut guard, &facts)?;
        Ok(())
    }
}

fn summarize_arena(
    rounds: Vec<SelfPlayRound>,
    traces: Vec<EpisodeTrace>,
    final_difficulty: u8,
) -> SelfPlaySummary {
    let count = f64::from(u32::try_from(rounds.len()).unwrap_or(u32::MAX));
    let (avg_solver_score, avg_proposer_reward, pass_rate) = if count > 0.0 {
        let sum_solver: f64 = rounds.iter().map(|r| r.solver_score).sum();
        let sum_proposer: f64 = rounds.iter().map(|r| r.proposer_reward).sum();
        let passed = f64::from(
            u32::try_from(rounds.iter().filter(|r| r.verdict.passed).count()).unwrap_or(0),
        );
        (sum_solver / count, sum_proposer / count, passed / count)
    } else {
        (0.0, 0.0, 0.0)
    };
    SelfPlaySummary {
        rounds,
        traces,
        avg_solver_score,
        avg_proposer_reward,
        final_difficulty,
        pass_rate,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frontier_reward_peaks_in_band_and_decays_outside() {
        assert!((proposer_learnability_reward(0.55, 0.35, 0.75) - 1.0).abs() < f64::EPSILON);
        assert!(proposer_learnability_reward(1.0, 0.35, 0.75).abs() < f64::EPSILON);
        assert!(proposer_learnability_reward(0.0, 0.35, 0.75).abs() < f64::EPSILON);
        let mid_low = proposer_learnability_reward(0.175, 0.35, 0.75);
        assert!((mid_low - 0.5).abs() < 1e-6);
    }
}
