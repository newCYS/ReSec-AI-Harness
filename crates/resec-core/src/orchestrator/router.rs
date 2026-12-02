#![forbid(unsafe_code)]

//! Deterministic routing logic selecting execution strategy and model tier.

use resec_types::cognitive::{CognitiveStrategy, ModelTierHint, OrchestratorDecision, TaskPlan};

use crate::modes::ExecutionMode;
use crate::orchestrator::planner::ready_steps;

/// Corpus token threshold at or above which RLM exploration is recommended.
pub const RLM_TOKEN_THRESHOLD: usize = 32_768;

/// Corpus token threshold at or above which a long-context tier is recommended.
pub const LONG_CONTEXT_TIER_THRESHOLD: usize = 64_000;

/// Consecutive failure count at or above which `/refine` is recommended.
pub const REFINE_FAILURE_THRESHOLD: u32 = 2;

/// Input signals evaluated by [`route_task`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoutingSignals {
    /// Estimated token size of the target corpus or context payload.
    pub estimated_corpus_tokens: usize,
    /// Number of relevant workspace files in scope.
    pub file_count: usize,
    /// Optional explicit user/session execution mode preference.
    pub requested_mode: Option<ExecutionMode>,
    /// Whether the task involves multi-step dependencies across subgoals.
    pub has_multi_step_dependencies: bool,
    /// Number of consecutive failed verification attempts.
    pub consecutive_failures: u32,
    /// Whether independent sub-tasks should execute concurrently via children.
    pub require_parallel_delegation: bool,
}

/// Computes a deterministic [`OrchestratorDecision`] from `signals` and an optional `plan`.
#[must_use]
pub fn route_task(signals: &RoutingSignals, plan: Option<&TaskPlan>) -> OrchestratorDecision {
    let suggest_refine = signals.consecutive_failures >= REFINE_FAILURE_THRESHOLD;
    let active_step_id = select_active_step_id(plan);
    let has_plan_work = plan.is_some_and(|p| p.steps.len() > 1);

    let strategy = select_strategy(signals, has_plan_work);
    let rlm_recommended = strategy == CognitiveStrategy::Rlm
        || signals.estimated_corpus_tokens >= RLM_TOKEN_THRESHOLD;
    let tier = select_tier(signals, strategy, suggest_refine);

    let rationale = format!(
        "strategy={strategy:?}, tier={tier:?}, corpus_tokens={}, files={}, failures={}, suggest_refine={suggest_refine}",
        signals.estimated_corpus_tokens,
        signals.file_count,
        signals.consecutive_failures,
    );

    OrchestratorDecision {
        strategy,
        tier,
        rlm_recommended,
        suggest_refine,
        active_step_id,
        rationale,
    }
}

fn select_strategy(signals: &RoutingSignals, has_plan_work: bool) -> CognitiveStrategy {
    if signals.requested_mode == Some(ExecutionMode::Rlm)
        || signals.estimated_corpus_tokens >= RLM_TOKEN_THRESHOLD
    {
        return CognitiveStrategy::Rlm;
    }
    if signals.require_parallel_delegation {
        return CognitiveStrategy::Delegated;
    }
    if signals.has_multi_step_dependencies || has_plan_work {
        return CognitiveStrategy::Planned;
    }
    CognitiveStrategy::Direct
}

fn select_tier(
    signals: &RoutingSignals,
    strategy: CognitiveStrategy,
    suggest_refine: bool,
) -> ModelTierHint {
    if signals.estimated_corpus_tokens >= LONG_CONTEXT_TIER_THRESHOLD {
        return ModelTierHint::LongContext;
    }
    if suggest_refine
        || matches!(
            strategy,
            CognitiveStrategy::Planned | CognitiveStrategy::Rlm
        )
    {
        return ModelTierHint::Reasoning;
    }
    if strategy == CognitiveStrategy::Delegated {
        return ModelTierHint::Balanced;
    }
    if signals.estimated_corpus_tokens <= 2_048 && signals.file_count <= 2 {
        return ModelTierHint::Fast;
    }
    ModelTierHint::Balanced
}

fn select_active_step_id(plan: Option<&TaskPlan>) -> Option<String> {
    let plan = plan?;
    if let Some(in_progress) = plan
        .steps
        .iter()
        .find(|step| step.status == resec_types::cognitive::PlanStepStatus::InProgress)
    {
        return Some(in_progress.id.clone());
    }
    ready_steps(plan).first().map(|step| step.id.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn large_corpus_routes_to_rlm_and_long_context() {
        let decision = route_task(
            &RoutingSignals {
                estimated_corpus_tokens: 120_000,
                file_count: 18,
                ..RoutingSignals::default()
            },
            None,
        );
        assert_eq!(decision.strategy, CognitiveStrategy::Rlm);
        assert_eq!(decision.tier, ModelTierHint::LongContext);
        assert!(decision.rlm_recommended);
        assert!(!decision.suggest_refine);
    }

    #[test]
    fn small_single_file_routes_to_direct_fast() {
        let decision = route_task(
            &RoutingSignals {
                estimated_corpus_tokens: 800,
                file_count: 1,
                ..RoutingSignals::default()
            },
            None,
        );
        assert_eq!(decision.strategy, CognitiveStrategy::Direct);
        assert_eq!(decision.tier, ModelTierHint::Fast);
    }

    #[test]
    fn repeated_failures_set_suggest_refine() {
        let decision = route_task(
            &RoutingSignals {
                estimated_corpus_tokens: 1_500,
                consecutive_failures: 2,
                ..RoutingSignals::default()
            },
            None,
        );
        assert!(decision.suggest_refine);
        assert_eq!(decision.tier, ModelTierHint::Reasoning);
    }
}
