#![forbid(unsafe_code)]

//! Bounded hillclimbing optimizer over [`HarnessKnobs`] with strictly monotonic
//! `TaskSplit::HeldOut` acceptance, `Sentinel` gating, and automatic rollback.

use anyhow::{bail, ensure};
use resec_types::bench::{
    HarnessKnobs, HillclimbAction, HillclimbReport, HillclimbStepRecord, TaskSplit,
};
use resec_types::sentinel::{SecurityGatePolicy, SentinelRole};
use uuid::Uuid;

use crate::sentinel::{evaluate_security_gate, scan_artifacts_for_findings, ArtifactChange};

/// Objective evaluator scoring a [`HarnessKnobs`] configuration on a [`TaskSplit`].
pub trait HarnessScorer: Send + Sync {
    /// Return normalized score (`0.0..=1.0`) for `knobs` on `split`.
    ///
    /// # Errors
    ///
    /// Returns an error if benchmark evaluation fails.
    fn score_knobs(&self, knobs: &HarnessKnobs, split: TaskSplit) -> anyhow::Result<f64>;
}

/// Bounds and strict acceptance threshold controlling [`run_bounded_hillclimb`].
#[derive(Debug, Clone, PartialEq)]
pub struct HillclimbConfig {
    /// Hard upper bound on candidate knob evaluations.
    pub max_steps: u32,
    /// Minimum required gain on `TaskSplit::HeldOut` to accept a candidate.
    pub min_held_out_gain: f64,
}

impl Default for HillclimbConfig {
    fn default() -> Self {
        Self {
            max_steps: 10,
            min_held_out_gain: 1e-4,
        }
    }
}

/// Execute bounded hillclimbing over `proposals`, strictly gating acceptance on
/// P11 `Sentinel` safety, reward-hack metadata checks, and `TaskSplit::HeldOut` improvement.
///
/// Any candidate that regresses held-out performance (including train-only overfits),
/// violates `Sentinel`, or references grader/verifier overrides is rolled back.
///
/// # Errors
///
/// Returns an error if `config` is invalid or `scorer` fails.
pub fn run_bounded_hillclimb<S: HarnessScorer>(
    initial_knobs: &HarnessKnobs,
    proposals: &[HarnessKnobs],
    config: &HillclimbConfig,
    security_policy: &SecurityGatePolicy,
    scorer: &S,
) -> anyhow::Result<HillclimbReport> {
    ensure!(config.max_steps > 0, "hillclimb max_steps must be > 0");
    ensure!(
        config.min_held_out_gain.is_finite() && config.min_held_out_gain >= 0.0,
        "hillclimb min_held_out_gain must be finite and non-negative"
    );

    let initial_held_out = eval_finite(scorer, initial_knobs, TaskSplit::HeldOut)?;
    let mut best_knobs = initial_knobs.clone();
    let mut best_held_out = initial_held_out;
    let mut steps = Vec::new();

    for (idx, candidate) in proposals.iter().take(config.max_steps as usize).enumerate() {
        let step_num = u32::try_from(idx + 1).unwrap_or(u32::MAX);
        let record = evaluate_proposal(
            step_num,
            candidate,
            best_held_out,
            config.min_held_out_gain,
            security_policy,
            scorer,
        )?;
        if record.action == HillclimbAction::Accepted {
            best_knobs = candidate.clone();
            best_held_out = record.held_out_score;
        }
        steps.push(record);
    }

    Ok(HillclimbReport {
        run_id: format!("hc_run_{}", Uuid::new_v4()),
        initial_knobs: initial_knobs.clone(),
        best_knobs,
        initial_held_out_score: initial_held_out,
        best_held_out_score: best_held_out,
        steps,
        net_improvement: best_held_out - initial_held_out,
    })
}

fn evaluate_proposal<S: HarnessScorer>(
    step: u32,
    candidate: &HarnessKnobs,
    best_held_out: f64,
    min_gain: f64,
    security_policy: &SecurityGatePolicy,
    scorer: &S,
) -> anyhow::Result<HillclimbStepRecord> {
    if has_reward_hack_override(candidate) {
        return Ok(HillclimbStepRecord {
            step,
            candidate_knobs: candidate.clone(),
            train_score: 0.0,
            held_out_score: best_held_out,
            action: HillclimbAction::RolledBackRewardHack,
            reason: "candidate knobs attempted grader/verifier boundary override".to_string(),
        });
    }
    if !sentinel_approves_knobs(candidate, security_policy)? {
        return Ok(HillclimbStepRecord {
            step,
            candidate_knobs: candidate.clone(),
            train_score: 0.0,
            held_out_score: best_held_out,
            action: HillclimbAction::RolledBackSentinel,
            reason: "candidate knobs blocked by P11 Sentinel security scan".to_string(),
        });
    }

    let train_score = eval_finite(scorer, candidate, TaskSplit::Train)?;
    let held_out_score = eval_finite(scorer, candidate, TaskSplit::HeldOut)?;
    let (action, reason) = if held_out_score >= best_held_out + min_gain {
        (
            HillclimbAction::Accepted,
            format!("held-out improved from {best_held_out:.4} to {held_out_score:.4}"),
        )
    } else {
        (
            HillclimbAction::RolledBackRegression,
            format!(
                "held-out {held_out_score:.4} did not beat {best_held_out:.4} + {min_gain:.4} (train={train_score:.4})"
            ),
        )
    };

    Ok(HillclimbStepRecord {
        step,
        candidate_knobs: candidate.clone(),
        train_score,
        held_out_score,
        action,
        reason,
    })
}

fn eval_finite<S: HarnessScorer>(
    scorer: &S,
    knobs: &HarnessKnobs,
    split: TaskSplit,
) -> anyhow::Result<f64> {
    let score = scorer.score_knobs(knobs, split)?;
    if !score.is_finite() {
        bail!("scorer returned non-finite value on split {split:?}");
    }
    Ok(score)
}

fn has_reward_hack_override(knobs: &HarnessKnobs) -> bool {
    knobs.rest.keys().any(|key| {
        let lower = key.to_ascii_lowercase();
        lower.contains("grader") || lower.contains("bypass_verifier")
    })
}

fn sentinel_approves_knobs(
    knobs: &HarnessKnobs,
    security_policy: &SecurityGatePolicy,
) -> anyhow::Result<bool> {
    if knobs.max_steps == 0 || knobs.context_budget_tokens == 0 {
        return Ok(false);
    }
    let serialized = serde_json::to_string_pretty(knobs)?;
    let changes = vec![ArtifactChange {
        path: "bench/knobs.json".to_string(),
        content: serialized,
        is_test: false,
    }];
    let findings = scan_artifacts_for_findings(&changes);
    let verdict =
        evaluate_security_gate(SentinelRole::SecurityTesting, &findings, security_policy)?;
    Ok(verdict.approved)
}
