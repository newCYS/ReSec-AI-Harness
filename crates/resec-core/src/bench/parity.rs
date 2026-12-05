#![forbid(unsafe_code)]

//! Deterministic baseline-vs-candidate benchmark parity comparison and regression gating.

use std::collections::BTreeMap;

use anyhow::{bail, ensure};
use resec_types::bench::{DeltaClassification, ParityDiffReport, TaskEvalScore, TaskParityDelta};

/// Acceptance thresholds enforced by [`compute_parity_diff`].
#[derive(Debug, Clone, PartialEq)]
pub struct ParityGatePolicy {
    /// Maximum tolerated regressed tasks (`delta < -score_epsilon`).
    pub max_regressions: usize,
    /// Minimum required mean score delta (`candidate_mean_score - baseline_mean_score`).
    pub min_mean_delta: f64,
    /// Minimum required candidate pass rate (`0.0..=1.0`).
    pub min_candidate_pass_rate: f64,
    /// Numerical tolerance used when classifying score changes.
    pub score_epsilon: f64,
}

impl Default for ParityGatePolicy {
    fn default() -> Self {
        Self {
            max_regressions: 0,
            min_mean_delta: 0.0,
            min_candidate_pass_rate: 0.5,
            score_epsilon: 1e-6,
        }
    }
}

/// Compare matched `baseline_scores` and `candidate_scores` deterministically across
/// identical task IDs and evaluate `policy` to emit a [`ParityDiffReport`].
///
/// # Errors
///
/// Returns an error if IDs are blank, inputs are empty, score sets contain duplicates
/// or mismatched task IDs, or non-finite scores are encountered.
pub fn compute_parity_diff(
    baseline_id: &str,
    candidate_id: &str,
    baseline_scores: &[TaskEvalScore],
    candidate_scores: &[TaskEvalScore],
    policy: &ParityGatePolicy,
) -> anyhow::Result<ParityDiffReport> {
    ensure!(
        !baseline_id.trim().is_empty() && !candidate_id.trim().is_empty(),
        "baseline_id and candidate_id must be non-empty"
    );
    ensure!(
        !baseline_scores.is_empty() && !candidate_scores.is_empty(),
        "parity diff requires at least one evaluated task"
    );
    ensure!(
        policy.score_epsilon >= 0.0 && policy.score_epsilon.is_finite(),
        "score_epsilon must be finite and non-negative"
    );

    let baseline_map = index_scores("baseline", baseline_scores)?;
    let candidate_map = index_scores("candidate", candidate_scores)?;
    if baseline_map.len() != candidate_map.len() {
        bail!(
            "task count mismatch between baseline ({}) and candidate ({})",
            baseline_map.len(),
            candidate_map.len()
        );
    }

    let mut deltas = Vec::with_capacity(baseline_map.len());
    let mut improved_count = 0usize;
    let mut regressed_count = 0usize;
    let mut unchanged_count = 0usize;
    let mut baseline_sum = 0.0f64;
    let mut candidate_sum = 0.0f64;
    let mut baseline_passed = 0usize;
    let mut candidate_passed = 0usize;

    for (task_id, base) in &baseline_map {
        let Some(cand) = candidate_map.get(task_id) else {
            bail!("candidate suite missing task_id `{task_id}`");
        };
        let delta = cand.score - base.score;
        let classification = classify_delta(delta, policy.score_epsilon);
        match classification {
            DeltaClassification::Improved => improved_count += 1,
            DeltaClassification::Regressed => regressed_count += 1,
            DeltaClassification::Unchanged => unchanged_count += 1,
        }
        baseline_sum += base.score;
        candidate_sum += cand.score;
        if base.passed {
            baseline_passed += 1;
        }
        if cand.passed {
            candidate_passed += 1;
        }
        deltas.push(TaskParityDelta {
            task_id: task_id.clone(),
            split: cand.split,
            baseline_score: base.score,
            candidate_score: cand.score,
            delta,
            classification,
        });
    }

    let total = deltas.len();
    let total_f = total as f64;
    let baseline_mean_score = baseline_sum / total_f;
    let candidate_mean_score = candidate_sum / total_f;
    let mean_delta = candidate_mean_score - baseline_mean_score;
    let baseline_pass_rate = baseline_passed as f64 / total_f;
    let candidate_pass_rate = candidate_passed as f64 / total_f;

    let gate_passed = regressed_count <= policy.max_regressions
        && (mean_delta + policy.score_epsilon) >= policy.min_mean_delta
        && (candidate_pass_rate + policy.score_epsilon) >= policy.min_candidate_pass_rate;

    Ok(ParityDiffReport {
        baseline_id: baseline_id.to_owned(),
        candidate_id: candidate_id.to_owned(),
        total_tasks: total,
        improved_count,
        regressed_count,
        unchanged_count,
        baseline_mean_score,
        candidate_mean_score,
        mean_delta,
        baseline_pass_rate,
        candidate_pass_rate,
        gate_passed,
        deltas,
    })
}

fn index_scores<'a>(
    label: &str,
    scores: &'a [TaskEvalScore],
) -> anyhow::Result<BTreeMap<String, &'a TaskEvalScore>> {
    let mut map = BTreeMap::new();
    for entry in scores {
        ensure!(
            entry.score.is_finite(),
            "{label} score for `{}` must be finite",
            entry.task_id
        );
        if map.insert(entry.task_id.clone(), entry).is_some() {
            bail!(
                "{label} suite contains duplicate task_id `{}`",
                entry.task_id
            );
        }
    }
    Ok(map)
}

fn classify_delta(delta: f64, epsilon: f64) -> DeltaClassification {
    if delta > epsilon {
        DeltaClassification::Improved
    } else if delta < -epsilon {
        DeltaClassification::Regressed
    } else {
        DeltaClassification::Unchanged
    }
}
