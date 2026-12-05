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

struct ParityAccumulation {
    deltas: Vec<TaskParityDelta>,
    improved_count: usize,
    regressed_count: usize,
    unchanged_count: usize,
    baseline_sum: f64,
    candidate_sum: f64,
    baseline_passed: usize,
    candidate_passed: usize,
}

/// Compare matched `baseline_scores` and `candidate_scores` deterministically across
/// identical task IDs and evaluate `policy` to emit a [`ParityDiffReport`].
///
/// # Errors
///
/// Returns an error if IDs are blank, inputs are empty, score sets contain duplicates
/// or mismatched task IDs/splits, or non-finite scores or thresholds are encountered.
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
        policy.score_epsilon >= 0.0
            && policy.score_epsilon.is_finite()
            && policy.min_mean_delta.is_finite()
            && policy.min_candidate_pass_rate.is_finite(),
        "parity policy thresholds must be finite"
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

    let acc = accumulate_parity_deltas(&baseline_map, &candidate_map, policy.score_epsilon)?;
    let total = acc.deltas.len();
    let total_f = total as f64;
    let baseline_mean_score = acc.baseline_sum / total_f;
    let candidate_mean_score = acc.candidate_sum / total_f;
    let mean_delta = candidate_mean_score - baseline_mean_score;
    let baseline_pass_rate = acc.baseline_passed as f64 / total_f;
    let candidate_pass_rate = acc.candidate_passed as f64 / total_f;

    let gate_passed = acc.regressed_count <= policy.max_regressions
        && (mean_delta + policy.score_epsilon) >= policy.min_mean_delta
        && (candidate_pass_rate + policy.score_epsilon) >= policy.min_candidate_pass_rate;

    Ok(ParityDiffReport {
        baseline_id: baseline_id.to_owned(),
        candidate_id: candidate_id.to_owned(),
        total_tasks: total,
        improved_count: acc.improved_count,
        regressed_count: acc.regressed_count,
        unchanged_count: acc.unchanged_count,
        baseline_mean_score,
        candidate_mean_score,
        mean_delta,
        baseline_pass_rate,
        candidate_pass_rate,
        gate_passed,
        deltas: acc.deltas,
    })
}

fn accumulate_parity_deltas(
    baseline_map: &BTreeMap<String, &TaskEvalScore>,
    candidate_map: &BTreeMap<String, &TaskEvalScore>,
    score_epsilon: f64,
) -> anyhow::Result<ParityAccumulation> {
    let mut acc = ParityAccumulation {
        deltas: Vec::with_capacity(baseline_map.len()),
        improved_count: 0,
        regressed_count: 0,
        unchanged_count: 0,
        baseline_sum: 0.0,
        candidate_sum: 0.0,
        baseline_passed: 0,
        candidate_passed: 0,
    };
    for (task_id, base) in baseline_map {
        let Some(cand) = candidate_map.get(task_id) else {
            bail!("candidate suite missing task_id `{task_id}`");
        };
        if base.split != cand.split {
            bail!(
                "split mismatch for task `{task_id}` ({:?} vs {:?})",
                base.split,
                cand.split
            );
        }
        let delta = cand.score - base.score;
        let classification = classify_delta(delta, score_epsilon);
        match classification {
            DeltaClassification::Improved => acc.improved_count += 1,
            DeltaClassification::Regressed => acc.regressed_count += 1,
            DeltaClassification::Unchanged => acc.unchanged_count += 1,
        }
        acc.baseline_sum += base.score;
        acc.candidate_sum += cand.score;
        if base.passed {
            acc.baseline_passed += 1;
        }
        if cand.passed {
            acc.candidate_passed += 1;
        }
        acc.deltas.push(TaskParityDelta {
            task_id: task_id.clone(),
            split: cand.split,
            baseline_score: base.score,
            candidate_score: cand.score,
            delta,
            classification,
        });
    }
    Ok(acc)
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
