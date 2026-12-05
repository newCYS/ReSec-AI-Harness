#![forbid(unsafe_code)]

use resec_core::bench::{compute_parity_diff, ParityGatePolicy};
use resec_types::bench::{DeltaClassification, TaskEvalScore, TaskSplit};

#[derive(Clone, Copy)]
enum TaskOutcome {
    Passed,
    Failed,
}

fn score(task_id: &str, value: f64, outcome: TaskOutcome) -> TaskEvalScore {
    TaskEvalScore {
        task_id: task_id.to_owned(),
        split: TaskSplit::HeldOut,
        score: value,
        passed: matches!(outcome, TaskOutcome::Passed),
        latency_ms: 120,
        cost_microusd: 500,
    }
}

#[test]
fn passes_parity_gate_when_candidate_improves_without_regressions() {
    let baseline = vec![
        score("t1", 0.5, TaskOutcome::Failed),
        score("t2", 1.0, TaskOutcome::Passed),
        score("t3", 0.25, TaskOutcome::Failed),
    ];
    let candidate = vec![
        score("t3", 1.0, TaskOutcome::Passed),
        score("t1", 1.0, TaskOutcome::Passed),
        score("t2", 1.0, TaskOutcome::Passed),
    ];

    let report = compute_parity_diff(
        "base-v1",
        "cand-v2",
        &baseline,
        &candidate,
        &ParityGatePolicy::default(),
    )
    .expect("parity diff");

    assert!(report.gate_passed);
    assert_eq!(report.total_tasks, 3);
    assert_eq!(report.improved_count, 2);
    assert_eq!(report.regressed_count, 0);
    assert_eq!(report.unchanged_count, 1);
    assert!(report.mean_delta > 0.4);
    assert!((report.candidate_pass_rate - 1.0).abs() < 1e-9);
    assert_eq!(
        report.deltas[0].classification,
        DeltaClassification::Improved
    );
    assert_eq!(
        report.deltas[1].classification,
        DeltaClassification::Unchanged
    );
}

#[test]
fn blocks_parity_gate_on_regression_and_rejects_mismatched_tasks() {
    let baseline = vec![
        score("t1", 1.0, TaskOutcome::Passed),
        score("t2", 0.5, TaskOutcome::Failed),
    ];
    let regressed_cand = vec![
        score("t1", 0.5, TaskOutcome::Failed),
        score("t2", 1.0, TaskOutcome::Passed),
    ];

    let report = compute_parity_diff(
        "base-v1",
        "cand-reg",
        &baseline,
        &regressed_cand,
        &ParityGatePolicy::default(),
    )
    .expect("regressed diff");
    assert!(!report.gate_passed);
    assert_eq!(report.regressed_count, 1);

    let mismatched = vec![
        score("t1", 1.0, TaskOutcome::Passed),
        score("t_other", 1.0, TaskOutcome::Passed),
    ];
    assert!(compute_parity_diff(
        "base-v1",
        "cand-mismatch",
        &baseline,
        &mismatched,
        &ParityGatePolicy::default()
    )
    .is_err());
}
