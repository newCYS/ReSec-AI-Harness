#![forbid(unsafe_code)]

//! DAG task plan validation, topological scheduling, failure blocking, and replanning.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;

use resec_types::cognitive::{PlanStep, PlanStepStatus, TaskPlan};

/// Validation or mutation error emitted by plan operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PlanValidationError {
    /// Plan identifier is empty or whitespace-only.
    EmptyPlanId,
    /// Plan contains zero steps.
    EmptyPlanSteps,
    /// Duplicate step identifier encountered.
    DuplicateStepId(String),
    /// A step declares itself as a dependency.
    SelfDependency(String),
    /// A step depends on an unknown step identifier.
    UnknownDependency {
        /// Step declaring the dependency.
        step_id: String,
        /// Missing dependency step ID.
        missing_dep: String,
    },
    /// Dependency graph contains a cycle across the listed step IDs.
    CycleDetected(Vec<String>),
    /// Referenced step ID does not exist in the plan.
    StepNotFound(String),
}

impl fmt::Display for PlanValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyPlanId => f.write_str("task plan id must not be empty"),
            Self::EmptyPlanSteps => f.write_str("task plan must contain at least one step"),
            Self::DuplicateStepId(id) => write!(f, "duplicate plan step id '{id}'"),
            Self::SelfDependency(id) => write!(f, "step '{id}' cannot depend on itself"),
            Self::UnknownDependency {
                step_id,
                missing_dep,
            } => write!(
                f,
                "step '{step_id}' depends on unknown step '{missing_dep}'"
            ),
            Self::CycleDetected(nodes) => {
                write!(f, "cycle detected in plan steps: {}", nodes.join(", "))
            }
            Self::StepNotFound(id) => write!(f, "plan step '{id}' not found"),
        }
    }
}

impl std::error::Error for PlanValidationError {}

/// Validates `plan` as a DAG and returns a deterministic topological ordering of step IDs.
///
/// # Errors
///
/// Returns [`PlanValidationError`] if IDs are empty/duplicated, dependencies are missing or
/// self-referential, or the dependency graph contains a cycle.
pub fn validate_plan(plan: &TaskPlan) -> Result<Vec<String>, PlanValidationError> {
    if plan.plan_id.trim().is_empty() {
        return Err(PlanValidationError::EmptyPlanId);
    }
    if plan.steps.is_empty() {
        return Err(PlanValidationError::EmptyPlanSteps);
    }

    let mut step_index: HashMap<&str, usize> = HashMap::with_capacity(plan.steps.len());
    for (idx, step) in plan.steps.iter().enumerate() {
        if step_index.insert(step.id.as_str(), idx).is_some() {
            return Err(PlanValidationError::DuplicateStepId(step.id.clone()));
        }
    }

    let mut indegree = vec![0_usize; plan.steps.len()];
    let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); plan.steps.len()];
    for (idx, step) in plan.steps.iter().enumerate() {
        let mut seen_deps = HashSet::new();
        for dep in &step.depends_on {
            if dep == &step.id {
                return Err(PlanValidationError::SelfDependency(step.id.clone()));
            }
            let Some(&dep_idx) = step_index.get(dep.as_str()) else {
                return Err(PlanValidationError::UnknownDependency {
                    step_id: step.id.clone(),
                    missing_dep: dep.clone(),
                });
            };
            if seen_deps.insert(dep_idx) {
                indegree[idx] += 1;
                dependents[dep_idx].push(idx);
            }
        }
    }

    run_kahn_sort(plan, &mut indegree, &dependents)
}

fn run_kahn_sort(
    plan: &TaskPlan,
    indegree: &mut [usize],
    dependents: &[Vec<usize>],
) -> Result<Vec<String>, PlanValidationError> {
    let mut queue = VecDeque::new();
    for (idx, &deg) in indegree.iter().enumerate() {
        if deg == 0 {
            queue.push_back(idx);
        }
    }

    let mut order = Vec::with_capacity(plan.steps.len());
    while let Some(idx) = queue.pop_front() {
        order.push(plan.steps[idx].id.clone());
        for &child in &dependents[idx] {
            indegree[child] -= 1;
            if indegree[child] == 0 {
                queue.push_back(child);
            }
        }
    }

    if order.len() != plan.steps.len() {
        let cyclic: Vec<String> = plan
            .steps
            .iter()
            .enumerate()
            .filter(|(idx, _)| indegree[*idx] > 0)
            .map(|(_, step)| step.id.clone())
            .collect();
        return Err(PlanValidationError::CycleDetected(cyclic));
    }

    Ok(order)
}

/// Returns all `Pending` steps whose prerequisites are all `Completed` or `Skipped`.
#[must_use]
pub fn ready_steps(plan: &TaskPlan) -> Vec<&PlanStep> {
    let statuses: HashMap<&str, PlanStepStatus> = plan
        .steps
        .iter()
        .map(|s| (s.id.as_str(), s.status))
        .collect();

    plan.steps
        .iter()
        .filter(|step| {
            step.status == PlanStepStatus::Pending
                && step.depends_on.iter().all(|dep| {
                    matches!(
                        statuses.get(dep.as_str()),
                        Some(PlanStepStatus::Completed | PlanStepStatus::Skipped)
                    )
                })
        })
        .collect()
}

/// Marks `step_id` as [`PlanStepStatus::InProgress`], increments its attempt count and `revision`.
///
/// # Errors
///
/// Returns [`PlanValidationError::StepNotFound`] if `step_id` is absent.
pub fn mark_step_in_progress(
    plan: &mut TaskPlan,
    step_id: &str,
) -> Result<(), PlanValidationError> {
    let step = find_step_mut(plan, step_id)?;
    step.status = PlanStepStatus::InProgress;
    step.attempt = step.attempt.saturating_add(1);
    plan.revision = plan.revision.saturating_add(1);
    Ok(())
}

/// Marks `step_id` as [`PlanStepStatus::Completed`] and records an optional verification note.
///
/// # Errors
///
/// Returns [`PlanValidationError::StepNotFound`] if `step_id` is absent.
pub fn complete_step(
    plan: &mut TaskPlan,
    step_id: &str,
    note: Option<&str>,
) -> Result<(), PlanValidationError> {
    let step = find_step_mut(plan, step_id)?;
    step.status = PlanStepStatus::Completed;
    step.verification_note = note.map(str::to_owned);
    plan.revision = plan.revision.saturating_add(1);
    Ok(())
}

/// Marks `step_id` as [`PlanStepStatus::Failed`] and propagates [`PlanStepStatus::Blocked`] to
/// pending downstream dependents.
///
/// # Errors
///
/// Returns [`PlanValidationError::StepNotFound`] if `step_id` is absent.
pub fn fail_step(
    plan: &mut TaskPlan,
    step_id: &str,
    diagnostic: &str,
) -> Result<(), PlanValidationError> {
    let step = find_step_mut(plan, step_id)?;
    step.status = PlanStepStatus::Failed;
    step.verification_note = Some(diagnostic.to_owned());
    propagate_blocked_dependents(plan);
    plan.revision = plan.revision.saturating_add(1);
    Ok(())
}

/// Replans a failed or blocked step back to [`PlanStepStatus::Pending`] and unblocks recovered
/// downstream steps.
///
/// # Errors
///
/// Returns [`PlanValidationError::StepNotFound`] if `step_id` is absent.
pub fn replan_step(
    plan: &mut TaskPlan,
    step_id: &str,
    new_title: &str,
    new_description: &str,
    recovery_note: &str,
) -> Result<(), PlanValidationError> {
    let step = find_step_mut(plan, step_id)?;
    if !new_title.trim().is_empty() {
        new_title.clone_into(&mut step.title);
    }
    if !new_description.trim().is_empty() {
        new_description.clone_into(&mut step.description);
    }
    step.status = PlanStepStatus::Pending;
    step.verification_note = Some(recovery_note.to_owned());
    unblock_recovered_dependents(plan);
    plan.revision = plan.revision.saturating_add(1);
    Ok(())
}

fn find_step_mut<'a>(
    plan: &'a mut TaskPlan,
    step_id: &str,
) -> Result<&'a mut PlanStep, PlanValidationError> {
    plan.steps
        .iter_mut()
        .find(|step| step.id == step_id)
        .ok_or_else(|| PlanValidationError::StepNotFound(step_id.to_owned()))
}

fn propagate_blocked_dependents(plan: &mut TaskPlan) {
    loop {
        let bad_ids: HashSet<String> = plan
            .steps
            .iter()
            .filter(|s| matches!(s.status, PlanStepStatus::Failed | PlanStepStatus::Blocked))
            .map(|s| s.id.clone())
            .collect();
        let mut changed = false;
        for step in &mut plan.steps {
            if step.status == PlanStepStatus::Pending
                && step.depends_on.iter().any(|dep| bad_ids.contains(dep))
            {
                step.status = PlanStepStatus::Blocked;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
}

fn unblock_recovered_dependents(plan: &mut TaskPlan) {
    loop {
        let bad_ids: HashSet<String> = plan
            .steps
            .iter()
            .filter(|s| matches!(s.status, PlanStepStatus::Failed | PlanStepStatus::Blocked))
            .map(|s| s.id.clone())
            .collect();
        let mut changed = false;
        for step in &mut plan.steps {
            if step.status == PlanStepStatus::Blocked
                && !step.depends_on.iter().any(|dep| bad_ids.contains(dep))
            {
                step.status = PlanStepStatus::Pending;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use resec_types::cognitive::{CognitiveStrategy, ModelTierHint};

    fn mk_step(id: &str, deps: &[&str]) -> PlanStep {
        PlanStep {
            id: id.to_owned(),
            title: format!("Step {id}"),
            description: format!("Execute {id}"),
            depends_on: deps.iter().map(|d| (*d).to_owned()).collect(),
            status: PlanStepStatus::Pending,
            strategy: CognitiveStrategy::Planned,
            tier: ModelTierHint::Reasoning,
            attempt: 0,
            max_attempts: 3,
            verification_note: None,
        }
    }

    #[test]
    fn diamond_dag_validates_schedules_and_replans() {
        let mut plan = TaskPlan {
            plan_id: "dag-1".to_owned(),
            goal: "Ship feature".to_owned(),
            revision: 1,
            steps: vec![
                mk_step("a", &[]),
                mk_step("b", &["a"]),
                mk_step("c", &["a"]),
                mk_step("d", &["b", "c"]),
            ],
        };
        let order = validate_plan(&plan).expect("valid diamond dag");
        assert_eq!(order, vec!["a", "b", "c", "d"]);

        complete_step(&mut plan, "a", Some("ok")).expect("complete a");
        let ready: Vec<&str> = ready_steps(&plan)
            .into_iter()
            .map(|s| s.id.as_str())
            .collect();
        assert_eq!(ready, vec!["b", "c"]);

        fail_step(&mut plan, "b", "lint error").expect("fail b");
        assert_eq!(plan.steps[3].status, PlanStepStatus::Blocked);

        replan_step(&mut plan, "b", "Fix lint", "Apply clippy fix", "retrying").expect("replan b");
        assert_eq!(plan.steps[1].status, PlanStepStatus::Pending);
        assert_eq!(plan.steps[3].status, PlanStepStatus::Pending);
    }

    #[test]
    fn cyclic_plan_is_rejected() {
        let plan = TaskPlan {
            plan_id: "cyc".to_owned(),
            goal: "Broken".to_owned(),
            revision: 1,
            steps: vec![mk_step("a", &["b"]), mk_step("b", &["a"])],
        };
        let err = validate_plan(&plan).expect_err("cycle must fail");
        assert!(matches!(err, PlanValidationError::CycleDetected(_)));
    }
}
