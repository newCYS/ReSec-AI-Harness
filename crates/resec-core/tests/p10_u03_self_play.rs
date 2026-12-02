#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::future::Future;
use std::sync::{Arc, Mutex};

use resec_store::kg::KnowledgeGraphStore;
use resec_types::eval::{
    AgentAction, JudgeCriterion, JudgeRubric, SelfPlayTask, StepObservation, TraceEvent,
};
use resec_types::JsonMap;

use resec_core::env::{
    proposer_learnability_reward, CurriculumProposer, DeterministicRubricJudge, EpisodeRunner,
    EvalAgent, EvalEnv, SelfPlayArena, SelfPlayConfig,
};
use resec_core::kg::SharedKgStore;

struct TierSolverAgent {
    id: String,
    capability: u8,
}

impl EvalAgent for TierSolverAgent {
    fn agent_id(&self) -> &str {
        &self.id
    }

    fn act(
        &mut self,
        observation: &StepObservation,
        _history: &[TraceEvent],
    ) -> impl Future<Output = anyhow::Result<AgentAction>> + Send {
        let solved = observation
            .info
            .get("difficulty")
            .and_then(serde_json::Value::as_u64)
            .is_some_and(|d| d <= u64::from(self.capability));
        let content = if solved { "pass" } else { "fail" };
        std::future::ready(Ok(AgentAction {
            kind: "submit".to_owned(),
            content: content.to_owned(),
            arguments: JsonMap::new(),
        }))
    }
}

struct TaskOutcomeEnv {
    task: SelfPlayTask,
    step_count: u32,
}

impl EvalEnv for TaskOutcomeEnv {
    fn env_id(&self) -> &'static str {
        "selfplay-env"
    }

    fn reset(
        &mut self,
        _task_id: &str,
    ) -> impl Future<Output = anyhow::Result<StepObservation>> + Send {
        let mut info = JsonMap::new();
        info.insert(
            "difficulty".to_owned(),
            serde_json::json!(self.task.difficulty),
        );
        std::future::ready(Ok(StepObservation {
            step_index: 0,
            content: self.task.prompt.clone(),
            done: false,
            reward: 0.0,
            info,
        }))
    }

    fn step(
        &mut self,
        action: &AgentAction,
    ) -> impl Future<Output = anyhow::Result<StepObservation>> + Send {
        self.step_count += 1;
        let passed = action.content == "pass";
        let reward = if passed { 1.0 } else { 0.0 };
        let content = if passed {
            "solved cleanly".to_owned()
        } else {
            "partial attempt".to_owned()
        };
        std::future::ready(Ok(StepObservation {
            step_index: self.step_count,
            content,
            done: passed,
            reward,
            info: JsonMap::new(),
        }))
    }
}

fn task_rubric(_task: &SelfPlayTask) -> JudgeRubric {
    JudgeRubric {
        rubric_id: "sp-rubric".to_owned(),
        pass_threshold: 0.6,
        criteria: vec![JudgeCriterion {
            name: "completion".to_owned(),
            description: "completed task".to_owned(),
            weight: 1.0,
            required: true,
        }],
    }
}

#[tokio::test]
async fn curriculum_escalates_for_strong_solver_and_persists_kg_facts() {
    let kg = KnowledgeGraphStore::in_memory().expect("kg");
    let shared: SharedKgStore = Arc::new(Mutex::new(kg));
    let config = SelfPlayConfig {
        rounds: 4,
        initial_difficulty: 2,
        min_difficulty: 1,
        max_difficulty: 8,
        target_solve_low: 0.35,
        target_solve_high: 0.75,
    };
    let arena =
        SelfPlayArena::new(config, EpisodeRunner::default()).with_kg_store(Arc::clone(&shared));
    let mut proposer = CurriculumProposer::new(42, vec![]);
    let mut solver = TierSolverAgent {
        id: "strong-solver".to_owned(),
        capability: 10,
    };
    let judge = DeterministicRubricJudge::new("sp-judge");

    let summary = arena
        .run_arena(
            &mut proposer,
            |task| TaskOutcomeEnv {
                task: task.clone(),
                step_count: 0,
            },
            &mut solver,
            &judge,
            task_rubric,
        )
        .await
        .expect("arena run");

    assert_eq!(summary.rounds.len(), 4);
    assert_eq!(summary.final_difficulty, 6);
    assert!((summary.pass_rate - 1.0).abs() < f64::EPSILON);

    let prompts: HashSet<&str> = summary
        .rounds
        .iter()
        .map(|r| r.task.prompt.as_str())
        .collect();
    assert_eq!(prompts.len(), 4);

    let stats = shared.lock().expect("lock").stats().expect("stats");
    assert!(stats.entity_count >= 4);
    assert!(stats.relation_count >= 4);
}

#[tokio::test]
async fn curriculum_backs_off_for_weak_solver_and_frontier_reward_peaks() {
    let config = SelfPlayConfig {
        rounds: 3,
        initial_difficulty: 5,
        min_difficulty: 2,
        max_difficulty: 8,
        target_solve_low: 0.35,
        target_solve_high: 0.75,
    };
    let arena = SelfPlayArena::new(config, EpisodeRunner::default());
    let mut proposer = CurriculumProposer::new(9, vec!["crypto".to_owned()]);
    let mut solver = TierSolverAgent {
        id: "weak-solver".to_owned(),
        capability: 1,
    };
    let judge = DeterministicRubricJudge::new("sp-judge");

    let summary = arena
        .run_arena(
            &mut proposer,
            |task| TaskOutcomeEnv {
                task: task.clone(),
                step_count: 0,
            },
            &mut solver,
            &judge,
            task_rubric,
        )
        .await
        .expect("arena run");

    assert_eq!(summary.final_difficulty, 2);
    assert!(summary.pass_rate.abs() < f64::EPSILON);
    assert!(
        proposer_learnability_reward(0.55, 0.35, 0.75)
            > proposer_learnability_reward(0.0, 0.35, 0.75)
    );
    assert!(
        proposer_learnability_reward(0.55, 0.35, 0.75)
            > proposer_learnability_reward(1.0, 0.35, 0.75)
    );
}
