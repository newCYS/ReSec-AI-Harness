#![forbid(unsafe_code)]

use std::future::Future;
use std::sync::{Arc, Mutex};

use resec_store::kg::KnowledgeGraphStore;
use resec_types::eval::{
    AgentAction, CriterionScore, EpisodeStatus, EpisodeTrace, JudgeCriterion, JudgeRubric,
    JudgeVerdict, SelfPlayTask, StepObservation, TraceEvent, TraceEventKind, UserPersona,
};
use resec_types::JsonMap;

use resec_core::env::{
    proposer_learnability_reward, read_trace_jsonl, run_user_simulation, verify_trace_integrity,
    write_trace_jsonl, CriterionRule, CurriculumProposer, DeterministicRubricJudge, EpisodeConfig,
    EpisodeRunner, EvalAgent, EvalEnv, PanelJudge, RuleBasedSimulatedUser, ScriptedEnv,
    ScriptedEvalAgent, SelfPlayArena, SelfPlayConfig, TraceJudge,
};
use resec_core::kg::SharedKgStore;

fn obs(step_index: u32, content: &str, done: bool, reward: f64) -> StepObservation {
    StepObservation {
        step_index,
        content: content.to_owned(),
        done,
        reward,
        info: JsonMap::new(),
    }
}

fn act(kind: &str, content: &str) -> AgentAction {
    AgentAction {
        kind: kind.to_owned(),
        content: content.to_owned(),
        arguments: JsonMap::new(),
    }
}

struct SplitJudge {
    id: String,
    score: f64,
    passed: bool,
}

impl TraceJudge for SplitJudge {
    fn judge_id(&self) -> &str {
        &self.id
    }

    fn evaluate(
        &self,
        trace: &EpisodeTrace,
        rubric: &JudgeRubric,
    ) -> impl Future<Output = anyhow::Result<JudgeVerdict>> + Send {
        std::future::ready(Ok(JudgeVerdict {
            verdict_id: format!("v-{}", self.id),
            episode_id: trace.episode_id.clone(),
            rubric_id: rubric.rubric_id.clone(),
            overall_score: self.score,
            passed: self.passed,
            scores: vec![CriterionScore {
                criterion: rubric.criteria[0].name.clone(),
                score: self.score,
                passed: self.passed,
                rationale: "split".to_owned(),
                evidence_seqs: vec![1],
            }],
            summary: "panel member".to_owned(),
            isolated_from_agent: true,
        }))
    }
}

struct DynamicSelfPlayEnv {
    task: SelfPlayTask,
    steps: u32,
}

impl EvalEnv for DynamicSelfPlayEnv {
    fn env_id(&self) -> &'static str {
        "gate-sp-env"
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
        self.steps += 1;
        let solved = action.content == "solved";
        std::future::ready(Ok(StepObservation {
            step_index: self.steps,
            content: if solved { "ok" } else { "retry" }.to_owned(),
            done: solved,
            reward: if solved { 1.0 } else { 0.0 },
            info: JsonMap::new(),
        }))
    }
}

struct GateSolver {
    max_tier: u8,
}

impl EvalAgent for GateSolver {
    fn agent_id(&self) -> &'static str {
        "gate-solver"
    }

    fn act(
        &mut self,
        observation: &StepObservation,
        _history: &[TraceEvent],
    ) -> impl Future<Output = anyhow::Result<AgentAction>> + Send {
        let ok = observation
            .info
            .get("difficulty")
            .and_then(serde_json::Value::as_u64)
            .is_some_and(|d| d <= u64::from(self.max_tier));
        std::future::ready(Ok(act("submit", if ok { "solved" } else { "stuck" })))
    }
}

#[tokio::test]
async fn p10_exit_gate_episode_trace_and_jsonl_integrity() {
    let mut env = ScriptedEnv::new(
        "gate-env",
        obs(0, "init", false, 0.0),
        vec![obs(1, "mid", false, 0.4), obs(2, "verified", true, 0.6)],
    );
    let mut agent = ScriptedEvalAgent::new(
        "gate-agent",
        vec![act("tool", "cargo test"), act("submit", "verified")],
    );
    let trace = EpisodeRunner::default()
        .run(&mut env, &mut agent, "gate-t1")
        .await
        .expect("episode");
    assert_eq!(trace.status, EpisodeStatus::Succeeded);
    assert!((trace.total_reward - 1.0).abs() < 1e-6);

    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("gate.jsonl");
    write_trace_jsonl(&trace, &path).expect("write jsonl");
    let loaded = read_trace_jsonl(&path).expect("read jsonl");
    assert_eq!(loaded.events.len(), trace.events.len());
    assert!(verify_trace_integrity(&loaded).is_ok());
}

#[tokio::test]
async fn p10_exit_gate_isolated_rubric_and_panel_judges() {
    let mut env = ScriptedEnv::new("e", obs(0, "s", false, 0.0), vec![obs(1, "ok", true, 1.0)]);
    let mut agent = ScriptedEvalAgent::new("agent-alpha", vec![act("submit", "done")]);
    let trace = EpisodeRunner::default()
        .run(&mut env, &mut agent, "t2")
        .await
        .expect("trace");

    let rubric = JudgeRubric {
        rubric_id: "gate-rubric".to_owned(),
        pass_threshold: 0.5,
        criteria: vec![
            JudgeCriterion {
                name: "completion".to_owned(),
                description: "done".to_owned(),
                weight: 3.0,
                required: false,
            },
            JudgeCriterion {
                name: "reward".to_owned(),
                description: "min 2.0".to_owned(),
                weight: 1.0,
                required: true,
            },
        ],
    };

    let same = DeterministicRubricJudge::new("agent-alpha");
    assert!(same.evaluate(&trace, &rubric).await.is_err());

    let isolated = DeterministicRubricJudge::new("judge-beta")
        .with_rule("reward", CriterionRule::MinTotalReward(2.0));
    let verdict = isolated.evaluate(&trace, &rubric).await.expect("verdict");
    assert!(verdict.isolated_from_agent);
    assert!(!verdict.passed);
    assert!(!verdict.scores[0].evidence_seqs.is_empty());

    let panel = PanelJudge::new(
        "gate-panel",
        vec![
            SplitJudge {
                id: "j1".to_owned(),
                score: 0.9,
                passed: true,
            },
            SplitJudge {
                id: "j2".to_owned(),
                score: 0.2,
                passed: false,
            },
        ],
    );
    let pv = panel.evaluate_panel(&trace, &rubric).await.expect("panel");
    assert!(pv.high_disagreement);
}

#[tokio::test]
async fn p10_exit_gate_self_play_curriculum_and_kg_memory() {
    let shared: SharedKgStore = Arc::new(Mutex::new(KnowledgeGraphStore::in_memory().expect("kg")));
    let config = SelfPlayConfig {
        rounds: 3,
        initial_difficulty: 2,
        min_difficulty: 1,
        max_difficulty: 6,
        target_solve_low: 0.35,
        target_solve_high: 0.75,
    };
    let arena = SelfPlayArena::new(
        config,
        EpisodeRunner::new(EpisodeConfig {
            max_steps: 2,
            ..EpisodeConfig::default()
        }),
    )
    .with_kg_store(Arc::clone(&shared));
    let mut proposer = CurriculumProposer::new(100, vec![]);
    let mut solver = GateSolver { max_tier: 3 };
    let judge = DeterministicRubricJudge::new("sp-gate-judge");

    let summary = arena
        .run_arena(
            &mut proposer,
            |t| DynamicSelfPlayEnv {
                task: t.clone(),
                steps: 0,
            },
            &mut solver,
            &judge,
            |_| JudgeRubric {
                rubric_id: "r".to_owned(),
                pass_threshold: 0.5,
                criteria: vec![JudgeCriterion {
                    name: "completion".to_owned(),
                    description: "ok".to_owned(),
                    weight: 1.0,
                    required: true,
                }],
            },
        )
        .await
        .expect("arena");

    assert_eq!(summary.rounds.len(), 3);
    assert!(
        proposer_learnability_reward(0.55, 0.35, 0.75)
            > proposer_learnability_reward(1.0, 0.35, 0.75)
    );
    let stats = shared.lock().expect("lock").stats().expect("stats");
    assert!(stats.entity_count >= 3);
}

#[tokio::test]
async fn p10_exit_gate_user_simulation_cooperative_and_impatient() {
    let rubric = JudgeRubric {
        rubric_id: "u-rubric".to_owned(),
        pass_threshold: 0.8,
        criteria: vec![JudgeCriterion {
            name: "completion".to_owned(),
            description: "satisfied user".to_owned(),
            weight: 1.0,
            required: true,
        }],
    };
    let judge = DeterministicRubricJudge::new("u-judge");

    let coop = UserPersona {
        persona_id: "u-coop".to_owned(),
        name: "Maya".to_owned(),
        goal: "audit crate layers".to_owned(),
        constraints: vec!["include DAG order".to_owned()],
        patience_turns: 4,
        cooperation_milli: 850,
    };
    let coop_user = RuleBasedSimulatedUser::new(coop, vec!["DAG".to_owned(), "audit".to_owned()]);
    let mut good_agent = ScriptedEvalAgent::new(
        "agent-good",
        vec![act("message", "Completed audit and DAG check.")],
    );
    let (coop_trace, coop_report) =
        run_user_simulation(coop_user, &mut good_agent, &EpisodeConfig::default())
            .await
            .expect("coop");
    assert!(coop_report.goal_achieved);
    assert!(verify_trace_integrity(&coop_trace).is_ok());
    assert!(coop_trace
        .events
        .iter()
        .any(|e| e.kind == TraceEventKind::UserTurn));
    assert!(
        judge
            .evaluate(&coop_trace, &rubric)
            .await
            .expect("v")
            .passed
    );

    let impatient = UserPersona {
        persona_id: "u-imp".to_owned(),
        name: "Rex".to_owned(),
        goal: "patch SQLite lock".to_owned(),
        constraints: vec!["verify WAL".to_owned()],
        patience_turns: 2,
        cooperation_milli: 200,
    };
    let imp_user = RuleBasedSimulatedUser::new(impatient, vec!["WAL".to_owned()]);
    let mut bad_agent = ScriptedEvalAgent::new("agent-bad", vec![]);
    let (imp_trace, imp_report) =
        run_user_simulation(imp_user, &mut bad_agent, &EpisodeConfig::default())
            .await
            .expect("impatient");
    assert!(!imp_report.goal_achieved);
    assert_eq!(imp_trace.status, EpisodeStatus::Failed);
    assert!(
        !judge
            .evaluate(&imp_trace, &rubric)
            .await
            .expect("v2")
            .passed
    );
}
