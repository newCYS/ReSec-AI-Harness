#![forbid(unsafe_code)]

use std::future::Future;

use resec_types::eval::{
    AgentAction, CriterionScore, EpisodeTrace, JudgeCriterion, JudgeRubric, JudgeVerdict,
    StepObservation,
};
use resec_types::JsonMap;

use resec_core::env::{
    validate_rubric, CriterionRule, DeterministicRubricJudge, EpisodeRunner, PanelJudge,
    ScriptedEnv, ScriptedEvalAgent, TraceJudge,
};

async fn build_trace(agent_id: &str, content: &str, reward: f64) -> EpisodeTrace {
    let mut env = ScriptedEnv::new(
        "judge-env",
        StepObservation {
            step_index: 0,
            content: "open bug".to_owned(),
            done: false,
            reward: 0.0,
            info: JsonMap::new(),
        },
        vec![StepObservation {
            step_index: 1,
            content: content.to_owned(),
            done: true,
            reward,
            info: JsonMap::new(),
        }],
    );
    let mut agent = ScriptedEvalAgent::new(
        agent_id,
        vec![AgentAction {
            kind: "submit".to_owned(),
            content: "cargo test green".to_owned(),
            arguments: JsonMap::new(),
        }],
    );
    EpisodeRunner::default()
        .run(&mut env, &mut agent, "t-judge")
        .await
        .expect("trace")
}

struct MockScoreJudge {
    id: String,
    score: f64,
    passed: bool,
}

impl TraceJudge for MockScoreJudge {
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
                rationale: "mock panel score".to_owned(),
                evidence_seqs: vec![1],
            }],
            summary: "mock".to_owned(),
            isolated_from_agent: true,
        }))
    }
}

#[tokio::test]
async fn weighted_scoring_and_evidence_seqs_work_with_required_override() {
    let trace = build_trace("solver-agent", "all tests verified", 1.0).await;
    let rubric = JudgeRubric {
        rubric_id: "rubric-weighted".to_owned(),
        pass_threshold: 0.6,
        criteria: vec![
            JudgeCriterion {
                name: "completion".to_owned(),
                description: "finished cleanly".to_owned(),
                weight: 2.0,
                required: false,
            },
            JudgeCriterion {
                name: "submitted".to_owned(),
                description: "used submit action".to_owned(),
                weight: 2.0,
                required: false,
            },
            JudgeCriterion {
                name: "high_reward".to_owned(),
                description: "requires >= 2.0".to_owned(),
                weight: 1.0,
                required: true,
            },
        ],
    };

    let judge = DeterministicRubricJudge::new("judge-isolated")
        .with_rule(
            "submitted",
            CriterionRule::ContainsActionKind("submit".to_owned()),
        )
        .with_rule("high_reward", CriterionRule::MinTotalReward(2.0));
    let verdict = judge.evaluate(&trace, &rubric).await.expect("verdict");
    assert!((verdict.overall_score - 0.8).abs() < 1e-6);
    assert!(!verdict.passed);
    assert!(verdict.isolated_from_agent);
    assert!(!verdict.scores[1].evidence_seqs.is_empty());
}

#[tokio::test]
async fn judge_rejects_same_agent_id_and_invalid_rubrics() {
    let trace = build_trace("shared-id", "done", 1.0).await;
    let rubric = JudgeRubric {
        rubric_id: "r-ok".to_owned(),
        pass_threshold: 0.5,
        criteria: vec![JudgeCriterion {
            name: "completion".to_owned(),
            description: "completed".to_owned(),
            weight: 1.0,
            required: true,
        }],
    };
    let same_id_judge = DeterministicRubricJudge::new("shared-id");
    let err = same_id_judge
        .evaluate(&trace, &rubric)
        .await
        .expect_err("must enforce isolation");
    assert!(err.to_string().contains("isolated"));

    let bad_rubric = JudgeRubric {
        rubric_id: "r-bad".to_owned(),
        pass_threshold: 1.2,
        criteria: vec![JudgeCriterion {
            name: "c1".to_owned(),
            description: "zero weight".to_owned(),
            weight: 0.0,
            required: false,
        }],
    };
    assert!(validate_rubric(&bad_rubric).is_err());
}

#[tokio::test]
async fn panel_judge_detects_consensus_and_disagreement() {
    let trace = build_trace("solver-x", "done", 1.0).await;
    let rubric = JudgeRubric {
        rubric_id: "r-panel".to_owned(),
        pass_threshold: 0.5,
        criteria: vec![JudgeCriterion {
            name: "completion".to_owned(),
            description: "ok".to_owned(),
            weight: 1.0,
            required: false,
        }],
    };

    let agreeing = PanelJudge::new(
        "panel-agree",
        vec![
            MockScoreJudge {
                id: "j1".to_owned(),
                score: 0.9,
                passed: true,
            },
            MockScoreJudge {
                id: "j2".to_owned(),
                score: 0.8,
                passed: true,
            },
            MockScoreJudge {
                id: "j3".to_owned(),
                score: 0.85,
                passed: true,
            },
        ],
    );
    let ok_verdict = agreeing
        .evaluate_panel(&trace, &rubric)
        .await
        .expect("panel");
    assert!(!ok_verdict.high_disagreement);
    assert!(ok_verdict.consensus.passed);
    assert!((ok_verdict.consensus.overall_score - 0.85).abs() < 1e-6);

    let disagreeing = PanelJudge::new(
        "panel-split",
        vec![
            MockScoreJudge {
                id: "j1".to_owned(),
                score: 0.95,
                passed: true,
            },
            MockScoreJudge {
                id: "j2".to_owned(),
                score: 0.2,
                passed: false,
            },
            MockScoreJudge {
                id: "j3".to_owned(),
                score: 0.9,
                passed: true,
            },
        ],
    );
    let split_verdict = disagreeing
        .evaluate_panel(&trace, &rubric)
        .await
        .expect("split");
    assert!(split_verdict.high_disagreement);
    assert!(split_verdict.max_spread > 0.25);
}
