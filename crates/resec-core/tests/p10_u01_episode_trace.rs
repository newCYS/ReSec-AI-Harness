#![forbid(unsafe_code)]

use anyhow::anyhow;
use resec_types::eval::{AgentAction, EpisodeStatus, StepObservation, TraceEvent, TraceEventKind};
use resec_types::JsonMap;

use resec_core::env::{
    read_trace_jsonl, verify_trace_integrity, write_trace_jsonl, EpisodeConfig, EpisodeRunner,
    EvalAgent, ScriptedEnv, ScriptedEvalAgent,
};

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

struct FailingAgent;

impl EvalAgent for FailingAgent {
    fn agent_id(&self) -> &'static str {
        "failing-agent"
    }

    fn act(
        &mut self,
        _observation: &StepObservation,
        _history: &[TraceEvent],
    ) -> impl std::future::Future<Output = anyhow::Result<AgentAction>> {
        std::future::ready(Err(anyhow!("simulated agent fault")))
    }
}

#[tokio::test]
async fn multi_step_episode_persists_jsonl_and_verifies_integrity() {
    let mut env = ScriptedEnv::new(
        "repo-env",
        obs(0, "inspect cargo error", false, 0.0),
        vec![
            obs(1, "applied fix, run test", false, 0.25),
            obs(2, "all tests green", true, 0.75),
        ],
    );
    let mut agent = ScriptedEvalAgent::new(
        "solver-1",
        vec![act("tool", "edit"), act("submit", "cargo test passed")],
    );

    let runner = EpisodeRunner::default();
    let trace = runner
        .run(&mut env, &mut agent, "task-01")
        .await
        .expect("episode succeeds");
    assert_eq!(trace.status, EpisodeStatus::Succeeded);
    assert!((trace.total_reward - 1.0).abs() < f64::EPSILON);
    assert!(verify_trace_integrity(&trace).is_ok());

    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("traces/ep1.jsonl");
    write_trace_jsonl(&trace, &path).expect("write jsonl");
    let reloaded = read_trace_jsonl(&path).expect("read jsonl");
    assert_eq!(reloaded.episode_id, trace.episode_id);
    assert_eq!(reloaded.events.len(), trace.events.len());
    assert!(verify_trace_integrity(&reloaded).is_ok());

    let mut corrupted = reloaded;
    corrupted.events[1].seq = corrupted.events[0].seq;
    let err = verify_trace_integrity(&corrupted).expect_err("duplicate seq must fail");
    assert!(err.contains("strictly increasing"));
}

#[tokio::test]
async fn runner_enforces_max_steps_timeout_and_trace_event_cap() {
    let mut env = ScriptedEnv::new("loop-env", obs(0, "start", false, 0.0), vec![]);
    let mut agent = ScriptedEvalAgent::new("loop-agent", vec![]);
    let runner = EpisodeRunner::new(EpisodeConfig {
        max_steps: 5,
        max_trace_events: 4,
        stop_on_error: true,
    });
    let trace = runner
        .run(&mut env, &mut agent, "loop-task")
        .await
        .expect("timeout trace");
    assert_eq!(trace.status, EpisodeStatus::TimedOut);
    assert_eq!(trace.events.len(), 4);
    assert!(trace.metadata.contains_key("truncatedEvents"));
    assert!(verify_trace_integrity(&trace).is_ok());
}

#[tokio::test]
async fn agent_error_records_error_event_and_marks_episode_failed() {
    let mut env = ScriptedEnv::new("err-env", obs(0, "begin", false, 0.0), vec![]);
    let mut agent = FailingAgent;
    let runner = EpisodeRunner::default();
    let trace = runner
        .run(&mut env, &mut agent, "err-task")
        .await
        .expect("error captured");
    assert_eq!(trace.status, EpisodeStatus::Failed);
    assert!(trace.events.iter().any(|e| e.kind == TraceEventKind::Error));
    assert!(verify_trace_integrity(&trace).is_ok());
}
