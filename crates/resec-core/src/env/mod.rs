#![forbid(unsafe_code)]

//! Evaluation environments, bounded episode runners, trace persistence, judging, self-play, and user simulation.

pub mod judge;
pub mod runner;
pub mod self_play;
pub mod user_sim;

pub use judge::{
    validate_rubric, CriterionRule, DeterministicRubricJudge, PanelJudge, PanelVerdict, TraceJudge,
    PANEL_DISAGREEMENT_THRESHOLD,
};
pub use runner::{
    read_trace_jsonl, verify_trace_integrity, write_trace_jsonl, EpisodeConfig, EpisodeRunner,
    EvalAgent, EvalEnv, ScriptedEnv, ScriptedEvalAgent,
};
pub use self_play::{
    adapt_difficulty, proposer_learnability_reward, CurriculumProposer, SelfPlayArena,
    SelfPlayConfig, SelfPlaySummary, TaskProposer,
};
pub use user_sim::{
    run_user_simulation, RuleBasedSimulatedUser, SimulatedUser, UserSimDecision, UserSimEnv,
};
