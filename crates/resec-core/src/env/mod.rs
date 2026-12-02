#![forbid(unsafe_code)]

//! Evaluation environments, bounded episode runners, trace persistence, and isolated judging.

pub mod judge;
pub mod runner;

pub use judge::{
    validate_rubric, CriterionRule, DeterministicRubricJudge, PanelJudge, PanelVerdict, TraceJudge,
    PANEL_DISAGREEMENT_THRESHOLD,
};
pub use runner::{
    read_trace_jsonl, verify_trace_integrity, write_trace_jsonl, EpisodeConfig, EpisodeRunner,
    EvalAgent, EvalEnv, ScriptedEnv, ScriptedEvalAgent,
};
