#![forbid(unsafe_code)]

//! Evaluation environments, bounded episode runners, trace persistence, and verification.

pub mod runner;

pub use runner::{
    read_trace_jsonl, verify_trace_integrity, write_trace_jsonl, EpisodeConfig, EpisodeRunner,
    EvalAgent, EvalEnv, ScriptedEnv, ScriptedEvalAgent,
};
