#![forbid(unsafe_code)]

//! Benchmark tasksets, gold/no-op validation under structural verifier isolation,
//! parity diff gating, bounded hillclimbing, and deterministic release manifests.

pub mod taskset;

pub use taskset::{
    apply_gold_patch, validate_taskset_gold_and_noop, MarkerTaskEvaluator, TaskEvaluator,
};
