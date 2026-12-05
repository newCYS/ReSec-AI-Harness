#![forbid(unsafe_code)]

//! Benchmark tasksets, gold/no-op validation under structural verifier isolation,
//! parity diff gating, bounded hillclimbing, and deterministic release manifests.

pub mod parity;
pub mod taskset;

pub use parity::{compute_parity_diff, ParityGatePolicy};
pub use taskset::{
    apply_gold_patch, validate_taskset_gold_and_noop, MarkerTaskEvaluator, TaskEvaluator,
};
