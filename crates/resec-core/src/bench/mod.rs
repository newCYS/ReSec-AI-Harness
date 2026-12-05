#![forbid(unsafe_code)]

//! Benchmark tasksets, gold/no-op validation under structural verifier isolation,
//! parity diff gating, bounded hillclimbing, and deterministic release manifests.

pub mod hillclimb;
pub mod parity;
pub mod release;
pub mod taskset;

pub use hillclimb::{run_bounded_hillclimb, HarnessScorer, HillclimbConfig};
pub use parity::{compute_parity_diff, ParityGatePolicy};
pub use release::{ReleasePipeline, ReleasePipelineInput};
pub use taskset::{
    apply_gold_patch, validate_taskset_gold_and_noop, MarkerTaskEvaluator, TaskEvaluator,
};
