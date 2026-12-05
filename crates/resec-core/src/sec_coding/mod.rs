#![forbid(unsafe_code)]

//! Secure-coding vulnerability finder, non-weaponized proof harness, minimal remediation patcher,
//! evaluation metrics, and `SQLite` KG audit pipeline.

pub mod finder;
pub mod fixer;
pub mod pipeline;
pub mod prover;

pub use finder::find_vulnerabilities;
pub use fixer::{apply_remediation_patch, compute_eval_metrics, synthesize_remediation};
pub use pipeline::SecureCodingPipeline;
pub use prover::{prove_findings, DeterministicStaticProver, VulnProofHarness};
