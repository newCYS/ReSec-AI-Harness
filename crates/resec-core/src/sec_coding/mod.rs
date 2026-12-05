#![forbid(unsafe_code)]

//! Secure-coding vulnerability finder, non-weaponized proof harness, minimal remediation patcher,
//! evaluation metrics, and `SQLite` KG audit pipeline.

pub mod finder;
pub mod prover;

pub use finder::find_vulnerabilities;
pub use prover::{prove_findings, DeterministicStaticProver, VulnProofHarness};
