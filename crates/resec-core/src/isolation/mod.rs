#![forbid(unsafe_code)]

//! Structural verifier isolation, tamper-evident grader sealing, and live
//! sandboxed execution harness for Phase P16.

pub mod runner;
pub mod verifier_guard;

pub use runner::{IsolatedCommandRequest, IsolatedExecutionHarness};
pub use verifier_guard::{seal_verifier_directory, verify_grader_integrity, VerifierBoundaryGuard};
