#![forbid(unsafe_code)]

//! Craft agent subsystem: clean-room isolation, evidence-backed specifications, rebuild checks,
//! and parity refine loop.

pub mod evidence;

pub use evidence::{
    check_safety_scope, sha256_hex, validate_study_spec, CraftBoundaryGuard, EvidenceLedger,
};
