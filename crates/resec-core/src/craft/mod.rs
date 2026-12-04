#![forbid(unsafe_code)]

//! Craft agent subsystem: clean-room isolation, evidence-backed specifications, rebuild checks,
//! and parity refine loop.

pub mod evidence;
pub mod loop_engine;
pub mod rebuild;

pub use evidence::{
    check_safety_scope, sha256_hex, validate_study_spec, CraftBoundaryGuard, EvidenceLedger,
};
pub use loop_engine::{CraftBuilder, CraftLoopConfig, CraftLoopEngine, ParityVerifier};
pub use rebuild::{
    check_clean_room_provenance, verify_rebuild_coverage, CleanRoomEnvelope, OverlapReport,
    RebuildVerificationReport, DEFAULT_MAX_OVERLAP_RATIO, DEFAULT_SHINGLE_WORDS,
};
