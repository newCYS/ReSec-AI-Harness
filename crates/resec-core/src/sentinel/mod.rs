#![forbid(unsafe_code)]

//! Sentinel specialist agent team, enforced security gate, and multi-agent workflow coordinator.

pub mod coordinator;
pub mod gate;
pub mod roster;

pub use coordinator::{
    route_specialists, verify_handoff_chain, SentinelTeamCoordinator, SpecialistExecutor,
    SpecialistOutput,
};
pub use gate::{evaluate_security_gate, scan_artifacts_for_findings, ArtifactChange};
pub use roster::{
    build_sentinel_team, sentinel_agent_for_role, sentinel_role_for_agent_id,
    validate_team_separation,
};
