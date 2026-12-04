#![forbid(unsafe_code)]

//! Sentinel specialist agent team, enforced security gate, and multi-agent workflow coordinator.

pub mod roster;

pub use roster::{
    build_sentinel_team, sentinel_agent_for_role, sentinel_role_for_agent_id,
    validate_team_separation,
};
