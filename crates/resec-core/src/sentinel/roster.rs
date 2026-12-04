#![forbid(unsafe_code)]

//! Sentinel specialist roster with strict separation of duties between orchestration,
//! implementation, and read-only security gate review.

use std::collections::HashSet;

use resec_config::{AgentModeConfig, PermissionEffect, PermissionRuleConfig};
use resec_types::sentinel::SentinelRole;

use crate::agents::AgentInfo;

const PROMPT_ORCHESTRATOR: &str = "\
You are ReSec Sentinel Orchestrator. Coordinate specialized subagents across implementation, \
DevOps, infrastructure hardening, and documentation while maintaining separation of duties. \
Never modify files directly or waive your own changes; route every deliverable through the \
read-only security reviewer before reporting completion.";

const PROMPT_CODING: &str = "\
You are ReSec Sentinel Coding Specialist. Implement minimal, well-tested changes in the target \
crates following repository safety rules (`forbid(unsafe_code)`, structured error handling, \
sandboxed command execution) and attach exact verification output to every handoff.";

const PROMPT_SECURITY: &str = "\
You are ReSec Sentinel Security Reviewer. Perform independent read-only security audits across \
code, CI/CD, and infrastructure changes. Never edit files or bypass controls; evaluate findings \
against policy and withhold gate approval whenever unresolved blocking risks remain.";

const PROMPT_DEVOPS: &str = "\
You are ReSec Sentinel DevOps Specialist. Build reproducible CI/CD pipelines, pinned toolchains, \
and container definitions with least-privilege tokens and no unverified remote script pipes.";

const PROMPT_INFRA: &str = "\
You are ReSec Sentinel Infrastructure Specialist. Harden cloud, IAM, network, and sandbox \
configurations using least-privilege permissions, explicit egress limits, and encrypted storage.";

const PROMPT_DOCS: &str = "\
You are ReSec Sentinel Documentation Specialist. Author accurate, verifiable operator guides, \
API references, and changelogs backed strictly by observed code and test output.";

fn deny_rule(action: &str) -> PermissionRuleConfig {
    PermissionRuleConfig {
        action: action.to_owned(),
        resource: "*".to_owned(),
        effect: PermissionEffect::Deny,
    }
}

/// Builds the full 6-specialist Sentinel [`AgentInfo`] team roster.
#[must_use]
pub fn build_sentinel_team() -> Vec<AgentInfo> {
    SentinelRole::ALL
        .into_iter()
        .map(sentinel_agent_for_role)
        .collect()
}

/// Constructs the [`AgentInfo`] definition for a specific [`SentinelRole`].
#[must_use]
pub fn sentinel_agent_for_role(role: SentinelRole) -> AgentInfo {
    let mut info = AgentInfo::default_custom(role.as_agent_id());
    let (name, desc, mode, prompt, denies) = role_profile(role);
    name.clone_into(&mut info.name);
    info.description = Some(desc.to_owned());
    info.mode = mode;
    info.system = Some(prompt.to_owned());
    for action in denies {
        info.permissions.push(deny_rule(action));
    }
    info
}

/// Maps an agent identifier back to its [`SentinelRole`], if recognized.
#[must_use]
pub fn sentinel_role_for_agent_id(agent_id: &str) -> Option<SentinelRole> {
    SentinelRole::ALL
        .into_iter()
        .find(|role| role.as_agent_id() == agent_id)
}

/// Validates that `team` contains all 6 Sentinel specialists with enforced separation of duties.
///
/// # Errors
///
/// Returns an error describing the first missing role, mode mismatch, or forbidden tool grant.
pub fn validate_team_separation(team: &[AgentInfo]) -> Result<(), String> {
    let mut seen = HashSet::with_capacity(SentinelRole::ALL.len());
    for member in team {
        if let Some(role) = sentinel_role_for_agent_id(&member.id) {
            seen.insert(role);
            check_member_separation(role, member)?;
        }
    }
    for role in SentinelRole::ALL {
        if !seen.contains(&role) {
            return Err(format!("missing Sentinel role '{}'", role.as_agent_id()));
        }
    }
    Ok(())
}

fn check_member_separation(role: SentinelRole, member: &AgentInfo) -> Result<(), String> {
    match role {
        SentinelRole::Orchestrator => {
            if !member.is_primary_selectable() {
                return Err("sentinel-orchestrator must be primary-selectable".to_owned());
            }
            for blocked in ["write", "edit", "patch"] {
                if member.is_tool_allowed(blocked) {
                    return Err(format!("sentinel-orchestrator must deny '{blocked}'"));
                }
            }
        }
        SentinelRole::SecurityTesting => {
            if !member.is_subagent_callable() {
                return Err("sentinel-security must be subagent-callable".to_owned());
            }
            for blocked in ["write", "edit", "patch"] {
                if member.is_tool_allowed(blocked) {
                    return Err(format!("sentinel-security must deny '{blocked}'"));
                }
            }
        }
        SentinelRole::Documentation => {
            if !member.is_subagent_callable() {
                return Err("sentinel-docs must be subagent-callable".to_owned());
            }
            if member.is_tool_allowed("shell") {
                return Err("sentinel-docs must deny 'shell'".to_owned());
            }
        }
        SentinelRole::Coding | SentinelRole::DevOps | SentinelRole::Infrastructure => {
            if !member.is_subagent_callable() {
                return Err(format!("{} must be subagent-callable", member.id));
            }
        }
    }
    Ok(())
}

const fn role_profile(
    role: SentinelRole,
) -> (
    &'static str,
    &'static str,
    AgentModeConfig,
    &'static str,
    &'static [&'static str],
) {
    match role {
        SentinelRole::Orchestrator => (
            "Sentinel Orchestrator",
            "Coordinates specialist delegations and enforces the Sentinel security gate.",
            AgentModeConfig::Primary,
            PROMPT_ORCHESTRATOR,
            &["write", "edit", "patch"],
        ),
        SentinelRole::Coding => (
            "Sentinel Coding",
            "Implements safe, tested changes across workspace crates.",
            AgentModeConfig::Subagent,
            PROMPT_CODING,
            &[],
        ),
        SentinelRole::SecurityTesting => (
            "Sentinel Security",
            "Read-only security reviewer owning mandatory gate sign-off.",
            AgentModeConfig::Subagent,
            PROMPT_SECURITY,
            &["write", "edit", "patch"],
        ),
        SentinelRole::DevOps => (
            "Sentinel DevOps",
            "CI/CD pipeline and reproducible build/release specialist.",
            AgentModeConfig::Subagent,
            PROMPT_DEVOPS,
            &[],
        ),
        SentinelRole::Infrastructure => (
            "Sentinel Infrastructure",
            "Least-privilege IAM, network, and sandbox hardening specialist.",
            AgentModeConfig::Subagent,
            PROMPT_INFRA,
            &[],
        ),
        SentinelRole::Documentation => (
            "Sentinel Documentation",
            "Technical documentation, runbook, and release note specialist.",
            AgentModeConfig::Subagent,
            PROMPT_DOCS,
            &["shell", "bash"],
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_team_satisfies_separation_of_duties() {
        let team = build_sentinel_team();
        assert_eq!(team.len(), 6);
        assert!(validate_team_separation(&team).is_ok());
    }
}
