//! Primary-agent selector metadata, `Shift+Tab` cycling, and `/agent` command dispatch.

use crate::choice_picker::ChoicePicker;

/// Selectable agent entry displayed by the `/agent` selector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentChoice {
    pub id: String,
    pub label: String,
    pub description: String,
    pub mode: String,
}

/// Built-in primary agents available in interactive TUI sessions.
#[must_use]
pub fn builtin_primary_agents() -> Vec<AgentChoice> {
    vec![
        AgentChoice {
            id: "build".to_string(),
            label: "build".to_string(),
            description: "Default coding agent with full tool access".to_string(),
            mode: "primary".to_string(),
        },
        AgentChoice {
            id: "plan".to_string(),
            label: "plan".to_string(),
            description: "Read-only planning and architecture mode".to_string(),
            mode: "primary".to_string(),
        },
    ]
}

/// Cycle to the next (or previous) primary agent id relative to `current`.
#[must_use]
pub fn cycle_primary_agent(
    agents: &[AgentChoice],
    current: Option<&str>,
    forward: bool,
) -> Option<String> {
    let primaries: Vec<&AgentChoice> = agents
        .iter()
        .filter(|agent| agent.mode == "primary")
        .collect();
    let pool: Vec<&AgentChoice> = if primaries.is_empty() {
        agents.iter().collect()
    } else {
        primaries
    };
    if pool.is_empty() {
        return None;
    }
    let idx = current
        .and_then(|cur| {
            pool.iter()
                .position(|agent| agent.id.eq_ignore_ascii_case(cur))
        })
        .unwrap_or(0);
    let next_idx = if forward {
        (idx + 1) % pool.len()
    } else if idx == 0 {
        pool.len() - 1
    } else {
        idx - 1
    };
    Some(pool[next_idx].id.clone())
}

/// Outcome of dispatching `/agent [name]`.
#[derive(Debug)]
pub(crate) enum AgentCommandOutcome {
    /// Open the interactive selector UI.
    Open(ChoicePicker),
    /// Requested agent matched: apply immediately.
    Apply { id: String },
    /// Requested agent did not match any available choice.
    Unknown {
        requested: String,
        available: Vec<String>,
    },
}

/// Dispatch `/agent [name]` against `agents` with `current` active agent id.
#[must_use]
pub(crate) fn agent_command(
    agents: &[AgentChoice],
    current: Option<&str>,
    args: &str,
) -> AgentCommandOutcome {
    let trimmed = args.trim();
    if trimmed.is_empty() {
        return AgentCommandOutcome::Open(ChoicePicker::agent(agents, current));
    }
    if let Some(matched) = agents.iter().find(|agent| {
        agent.id.eq_ignore_ascii_case(trimmed) || agent.label.eq_ignore_ascii_case(trimmed)
    }) {
        return AgentCommandOutcome::Apply {
            id: matched.id.clone(),
        };
    }
    AgentCommandOutcome::Unknown {
        requested: trimmed.to_string(),
        available: agents.iter().map(|agent| agent.id.clone()).collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cycles_primary_agents_with_wrap_around_and_skips_non_primary() {
        let mut agents = builtin_primary_agents();
        agents.push(AgentChoice {
            id: "explore".to_string(),
            label: "explore".to_string(),
            description: "Subagent".to_string(),
            mode: "subagent".to_string(),
        });
        assert_eq!(
            cycle_primary_agent(&agents, Some("build"), true),
            Some("plan".to_string())
        );
        assert_eq!(
            cycle_primary_agent(&agents, Some("plan"), true),
            Some("build".to_string())
        );
        assert_eq!(
            cycle_primary_agent(&agents, Some("build"), false),
            Some("plan".to_string())
        );
        assert_eq!(
            cycle_primary_agent(&agents, None, true),
            Some("plan".to_string())
        );
        assert_eq!(cycle_primary_agent(&[], None, true), None);
    }

    #[test]
    fn agent_command_opens_applies_and_reports_unknown() {
        let agents = builtin_primary_agents();
        assert!(matches!(
            agent_command(&agents, Some("build"), ""),
            AgentCommandOutcome::Open(_)
        ));
        assert!(matches!(
            agent_command(&agents, Some("build"), "PLAN"),
            AgentCommandOutcome::Apply { id } if id == "plan"
        ));
        assert!(matches!(
            agent_command(&agents, Some("build"), "nope"),
            AgentCommandOutcome::Unknown { requested, .. } if requested == "nope"
        ));
    }
}
