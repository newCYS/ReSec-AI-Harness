//! Execution mode selection (`classic` vs `rlm`), RLM tool filtering,
//! system-prompt folding instructions, and dedicated RLM profile builder.

use std::fmt;
use std::str::FromStr;

use resec_types::ai::PYTHON_TOOL_NAME;
use serde::{Deserialize, Serialize};

use crate::agents::AgentInfo;

/// Session execution mode controlling tool surface and RLM prompt discipline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExecutionMode {
    #[default]
    Classic,
    Rlm,
}

impl ExecutionMode {
    /// Canonical lowercase mode identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Classic => "classic",
            Self::Rlm => "rlm",
        }
    }
}

impl fmt::Display for ExecutionMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ExecutionMode {
    type Err = String;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "classic" => Ok(Self::Classic),
            "rlm" => Ok(Self::Rlm),
            other => Err(format!(
                "Unknown execution mode '{other}'. Usage: /mode [classic|rlm]"
            )),
        }
    }
}

/// Parse `/mode [classic|rlm]` arguments (`None` queries the active mode).
///
/// # Errors
///
/// Returns a user-facing usage error when an unknown mode name is passed.
pub fn parse_mode_command_args(args: &str) -> Result<Option<ExecutionMode>, String> {
    let trimmed = args.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    trimmed.parse().map(Some)
}

const RLM_ALLOWED_META_TOOLS: [&str; 9] = [
    PYTHON_TOOL_NAME,
    "question",
    "todowrite",
    "todoread",
    "skill",
    "task",
    "agent_message",
    "websearch",
    "webfetch",
];

const RLM_CLASSIC_ONLY_TOOLS: [&str; 9] = [
    "read",
    "write",
    "edit",
    "multiedit",
    "patch",
    "glob",
    "grep",
    "ls",
    "bash",
];

const RLM_MODE_SYSTEM_ADDENDUM: &str = "\
<rlm-mode>
You are running in Recursive Language Model (`rlm`) execution mode.
- Keep main-context token growth minimal: never dump large files or raw tool outputs directly into main conversation history.
- Use `python_repl` as your primary programmatic workspace (`rlm.bash`, file scanning, chunked parsing, and bounded summaries).
- Delegate recursive or parallelizable slices via `await rlm.spawn(..., name=\"...\")`, coordinate with `agent_message`, and fold results back compactly.
</rlm-mode>";

/// Dedicated RLM agent profile (kept separate from `Tab`-cycled `build`/`plan`
/// primaries so default navigation stays unchanged).
#[must_use]
pub fn rlm_agent_profile() -> AgentInfo {
    let mut profile = AgentInfo::default_custom("rlm");
    profile.name = "RLM".to_string();
    profile.description = Some(
        "Recursive Language Model workspace profile centered on python_repl and subagent delegation."
            .to_string(),
    );
    profile.system = Some(RLM_MODE_SYSTEM_ADDENDUM.to_string());
    profile.tools.insert(PYTHON_TOOL_NAME.to_string(), true);
    profile
}

/// Filter tool identifiers for the requested [`ExecutionMode`].
///
/// `Classic` preserves all supplied tools in order. `Rlm` keeps `python_repl`
/// and coordination/meta tools (`RLM_ALLOWED_META_TOOLS`) plus any non-classic
/// custom tools while dropping classic per-file/shell flood tools.
#[must_use]
pub fn filter_tool_names_for_mode<'a, I>(mode: ExecutionMode, tool_names: I) -> Vec<String>
where
    I: IntoIterator<Item = &'a str>,
{
    match mode {
        ExecutionMode::Classic => tool_names.into_iter().map(str::to_string).collect(),
        ExecutionMode::Rlm => tool_names
            .into_iter()
            .filter(|name| {
                RLM_ALLOWED_META_TOOLS.contains(name) || !RLM_CLASSIC_ONLY_TOOLS.contains(name)
            })
            .map(str::to_string)
            .collect(),
    }
}

/// Fold the RLM mode instructions onto `base_prompt` when [`ExecutionMode::Rlm`]
/// is active; returns `base_prompt` unchanged in [`ExecutionMode::Classic`].
#[must_use]
pub fn build_rlm_system_prompt(base_prompt: &str, mode: ExecutionMode) -> String {
    match mode {
        ExecutionMode::Classic => base_prompt.to_string(),
        ExecutionMode::Rlm => {
            if base_prompt.contains("<rlm-mode>") {
                return base_prompt.to_string();
            }
            if base_prompt.trim().is_empty() {
                RLM_MODE_SYSTEM_ADDENDUM.to_string()
            } else {
                format!("{base_prompt}\n\n{RLM_MODE_SYSTEM_ADDENDUM}")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mode_parsing_round_trips() {
        assert_eq!(ExecutionMode::default(), ExecutionMode::Classic);
        assert_eq!(parse_mode_command_args("").unwrap(), None);
        assert_eq!(
            parse_mode_command_args("  RLM ").unwrap(),
            Some(ExecutionMode::Rlm)
        );
        assert_eq!(
            parse_mode_command_args("classic").unwrap(),
            Some(ExecutionMode::Classic)
        );
        assert!(parse_mode_command_args("bogus").is_err());
    }

    #[test]
    fn rlm_mode_filters_classic_flood_tools_and_folds_prompt() {
        let tools = [
            "read",
            "write",
            "edit",
            "grep",
            "glob",
            "bash",
            "python_repl",
            "agent_message",
            "skill",
        ];
        assert_eq!(
            filter_tool_names_for_mode(ExecutionMode::Classic, tools).len(),
            tools.len()
        );
        assert_eq!(
            filter_tool_names_for_mode(ExecutionMode::Rlm, tools),
            vec!["python_repl", "agent_message", "skill"]
        );

        assert_eq!(
            build_rlm_system_prompt("base", ExecutionMode::Classic),
            "base"
        );
        let folded = build_rlm_system_prompt("base", ExecutionMode::Rlm);
        assert!(folded.contains("base"));
        assert!(folded.contains("<rlm-mode>"));
        assert_eq!(build_rlm_system_prompt(&folded, ExecutionMode::Rlm), folded);
    }
}
