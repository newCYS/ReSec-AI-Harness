//! `resec prompt`: dump the fully-assembled effective system prompt with
//! its per-layer breakdown, without starting a session or a provider.

use resec_core::session_engine::context::{
    assemble_session_context_sync, AssembledSessionContext, SessionContextRequest,
};

use crate::config::get_agent_dir;

/// The command's parsed arguments.
#[derive(Debug, Default, PartialEq, Eq)]
struct PromptCommandArgs {
    agent: Option<String>,
    model: Option<String>,
    cwd: Option<String>,
    json: bool,
}

fn parse_args(args: &[String]) -> Result<PromptCommandArgs, String> {
    let mut parsed = PromptCommandArgs::default();
    let mut rest = args.iter();
    while let Some(arg) = rest.next() {
        match arg.as_str() {
            "--json" => parsed.json = true,
            "--agent" => {
                let Some(value) = rest.next() else {
                    return Err("--agent requires a value".to_string());
                };
                parsed.agent = Some(value.clone());
            }
            "--model" => {
                let Some(value) = rest.next() else {
                    return Err("--model requires a value".to_string());
                };
                parsed.model = Some(value.clone());
            }
            "--cwd" => {
                let Some(value) = rest.next() else {
                    return Err("--cwd requires a value".to_string());
                };
                parsed.cwd = Some(value.clone());
            }
            "--help" | "-h" => {
                return Err(String::new());
            }
            other => return Err(format!("unknown option {other:?}")),
        }
    }
    Ok(parsed)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GlobalConfigScope {
    IncludeGlobal,
    ProjectOnly,
}

/// Run the `prompt` command; returns the process exit code.
pub fn run_prompt_command(args: &[String]) -> i32 {
    let parsed = match parse_args(args) {
        Ok(parsed) => parsed,
        Err(help_request) if help_request.is_empty() => return 0,
        Err(error) => {
            eprintln!("Error: {error}");
            eprintln!("Run `resec help prompt` for usage.");
            return 1;
        }
    };
    let cwd = parsed
        .cwd
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    match assemble_context(
        &cwd,
        parsed.model.as_deref(),
        parsed.agent.as_deref(),
        GlobalConfigScope::IncludeGlobal,
    ) {
        Ok(assembled) => {
            for error in &assembled.warnings {
                eprintln!("Error: {error}");
            }
            if parsed.json {
                println!("{}", assembled.to_breakdown_json());
            } else {
                println!("{}", assembled.format_layer_breakdown_text());
            }
            0
        }
        Err(error) => {
            eprintln!("Error: {error:#}");
            1
        }
    }
}

/// Assemble system prompt breakdown for test inspection.
///
/// # Errors
/// Returns an error if settings or agent resources fail to resolve.
pub fn assemble_breakdown_for_test(
    cwd: &std::path::Path,
    model: Option<&str>,
) -> anyhow::Result<(resec_core::prompts::SystemPromptBreakdown, Vec<String>)> {
    let assembled = assemble_context(cwd, model, None, GlobalConfigScope::ProjectOnly)?;
    Ok((assembled.breakdown, assembled.warnings))
}

fn assemble_context(
    cwd: &std::path::Path,
    model: Option<&str>,
    agent: Option<&str>,
    scope: GlobalConfigScope,
) -> anyhow::Result<AssembledSessionContext> {
    let agent_dir = get_agent_dir();
    let mut request = SessionContextRequest::new(cwd, agent_dir);
    request.model_selector = model.map(str::to_string);
    request.role.agent_id = agent.map(str::to_string);
    request.role.can_spawn = true;
    request.include_global_config = matches!(scope, GlobalConfigScope::IncludeGlobal);
    assemble_session_context_sync(&request, None).map_err(anyhow::Error::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_flags() {
        let parsed = parse_args(&[
            "--agent".to_string(),
            "explore".to_string(),
            "--model".to_string(),
            "mock/mock-1".to_string(),
            "--json".to_string(),
            "--cwd".to_string(),
            "/w".to_string(),
        ])
        .unwrap();
        assert_eq!(parsed.agent.as_deref(), Some("explore"));
        assert_eq!(parsed.model.as_deref(), Some("mock/mock-1"));
        assert_eq!(parsed.cwd.as_deref(), Some("/w"));
        assert!(parsed.json);
        assert_eq!(
            parse_args(&["--bogus".to_string()]),
            Err("unknown option \"--bogus\"".to_string())
        );
        assert_eq!(
            parse_args(&["--agent".to_string()]),
            Err("--agent requires a value".to_string())
        );
        assert_eq!(
            parse_args(&["--model".to_string()]),
            Err("--model requires a value".to_string())
        );
    }

    #[test]
    fn help_request_prints_usage() {
        assert_eq!(run_prompt_command(&["--help".to_string()]), 0);
    }

    #[test]
    fn assembles_the_layered_prompt_for_a_directory() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join(".git")).unwrap();
        let (breakdown, errors) =
            assemble_breakdown_for_test(dir.path(), Some("mock/mock-1")).unwrap();
        assert!(errors.is_empty());
        assert!(breakdown.assembled.starts_with("# resec harness"));
        assert!(breakdown
            .assembled
            .contains("Recursive agent depth: 0 (root)"));
        assert!(breakdown
            .assembled
            .contains("Conversation log: not persisted"));
        // Every static segment sits inside the cached prefix.
        for segment in &breakdown.segments {
            let inside = breakdown
                .assembled
                .find(&segment.text)
                .is_some_and(|at| at < breakdown.cached_prefix_len);
            assert_eq!(
                inside,
                segment.kind == resec_core::prompts::SegmentKind::Static,
                "segment {} on the wrong side of the cache boundary",
                segment.name
            );
        }
    }

    #[test]
    fn assembles_agent_override_and_project_instructions() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join(".git")).unwrap();
        std::fs::write(dir.path().join("AGENTS.md"), "CLI prompt instruction line").unwrap();
        let assembled = assemble_context(
            dir.path(),
            None,
            Some("explore"),
            GlobalConfigScope::ProjectOnly,
        )
        .unwrap();
        assert_eq!(assembled.agent.id, "explore");
        assert!(assembled.system_prompt().contains("file search specialist"));
        assert!(assembled
            .system_prompt()
            .contains("CLI prompt instruction line"));
    }
}
