//! Phase P03 exit-gate compatibility tests verifying unchanged `.opencode/` fixtures
//! load cleanly across `resec-config`, `resec-core::agents`, and `resec-core::commands`.

use std::fs;
use std::path::{Path, PathBuf};

use resec_config::{discover_and_load, load_skills_from_dir, AgentModeConfig, DiscoveryOptions};
use resec_core::agents::AgentRegistry;
use resec_core::commands::CommandRegistry;
use tempfile::tempdir;

fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).expect("create fixture dir");
    for entry in fs::read_dir(src).expect("read fixture dir") {
        let entry = entry.expect("dir entry");
        let path = entry.path();
        let target = dst.join(entry.file_name());
        if path.is_dir() {
            copy_dir_recursive(&path, &target);
        } else {
            fs::copy(&path, &target).expect("copy fixture file");
        }
    }
}

fn fixture_opencode_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("opencode_compat")
        .join(".opencode")
}

fn assert_opencode_config(discovered: &resec_config::DiscoveredConfig) {
    assert!(
        discovered
            .roots
            .resec_dirs
            .iter()
            .any(|p| p.ends_with(".opencode")),
        "expected `.opencode` root to be discovered, got {:?}",
        discovered.roots.resec_dirs
    );
    assert_eq!(
        discovered
            .config
            .experimental
            .as_ref()
            .and_then(|exp| exp.part_rows),
        Some(true)
    );
    assert!(discovered.config.references.contains_key("effect"));
    assert!(discovered.config.references.contains_key("opencode-local"));
    assert_eq!(
        discovered
            .config
            .unknown
            .get("tools")
            .and_then(|val| val.get("github-pr-search"))
            .and_then(serde_json::Value::as_bool),
        Some(false)
    );
    assert!(
        discovered
            .warnings
            .iter()
            .any(|warn| warn.path == "$.tools"),
        "expected unknown-key warning for top-level `tools`, got {:?}",
        discovered.warnings
    );
}

fn assert_opencode_agents(discovered: &resec_config::DiscoveredConfig) {
    let agents = AgentRegistry::from_discovered(discovered, None).expect("build AgentRegistry");
    for builtin in [
        "build",
        "plan",
        "general",
        "explore",
        "compaction",
        "title",
        "summary",
    ] {
        assert!(
            agents.get(builtin).is_some(),
            "missing built-in `{builtin}`"
        );
    }

    let translator = agents
        .get("translator")
        .expect("load `.opencode/agent/translator.md`");
    assert_eq!(translator.mode, AgentModeConfig::Subagent);
    assert_eq!(
        translator
            .model
            .as_ref()
            .map(resec_config::ModelSelection::to_short_string)
            .as_deref(),
        Some("opencode/gpt-5.6-sol")
    );
    assert!(translator
        .description
        .as_deref()
        .is_some_and(|desc| !desc.trim().is_empty()));
    assert!(translator
        .system
        .as_deref()
        .is_some_and(|sys| sys.contains("professional translator")));
}

fn assert_opencode_commands_and_skills(
    discovered: &resec_config::DiscoveredConfig,
    proj: &Path,
    opencode_dst: &Path,
) {
    let commands =
        CommandRegistry::from_discovered(discovered, proj).expect("build CommandRegistry");
    let commit = commands
        .get("commit")
        .expect("load `.opencode/command/commit.md`");
    assert!(commit.subagent);
    assert_eq!(
        commit
            .model
            .as_ref()
            .map(resec_config::ModelSelection::to_short_string)
            .as_deref(),
        Some("opencode/kimi-k2.5")
    );
    assert!(commit
        .template
        .as_deref()
        .is_some_and(|tpl| tpl.contains("!`git diff`")));

    let skills = load_skills_from_dir(opencode_dst).expect("load `.opencode/skills`");
    let sample = skills.get("sample-skill").expect("load sample-skill");
    assert_eq!(sample.name, "sample-skill");
    assert!(sample
        .description
        .as_deref()
        .is_some_and(|desc| desc.contains("sample skill")));
    assert!(sample.content.contains("# Sample Skill"));
}

#[test]
fn real_opencode_directory_fixtures_load_unchanged() {
    let dir = tempdir().expect("tempdir");
    let proj = dir.path().join("project");
    fs::create_dir_all(proj.join(".git")).expect("create .git root");

    let opencode_dst = proj.join(".opencode");
    copy_dir_recursive(&fixture_opencode_root(), &opencode_dst);

    let opts = DiscoveryOptions::new(&proj)
        .with_include_system(false)
        .with_include_global(false);
    let discovered = discover_and_load(&opts).expect("discover unchanged .opencode fixtures");

    assert_opencode_config(&discovered);
    assert_opencode_agents(&discovered);
    assert_opencode_commands_and_skills(&discovered, &proj, &opencode_dst);
}
