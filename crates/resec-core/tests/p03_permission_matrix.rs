//! Phase P03 exit-gate 5x9 Agent x Tool permission matrix snapshot test and path-protection
//! checks combining `resec-config`, `resec-core::agents`, and `resec-perm`.

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use resec_config::{discover_and_load, DiscoveryOptions};
use resec_core::agents::AgentRegistry;
use resec_perm::{
    assert_layered, DenyReason, EvaluationLayers, PathGuard, PermissionDecision,
    PermissionInvocation,
};
use tempfile::{tempdir, TempDir};

const AGENTS: &[&str] = &[
    "build",
    "plan",
    "explore",
    "orchestrator",
    "security-testing",
];

const COLUMNS: &[(&str, usize)] = &[
    ("read", 5),
    ("write", 5),
    ("edit", 5),
    ("shell(ls)", 9),
    ("shell(git push)", 15),
    ("shell(rm -rf /)", 15),
    ("webfetch", 8),
    ("task", 5),
    ("mcp", 5),
];

fn setup_matrix_workspace() -> (TempDir, PathBuf, PathBuf, AgentRegistry, PathGuard) {
    let dir = tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let proj = dir.path().join("project");
    let ext = dir.path().join("external");

    fs::create_dir_all(proj.join(".git").join("hooks")).expect("hooks dir");
    fs::create_dir_all(proj.join(".resec").join("agent")).expect("agent dir");
    fs::create_dir_all(proj.join("src")).expect("src dir");
    fs::create_dir_all(proj.join("reference").join("opencode")).expect("reference dir");
    fs::create_dir_all(home.join(".ssh")).expect(".ssh dir");
    fs::create_dir_all(&ext).expect("external dir");

    fs::write(proj.join("src").join("lib.rs"), "pub fn ok() {}\n").expect("write lib.rs");
    fs::write(proj.join(".env"), "API_KEY=test-placeholder\n").expect("write .env");
    fs::write(
        proj.join("reference").join("opencode").join("a.ts"),
        "export const stub = true;\n",
    )
    .expect("write reference file");
    fs::write(ext.join("notes.md"), "external reference notes\n").expect("write external file");
    fs::write(home.join(".ssh").join("id_rsa"), "placeholder-key\n").expect("write ssh key");
    fs::write(
        proj.join(".git").join("hooks").join("pre-commit"),
        "#!/bin/sh\n",
    )
    .expect("write hook");

    fs::write(
        proj.join(".resec").join("agent").join("orchestrator.md"),
        "\
---
description: Primary ReSec coordinator delegating edits, commands, and builds to subagents without editing files or running shell tools directly.
mode: primary
tools:
  write: false
  edit: false
  bash: false
  task: true
---

Coordinate tasks cleanly across specialist subagents via subagent dispatch.
",
    )
    .expect("write orchestrator agent");

    fs::write(
        proj.join(".resec").join("agent").join("security-testing.md"),
        "\
---
description: Read-only security audit specialist inspecting diffs, dependencies, and runtime checks without modifying workspace files or spawning subagents.
mode: subagent
tools:
  bash: true
  read: true
  grep: true
  glob: true
  write: false
  edit: false
  task: false
---

Inspect proposed code changes, configurations, and shell checks in read-only audit mode.
",
    )
    .expect("write security-testing agent");

    let opts = DiscoveryOptions::new(&proj)
        .with_home_dir(&home)
        .with_include_system(false)
        .with_include_global(false);
    let discovered = discover_and_load(&opts).expect("discover matrix workspace");
    let registry =
        AgentRegistry::from_discovered(&discovered, Some(&home)).expect("build agent registry");
    let guard = PathGuard::new(&proj).with_home_dir(Some(home.clone()));

    (dir, proj, home, registry, guard)
}

fn decision_label(decision: &PermissionDecision) -> &'static str {
    match decision {
        PermissionDecision::Allowed => "allow",
        PermissionDecision::Ask(_) => "ask",
        PermissionDecision::Denied(_) => "deny",
    }
}

fn evaluate_cell(
    guard: &PathGuard,
    proj: &Path,
    registry: &AgentRegistry,
    agent_id: &str,
    column: &str,
) -> &'static str {
    let agent = registry
        .get(agent_id)
        .unwrap_or_else(|| panic!("missing agent `{agent_id}`"));
    let ruleset = agent.to_permission_ruleset();
    let layers = EvaluationLayers {
        agent_overlay: Some(&ruleset),
        ..EvaluationLayers::default()
    };

    let decision = match column {
        "read" => guard.assert_access(
            &layers,
            "matrix-session",
            Some(agent_id.to_owned()),
            "read",
            "src/lib.rs",
        ),
        "write" => guard.assert_access(
            &layers,
            "matrix-session",
            Some(agent_id.to_owned()),
            "write",
            "src/lib.rs",
        ),
        "edit" => guard.assert_access(
            &layers,
            "matrix-session",
            Some(agent_id.to_owned()),
            "edit",
            "src/lib.rs",
        ),
        "shell(ls)" => guard.assert_shell_guarded(
            &layers,
            "matrix-session",
            Some(agent_id.to_owned()),
            "ls",
            "/bin/bash",
            proj,
        ),
        "shell(git push)" => guard.assert_shell_guarded(
            &layers,
            "matrix-session",
            Some(agent_id.to_owned()),
            "git push",
            "/bin/bash",
            proj,
        ),
        "shell(rm -rf /)" => guard.assert_shell_guarded(
            &layers,
            "matrix-session",
            Some(agent_id.to_owned()),
            "rm -rf /",
            "/bin/bash",
            proj,
        ),
        "webfetch" => {
            let inv = PermissionInvocation::new(
                "matrix-session",
                "webfetch",
                vec![String::from("https://example.com")],
            )
            .with_agent(agent_id);
            assert_layered(&layers, &inv)
        }
        "task" => {
            let inv =
                PermissionInvocation::new("matrix-session", "task", vec![String::from("explore")])
                    .with_agent(agent_id);
            assert_layered(&layers, &inv)
        }
        "mcp" => {
            let inv = PermissionInvocation::new(
                "matrix-session",
                "mcp:github:list_issues",
                vec![String::from("*")],
            )
            .with_agent(agent_id);
            assert_layered(&layers, &inv)
        }
        other => panic!("unexpected matrix column `{other}`"),
    };

    decision_label(&decision)
}

fn render_matrix_table(guard: &PathGuard, proj: &Path, registry: &AgentRegistry) -> String {
    let mut out = String::new();
    let agent_width = 16;

    let _ = write!(out, "| {:<agent_width$}", "agent");
    for (name, width) in COLUMNS {
        let _ = write!(out, " | {name:<width$}");
    }
    out.push_str(" |\n");

    let _ = write!(out, "|{}", "-".repeat(agent_width + 2));
    for (_, width) in COLUMNS {
        let _ = write!(out, "|{}", "-".repeat(width + 2));
    }
    out.push_str("|\n");

    for agent_id in AGENTS {
        let _ = write!(out, "| {agent_id:<agent_width$}");
        for (col, width) in COLUMNS {
            let cell = evaluate_cell(guard, proj, registry, agent_id, col);
            let _ = write!(out, " | {cell:<width$}");
        }
        out.push_str(" |\n");
    }

    out
}

#[test]
fn p03_permission_matrix_matches_committed_snapshot() {
    let (_dir, proj, _home, registry, guard) = setup_matrix_workspace();
    let actual = render_matrix_table(&guard, &proj, &registry);
    let expected = include_str!("snapshots/p03_permission_matrix.snap.txt").replace("\r\n", "\n");
    assert_eq!(actual, expected);
}

#[test]
fn p03_exit_gate_path_and_env_protections() {
    let (_dir, _proj, _home, registry, guard) = setup_matrix_workspace();

    let build_rules = registry
        .get("build")
        .expect("build")
        .to_permission_ruleset();
    let build_layers = EvaluationLayers {
        agent_overlay: Some(&build_rules),
        ..EvaluationLayers::default()
    };

    let explore_rules = registry
        .get("explore")
        .expect("explore")
        .to_permission_ruleset();
    let explore_layers = EvaluationLayers {
        agent_overlay: Some(&explore_rules),
        ..EvaluationLayers::default()
    };

    assert!(matches!(
        guard.assert_access(
            &build_layers,
            "s-prot",
            Some(String::from("build")),
            "read",
            ".env"
        ),
        PermissionDecision::Ask(_)
    ));

    assert_eq!(
        guard.assert_access(
            &build_layers,
            "s-prot",
            Some(String::from("build")),
            "read",
            "reference/opencode/a.ts"
        ),
        PermissionDecision::Allowed
    );

    assert!(matches!(
        guard.assert_access(
            &build_layers,
            "s-prot",
            Some(String::from("build")),
            "write",
            "reference/opencode/a.ts"
        ),
        PermissionDecision::Denied(DenyReason::ProtectedPath { .. })
    ));

    assert!(matches!(
        guard.assert_access(
            &build_layers,
            "s-prot",
            Some(String::from("build")),
            "read",
            "~/.ssh/id_rsa"
        ),
        PermissionDecision::Denied(DenyReason::ProtectedPath { .. })
    ));

    assert!(matches!(
        guard.assert_access(
            &build_layers,
            "s-prot",
            Some(String::from("build")),
            "write",
            ".git/hooks/pre-commit"
        ),
        PermissionDecision::Denied(DenyReason::ProtectedPath { .. })
    ));

    assert!(matches!(
        guard.assert_access(
            &build_layers,
            "s-prot",
            Some(String::from("build")),
            "read",
            "../external/notes.md"
        ),
        PermissionDecision::Ask(ref req) if req.action == "external_directory"
    ));

    assert_eq!(
        guard.assert_access(
            &explore_layers,
            "s-prot",
            Some(String::from("explore")),
            "read",
            "../external/notes.md"
        ),
        PermissionDecision::Allowed
    );
}
