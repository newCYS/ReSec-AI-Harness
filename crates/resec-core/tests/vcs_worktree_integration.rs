//! Cross-platform integration tests for `resec_core::vcs` and `resec_core::worktree`.

use std::path::Path;
use std::time::Duration;

use resec_config::WorktreeConfig;
use resec_core::vcs::{vcs_diff, vcs_info, vcs_snapshot, vcs_status, VcsError};
use resec_core::worktree::{
    create_worktree, list_worktrees, remove_worktree, reset_worktree,
    resolve_managed_worktrees_root, sanitize_worktree_slug, CreateWorktreeOptions, WorktreeError,
};
use resec_sandbox::process::{Process, StdinMode};

fn run_git_test_cmd(cwd: &Path, args: &[&str]) -> String {
    let output = Process::new("git")
        .args(args)
        .cwd(cwd)
        .stdin(StdinMode::Closed)
        .env("GIT_TERMINAL_PROMPT", "0")
        .timeout(Duration::from_secs(15))
        .run_checked()
        .unwrap_or_else(|err| panic!("git {} failed: {err}", args.join(" ")));
    output.stdout_text()
}

fn init_committed_repo(repo_dir: &Path) {
    run_git_test_cmd(repo_dir, &["init", "-b", "main"]);
    std::fs::write(repo_dir.join("README.md"), "initial\n").expect("write README.md");
    std::fs::write(repo_dir.join("rename_me.txt"), "rename target\n").expect("write rename_me.txt");
    run_git_test_cmd(repo_dir, &["add", "README.md", "rename_me.txt"]);
    run_git_test_cmd(
        repo_dir,
        &[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "commit",
            "-m",
            "initial commit",
        ],
    );
}

#[tokio::test]
async fn vcs_inspects_non_git_unborn_committed_detached_status_and_diff() {
    let dir = tempfile::TempDir::new().expect("tempdir");
    let non_git = dir.path().join("plain");
    std::fs::create_dir_all(&non_git).expect("mkdir plain");

    let plain_info = vcs_info(&non_git).await.expect("vcs_info plain");
    assert!(!plain_info.is_git);
    assert!(plain_info.root.is_none());
    assert!(vcs_status(&non_git)
        .await
        .is_err_and(|e| matches!(e, VcsError::NotAGitRepo(_))));

    let repo = dir.path().join("repo");
    std::fs::create_dir_all(&repo).expect("mkdir repo");
    run_git_test_cmd(&repo, &["init", "-b", "main"]);

    let unborn = vcs_info(&repo).await.expect("unborn info");
    assert!(unborn.is_git);
    assert_eq!(unborn.branch.as_deref(), Some("main"));
    assert!(unborn.head.is_none());
    assert!(!unborn.detached);

    init_committed_repo(&repo);
    let committed = vcs_info(&repo).await.expect("committed info");
    assert!(committed.is_git);
    assert_eq!(committed.branch.as_deref(), Some("main"));
    let head_sha = committed.head.clone().expect("head sha");
    assert!(!committed.detached);

    // Stage a rename, modify README in worktree, and add an untracked file.
    run_git_test_cmd(&repo, &["mv", "rename_me.txt", "renamed.txt"]);
    std::fs::write(repo.join("README.md"), "updated content\n").expect("update README");
    std::fs::write(repo.join("scratch.log"), "untracked\n").expect("write scratch");

    let snap = vcs_snapshot(&repo).await.expect("snapshot");
    assert!(snap
        .status
        .iter()
        .any(|s| s.path == "renamed.txt" && s.orig_path.as_deref() == Some("rename_me.txt")));
    assert!(snap
        .status
        .iter()
        .any(|s| s.path == "README.md" && s.worktree_status == "M"));
    assert!(snap
        .status
        .iter()
        .any(|s| s.path == "scratch.log" && s.untracked));

    let unstaged = vcs_diff(&repo, false).await.expect("unstaged diff");
    assert!(unstaged.contains("updated content"));
    let staged = vcs_diff(&repo, true).await.expect("staged diff");
    assert!(staged.contains("renamed.txt"));

    // Detached HEAD inspection.
    run_git_test_cmd(&repo, &["checkout", "--detach", &head_sha]);
    let detached = vcs_info(&repo).await.expect("detached info");
    assert!(detached.is_git);
    assert!(detached.detached);
    assert!(detached.branch.is_none());
    assert_eq!(detached.head.as_deref(), Some(head_sha.as_str()));
}

#[tokio::test]
async fn worktree_lifecycle_enforces_containment_start_command_reset_and_remove() {
    assert!(sanitize_worktree_slug("../escape").is_err());
    assert!(sanitize_worktree_slug(".hidden").is_err());
    assert!(sanitize_worktree_slug("trail.").is_err());
    assert!(sanitize_worktree_slug("bad/name").is_err());
    assert!(resec_core::worktree::validate_branch_name("feat.lock/sub").is_err());

    let dir = tempfile::TempDir::new().expect("tempdir");
    let repo = dir.path().join("repo");
    let agent_dir = dir.path().join("agent");
    let external = dir.path().join("external_wt");
    std::fs::create_dir_all(&repo).expect("mkdir repo");
    std::fs::create_dir_all(&agent_dir).expect("mkdir agent_dir");
    init_committed_repo(&repo);

    let custom_dir = dir.path().join("custom-wt-root");
    let cfg = WorktreeConfig {
        directory: Some(custom_dir.to_string_lossy().into_owned()),
    };
    let managed_root =
        resolve_managed_worktrees_root(&repo, &agent_dir, Some(&cfg)).expect("managed root");
    assert!(managed_root.starts_with(&custom_dir));

    // Create a managed worktree with a start command touching a file inside the new worktree.
    let created = create_worktree(
        &repo,
        &agent_dir,
        Some(&cfg),
        &CreateWorktreeOptions {
            name: "Feat-One".to_string(),
            branch: None,
            start_command: Some("echo bootstrapped > bootstrap.txt".to_string()),
        },
    )
    .await
    .expect("create worktree");
    assert_eq!(created.start_command_exit_code, Some(0));
    assert!(created.worktree.is_managed);
    assert!(!created.worktree.is_main);
    assert_eq!(created.worktree.branch.as_deref(), Some("resec/feat-one"));
    assert!(created.worktree.path.join("bootstrap.txt").is_file());

    // Create an external worktree outside managed_root and verify containment refuses remove/reset.
    let ext_str = external.to_string_lossy().into_owned();
    run_git_test_cmd(&repo, &["worktree", "add", "-b", "ext-branch", &ext_str]);

    let listed = list_worktrees(&repo, &agent_dir, Some(&cfg))
        .await
        .expect("list worktrees");
    assert_eq!(listed.len(), 3);
    assert!(listed.iter().any(|w| w.is_main));
    assert!(listed.iter().any(|w| w.is_managed));
    assert!(listed.iter().any(|w| !w.is_main && !w.is_managed));

    assert!(remove_worktree(&repo, &agent_dir, Some(&cfg), &repo, false)
        .await
        .is_err_and(|e| matches!(e, WorktreeError::CannotModifyMainWorktree(_))));
    assert!(
        remove_worktree(&repo, &agent_dir, Some(&cfg), &external, false)
            .await
            .is_err_and(|e| matches!(e, WorktreeError::UnmanagedTarget(_)))
    );
    assert!(reset_worktree(&repo, &agent_dir, Some(&cfg), &external)
        .await
        .is_err_and(|e| matches!(e, WorktreeError::UnmanagedTarget(_))));

    // Modify tracked & untracked state inside managed worktree, then reset.
    std::fs::write(created.worktree.path.join("README.md"), "dirty\n").expect("dirty readme");
    let reset_wt = reset_worktree(&repo, &agent_dir, Some(&cfg), &created.worktree.path)
        .await
        .expect("reset worktree");
    assert_eq!(
        std::fs::read_to_string(reset_wt.path.join("README.md"))
            .expect("read README")
            .trim(),
        "initial"
    );
    assert!(!reset_wt.path.join("bootstrap.txt").exists());

    // Cleanly remove managed worktree.
    remove_worktree(&repo, &agent_dir, Some(&cfg), &created.worktree.path, false)
        .await
        .expect("remove managed worktree");
    let after = list_worktrees(&repo, &agent_dir, Some(&cfg))
        .await
        .expect("list after remove");
    assert_eq!(after.len(), 2);
}
