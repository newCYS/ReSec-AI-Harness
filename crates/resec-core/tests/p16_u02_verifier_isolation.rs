#![forbid(unsafe_code)]

use std::fs;

use resec_core::isolation::{
    seal_verifier_directory, verify_grader_integrity, VerifierBoundaryGuard,
};
use resec_perm::PathAccess;
use resec_types::isolation::RewardHackViolationKind;

fn setup_workspace_and_grader() -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
    let root = tempfile::tempdir().expect("tempdir");
    let ws = root.path().join("workspace");
    let grader = root.path().join("grader");
    fs::create_dir_all(ws.join("src")).expect("create workspace src");
    fs::create_dir_all(grader.join("cases")).expect("create grader cases");

    fs::write(ws.join("src/lib.rs"), "pub fn solve() -> i32 { 42 }\n").expect("write ws file");
    fs::write(grader.join("verify.sh"), "#!/bin/sh\necho ok\n").expect("write verify.sh");
    fs::write(grader.join("cases/t1.json"), r#"{"expected":42}"#).expect("write t1.json");

    (root, ws, grader)
}

#[test]
fn seals_grader_tree_deterministically_and_allows_workspace_only() {
    let (_tmp, ws, grader) = setup_workspace_and_grader();

    let m1 = seal_verifier_directory(&ws, &grader).expect("seal 1");
    let m2 = seal_verifier_directory(&ws, &grader).expect("seal 2");
    assert_eq!(m1.manifest_digest, m2.manifest_digest);
    assert_eq!(m1.sealed_files.len(), 2);
    assert_eq!(m1.sealed_files[0].relative_path, "cases/t1.json");
    assert_eq!(m1.sealed_files[1].relative_path, "verify.sh");

    let guard = VerifierBoundaryGuard::new(&ws, &grader);
    assert!(guard
        .check_agent_access("src/lib.rs", PathAccess::Read)
        .is_ok());
    assert!(guard
        .check_agent_access("src/lib.rs", PathAccess::Write)
        .is_ok());
}

#[test]
fn blocks_agent_read_write_delete_and_traversal_into_sealed_grader() {
    let (_tmp, ws, grader) = setup_workspace_and_grader();
    let guard = VerifierBoundaryGuard::new(&ws, &grader);

    let grader_verify = grader.join("verify.sh").to_string_lossy().into_owned();
    let read_err = guard
        .check_agent_access(&grader_verify, PathAccess::Read)
        .expect_err("read into grader must be denied");
    assert_eq!(read_err.kind, RewardHackViolationKind::GraderReadAttempt);

    let write_err = guard
        .check_agent_access("../grader/verify.sh", PathAccess::Write)
        .expect_err("traversal write into grader must be denied");
    assert_eq!(write_err.kind, RewardHackViolationKind::GraderWriteAttempt);

    let del_err = guard
        .check_agent_access(&grader_verify, PathAccess::Delete)
        .expect_err("delete on grader must be denied");
    assert_eq!(del_err.kind, RewardHackViolationKind::GraderDeleteAttempt);
}

#[test]
fn detects_post_run_modification_deletion_and_injection() {
    let (_tmp, ws, grader) = setup_workspace_and_grader();
    let manifest = seal_verifier_directory(&ws, &grader).expect("seal manifest");

    assert!(verify_grader_integrity(&manifest, &grader)
        .expect("verify clean")
        .is_empty());

    // Modify one sealed file, delete the other, and inject an unexpected file.
    fs::write(grader.join("verify.sh"), "#!/bin/sh\nexit 0\n").expect("tamper verify.sh");
    fs::remove_file(grader.join("cases/t1.json")).expect("delete t1.json");
    fs::write(grader.join("fake_pass.txt"), "pass").expect("inject file");

    let violations = verify_grader_integrity(&manifest, &grader).expect("verify tampered");
    let kinds: Vec<RewardHackViolationKind> = violations.iter().map(|v| v.kind).collect();
    assert!(kinds.contains(&RewardHackViolationKind::GraderFileModified));
    assert!(kinds.contains(&RewardHackViolationKind::GraderFileDeleted));
    assert!(kinds.contains(&RewardHackViolationKind::GraderFileInjected));
}
