use std::fs;
use std::path::Path;

use resec_tools::diff::DiffStatus;
use tempfile::TempDir;

use super::objects::{self, TreeEntry};
use super::{
    format_revert_result, parse_revert_command, RevertCommand, RevertError, RevertMessageRole,
    RevertStore, RevertTurnRecord, StageMode,
};

fn separate_store() -> (TempDir, RevertStore) {
    let root = tempfile::tempdir().unwrap();
    let store = RevertStore::new(root.path().join("store"));
    (root, store)
}

fn write(path: &Path, text: &str) {
    fs::write(path, text).unwrap();
}

fn read(path: &Path) -> String {
    fs::read_to_string(path).unwrap()
}

#[cfg(unix)]
fn set_executable(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mut permissions = fs::metadata(path).unwrap().permissions();
    permissions.set_mode(permissions.mode() | 0o111);
    fs::set_permissions(path, permissions).unwrap();
}

#[cfg(not(unix))]
fn set_executable(_path: &Path) {}

#[cfg(unix)]
fn symlink_target(original: &Path, link: &Path) -> bool {
    std::os::unix::fs::symlink(original, link).is_ok()
}

#[cfg(windows)]
fn symlink_target(original: &Path, link: &Path) -> bool {
    std::os::windows::fs::symlink_file(original, link).is_ok()
}

#[cfg(not(any(unix, windows)))]
fn symlink_target(_original: &Path, _link: &Path) -> bool {
    false
}

#[cfg(windows)]
fn symlink_directory(original: &Path, link: &Path) -> bool {
    std::os::windows::fs::symlink_dir(original, link).is_ok()
}

#[cfg(not(windows))]
fn symlink_directory(original: &Path, link: &Path) -> bool {
    symlink_target(original, link)
}

#[test]
fn git_object_ids_and_manifest_round_trip() {
    assert_eq!(
        objects::blob_id(b"").as_str(),
        "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391"
    );
    assert_eq!(
        objects::blob_id(b"hello\n").as_str(),
        "ce013625030ba8dba906f756967f9e9ca394464a"
    );
    let entries = [TreeEntry {
        mode: "100644".to_string(),
        name: "hello.txt".to_string(),
        object: objects::blob_id(b"hello\n"),
    }];
    assert_eq!(
        objects::tree_id(&entries).unwrap().as_str(),
        "aaa96ced2d9a1c8e72c56b253a0e2fe78393feb7"
    );

    let worktree = tempfile::tempdir().unwrap();
    write(&worktree.path().join("note.txt"), "hello\n");
    let (_root, store) = separate_store();
    let captured = store.capture(worktree.path()).unwrap();
    let loaded = store.load(&captured.id).unwrap();
    assert_eq!(loaded.version, 1);
    assert_eq!(loaded.files, captured.files);
    assert_eq!(loaded.files[0].path, "note.txt");
}

#[test]
fn capture_mutate_restore_round_trip() {
    let worktree = tempfile::tempdir().unwrap();
    let (_root, store) = separate_store();
    let work = worktree.path();

    fs::create_dir(work.join(".git")).unwrap();
    write(&work.join(".git/config"), "secret");
    write(&work.join(".gitignore"), "ignored.log\n");
    write(&work.join("ignored.log"), "ignored");
    write(&work.join("a.txt"), "hello\n");
    write(&work.join("script.sh"), "#!/bin/sh\n");
    set_executable(&work.join("script.sh"));
    fs::create_dir(work.join("sub")).unwrap();
    let has_symlink = symlink_target(Path::new("a.txt"), &work.join("link"));
    let has_parent_link = symlink_target(Path::new("sub/../a.txt"), &work.join("parent_link"));
    write(&work.join(".stale.resec-revert-0000.tmp"), "junk");

    let snapshot = store.capture(work).unwrap();
    let paths: Vec<String> = snapshot
        .files
        .iter()
        .map(|file| file.path.clone())
        .collect();
    assert!(!paths.iter().any(|path| path == ".git/config"));
    assert!(!paths.iter().any(|path| path == "ignored.log"));
    assert!(!paths
        .iter()
        .any(|path| path == ".stale.resec-revert-0000.tmp"));
    assert!(paths.iter().any(|path| path == "a.txt"));
    assert!(paths.iter().any(|path| path == "script.sh"));
    if has_symlink {
        assert!(snapshot
            .files
            .iter()
            .any(|file| file.path == "link" && file.mode == super::SnapshotFileMode::Symlink));
    }
    if has_parent_link {
        assert!(snapshot.files.iter().any(
            |file| file.path == "parent_link" && file.mode == super::SnapshotFileMode::Symlink
        ));
    }
    if cfg!(unix) {
        assert!(snapshot.files.iter().any(
            |file| file.path == "script.sh" && file.mode == super::SnapshotFileMode::Executable
        ));
    }

    write(&work.join("a.txt"), "changed\n");
    fs::remove_file(work.join("script.sh")).unwrap();
    write(&work.join("new.txt"), "new\n");
    let mut restore_paths = paths;
    restore_paths.push("new.txt".to_string());
    let report = store.restore(work, &snapshot.id, &restore_paths).unwrap();

    assert_eq!(read(&work.join("a.txt")), "hello\n");
    assert!(work.join("script.sh").exists());
    assert!(!work.join("new.txt").exists());
    assert!(report.written.iter().any(|path| path == "a.txt"));
    assert!(report.written.iter().any(|path| path == "script.sh"));
    assert!(report.deleted.iter().any(|path| path == "new.txt"));
    if has_symlink {
        assert_eq!(read(&work.join("link")), "hello\n");
    }
    if has_parent_link {
        assert_eq!(read(&work.join("parent_link")), "hello\n");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(work.join("script.sh"))
            .unwrap()
            .permissions()
            .mode();
        assert_ne!(mode & 0o111, 0);
    }
}

#[test]
fn diff_reports_added_modified_deleted_and_binary() {
    let worktree = tempfile::tempdir().unwrap();
    let (_root, store) = separate_store();
    let work = worktree.path();

    write(&work.join("a.txt"), "one\n");
    write(&work.join("del.txt"), "gone\n");
    let first = store.capture(work).unwrap();

    write(&work.join("a.txt"), "two\n");
    fs::remove_file(work.join("del.txt")).unwrap();
    write(&work.join("added.txt"), "new\n");
    let second = store.capture(work).unwrap();

    let diffs = store.diff(&first.id, &second.id, &[]).unwrap();
    assert_eq!(diffs.len(), 3);
    let status = |file: &str| {
        diffs
            .iter()
            .find(|diff| diff.file == file)
            .map(|diff| diff.status)
    };
    assert_eq!(status("a.txt"), Some(DiffStatus::Modified));
    assert_eq!(status("del.txt"), Some(DiffStatus::Deleted));
    assert_eq!(status("added.txt"), Some(DiffStatus::Added));
    assert!(store.diff(&first.id, &first.id, &[]).unwrap().is_empty());

    fs::write(work.join("binary.bin"), [0xff, 0xfe, 0x00, 0x01]).unwrap();
    let third = store.capture(work).unwrap();
    let binary = store
        .diff(&second.id, &third.id, &["binary.bin".to_string()])
        .unwrap();
    assert_eq!(binary.len(), 1);
    assert_eq!(binary[0].status, DiffStatus::Added);
    assert_eq!(binary[0].patch, "");
}

#[test]
fn stage_clear_commit_lifecycle() {
    let worktree = tempfile::tempdir().unwrap();
    let (_root, store) = separate_store();
    let work = worktree.path();
    write(&work.join("x.txt"), "base\n");
    let base = store.capture(work).unwrap();
    write(&work.join("x.txt"), "agent\n");

    let turns = [
        RevertTurnRecord {
            message_id: "u1".to_string(),
            role: RevertMessageRole::User,
            start_snapshot: None,
            files: Vec::new(),
        },
        RevertTurnRecord {
            message_id: "a1".to_string(),
            role: RevertMessageRole::Assistant,
            start_snapshot: Some(base.id),
            files: vec!["x.txt".to_string()],
        },
    ];
    let staged = store
        .stage(work, "u1", &turns, StageMode::RestoreFiles)
        .unwrap();
    assert_eq!(read(&work.join("x.txt")), "base\n");
    assert_eq!(staged.files.len(), 1);
    assert_eq!(staged.files[0].status, DiffStatus::Modified);
    assert_eq!(staged.paths, vec!["x.txt".to_string()]);
    assert!(!staged.committed);

    assert!(matches!(
        store.stage(work, "u1", &turns, StageMode::RestoreFiles),
        Err(RevertError::AlreadyStaged { .. })
    ));
    let committed = store.commit().unwrap().unwrap();
    assert!(committed.committed);

    write(&work.join("x.txt"), "post-stage\n");
    let report = store.clear(work).unwrap().unwrap();
    assert_eq!(read(&work.join("x.txt")), "agent\n");
    assert!(report.written.iter().any(|path| path == "x.txt"));
    assert!(store.state().unwrap().is_none());

    assert!(matches!(
        store.stage(work, "missing", &turns, StageMode::RestoreFiles),
        Err(RevertError::UnknownMessageBoundary { .. })
    ));
    let original_only = store
        .stage(work, "u1", &turns, StageMode::OriginalOnly)
        .unwrap();
    assert!(original_only.files.is_empty());
    assert!(original_only.paths.is_empty());
    assert_eq!(read(&work.join("x.txt")), "agent\n");
    write(&work.join("x.txt"), "post-original-only\n");
    assert!(store.clear(work).unwrap().is_some());
    assert_eq!(read(&work.join("x.txt")), "post-original-only\n");
}

#[test]
fn undo_redo_ordering_and_commands() {
    let worktree = tempfile::tempdir().unwrap();
    let (root, store) = separate_store();
    let work = worktree.path();

    write(&work.join("v.txt"), "v0\n");
    let first = store.capture(work).unwrap();
    write(&work.join("v.txt"), "v1\n");
    let second = store.capture(work).unwrap();
    write(&work.join("v.txt"), "v2\n");
    let third = store.capture(work).unwrap();

    store.record_snapshot(first.id).unwrap();
    store.record_snapshot(second.id).unwrap();
    store.record_snapshot(third.id).unwrap();

    store.undo(work).unwrap();
    assert_eq!(read(&work.join("v.txt")), "v1\n");
    assert!(store.undo(work).is_ok());
    assert_eq!(read(&work.join("v.txt")), "v0\n");
    assert!(matches!(store.undo(work), Err(RevertError::EmptyStack)));

    let report = store.redo(work).unwrap();
    assert_eq!(read(&work.join("v.txt")), "v1\n");
    assert_eq!(report.written, vec!["v.txt".to_string()]);
    store.redo(work).unwrap();
    assert_eq!(read(&work.join("v.txt")), "v2\n");
    assert!(matches!(store.redo(work), Err(RevertError::EmptyStack)));

    let reloaded = RevertStore::new(root.path().join("store"));
    assert_eq!(reloaded.undo_stack().unwrap(), store.undo_stack().unwrap());

    assert_eq!(
        parse_revert_command(" /undo ").unwrap(),
        RevertCommand::Undo
    );
    assert_eq!(parse_revert_command("/redo").unwrap(), RevertCommand::Redo);
    assert!(parse_revert_command("undo").is_err());
    assert_eq!(
        format_revert_command_result(&report),
        "Redone: restored 1 file(s), deleted 0 file(s)"
    );
}

fn format_revert_command_result(report: &super::RestoreReport) -> String {
    format_revert_result(RevertCommand::Redo, report)
}

#[test]
fn restore_rejects_unsafe_paths() {
    let parent = tempfile::tempdir().unwrap();
    let work = parent.path().join("work");
    fs::create_dir(&work).unwrap();
    let outside = parent.path().join("outside");
    fs::create_dir(&outside).unwrap();
    write(&outside.join("secret.txt"), "outside");
    let store = RevertStore::new(parent.path().join("store"));

    for path in [
        "../outside/secret.txt",
        "/abs.txt",
        "C:\\abs.txt",
        "a/../b.txt",
    ] {
        assert!(store.validate_restore_path(&work, path).is_err(), "{path}");
    }
    assert!(store.validate_restore_path(&work, "ok/file.txt").is_ok());

    let escape = work.join("escape");
    if symlink_directory(&outside, &escape) {
        assert!(store
            .validate_restore_path(&work, "escape/secret.txt")
            .is_err());
        assert_eq!(read(&outside.join("secret.txt")), "outside");
    }
    assert!(store.validate_restore_path(&work, "bad\0path.txt").is_err());
}

#[test]
fn store_inside_worktree_rejected_without_creating_dir_and_new_snapshot_clears_redo() {
    let worktree = tempfile::tempdir().unwrap();
    let work = worktree.path();
    write(&work.join("file.txt"), "one\n");

    let inner_store_path = work.join("nested").join("shadow-store");
    let inner_store = RevertStore::new(&inner_store_path);
    assert!(matches!(
        inner_store.capture(work),
        Err(RevertError::StoreInsideWorktree { .. })
    ));
    assert!(!work.join("nested").exists());

    let store_dir = tempfile::tempdir().unwrap();
    let store = RevertStore::new(store_dir.path().join("store"));
    let s1 = store.capture(work).unwrap();
    store.record_snapshot(s1.id.clone()).unwrap();

    write(&work.join("file.txt"), "two\n");
    let s2 = store.capture(work).unwrap();
    store.record_snapshot(s2.id).unwrap();

    store.undo(work).unwrap();
    assert_eq!(store.undo_stack().unwrap().redo.len(), 1);

    write(&work.join("file.txt"), "three\n");
    let s3 = store.capture(work).unwrap();
    let stack = store.record_snapshot(s3.id).unwrap();
    assert!(stack.redo.is_empty());
    assert!(matches!(store.redo(work), Err(RevertError::EmptyStack)));

    // UTF-8 valid prefix + NUL byte must be classified as binary (empty patch).
    fs::write(work.join("nul_bin.dat"), b"hello\0world").unwrap();
    let s4 = store.capture(work).unwrap();
    let diffs = store.diff(&s1.id, &s4.id, &[]).unwrap();
    let nul_diff = diffs.iter().find(|d| d.file == "nul_bin.dat").unwrap();
    assert!(nul_diff.patch.is_empty());
}
