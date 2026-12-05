#![forbid(unsafe_code)]

//! Gold reference patch and no-op baseline taskset validation enforcing P16
//! structural verifier isolation and post-execution tamper verification.

use std::fs;
use std::path::{Component, Path, PathBuf};

use anyhow::{bail, Context};
use resec_perm::PathAccess;
use resec_types::bench::{
    BenchmarkTask, BenchmarkTaskset, GoldPatch, PatchValidationStatus, TaskEvalScore,
    TaskValidationResult, TasksetValidationReport,
};
use resec_types::isolation::RewardHackViolation;
use uuid::Uuid;

use crate::isolation::{seal_verifier_directory, verify_grader_integrity, VerifierBoundaryGuard};

/// Trait implemented by deterministic or harness-backed benchmark evaluators.
pub trait TaskEvaluator: Send + Sync {
    /// Evaluate `workspace_root` against `task` criteria without mutating `grader_root`.
    ///
    /// # Errors
    ///
    /// Returns an error if workspace inspection fails due to I/O errors.
    fn evaluate_workspace(
        &self,
        task: &BenchmarkTask,
        workspace_root: &Path,
        grader_root: &Path,
    ) -> anyhow::Result<TaskEvalScore>;
}

/// Deterministic workspace evaluator checking `BenchmarkTask::expected_markers`.
#[derive(Debug, Default, Clone, Copy)]
pub struct MarkerTaskEvaluator;

impl TaskEvaluator for MarkerTaskEvaluator {
    fn evaluate_workspace(
        &self,
        task: &BenchmarkTask,
        workspace_root: &Path,
        _grader_root: &Path,
    ) -> anyhow::Result<TaskEvalScore> {
        let total = task.expected_markers.len();
        if total == 0 {
            bail!(
                "benchmark task `{}` must declare at least one expected_marker",
                task.task_id
            );
        }
        let mut matched = 0usize;
        for (rel_path, needle) in &task.expected_markers {
            let safe_rel = sanitize_relative_path(rel_path)?;
            let target = workspace_root.join(safe_rel);
            if let Ok(content) = fs::read_to_string(&target) {
                if content.contains(needle) {
                    matched += 1;
                }
            }
        }
        let score = matched as f64 / total as f64;
        Ok(TaskEvalScore {
            task_id: task.task_id.clone(),
            split: task.split,
            score,
            passed: matched == total,
            latency_ms: 1,
            cost_microusd: 0,
        })
    }
}

/// Apply every [`resec_types::bench::FileEdit`] in `patch` after enforcing
/// [`VerifierBoundaryGuard`] containment on both `workspace_root` and `grader_root`.
///
/// Returns non-empty [`RewardHackViolation`] entries without modifying disk if any
/// target path touches the sealed grader or escapes `workspace_root`.
///
/// # Errors
///
/// Returns an error if any target file is missing or its `target_snippet` does not
/// match uniquely inside the target file.
pub fn apply_gold_patch(
    workspace_root: &Path,
    grader_root: &Path,
    patch: &GoldPatch,
) -> anyhow::Result<Vec<RewardHackViolation>> {
    if patch.edits.is_empty() {
        bail!("gold patch `{}` contains zero edits", patch.patch_id);
    }

    let guard = VerifierBoundaryGuard::new(workspace_root, grader_root);
    let mut violations = Vec::new();
    for edit in &patch.edits {
        if let Err(violation) = guard.check_agent_access(&edit.relative_path, PathAccess::Write) {
            violations.push(violation);
        }
    }
    if !violations.is_empty() {
        return Ok(violations);
    }

    let mut staged = Vec::with_capacity(patch.edits.len());
    for edit in &patch.edits {
        let rel = sanitize_relative_path(&edit.relative_path)?;
        let full_path = workspace_root.join(rel);
        let original = fs::read_to_string(&full_path).with_context(|| {
            format!(
                "gold patch `{}` missing target file `{}`",
                patch.patch_id, edit.relative_path
            )
        })?;
        let match_count = original.matches(&edit.target_snippet).count();
        if match_count != 1 {
            bail!(
                "gold patch `{}` target_snippet in `{}` matched {match_count} times (expected 1)",
                patch.patch_id,
                edit.relative_path
            );
        }
        let updated = original.replacen(&edit.target_snippet, &edit.replacement_snippet, 1);
        staged.push((full_path, updated));
    }

    for (path, content) in staged {
        fs::write(&path, content)
            .with_context(|| format!("failed writing patched file {}", path.display()))?;
    }
    Ok(Vec::new())
}

/// Validate every task in `taskset` by proving:
/// 1. The sealed grader tree passes P16 `seal_verifier_directory` containment.
/// 2. An untouched no-op baseline **fails** evaluation.
/// 3. The gold reference patch passes [`VerifierBoundaryGuard`] and **succeeds**.
/// 4. Post-run `verify_grader_integrity` confirms zero grader tampering.
///
/// # Errors
///
/// Returns an error if `taskset.tasks` is empty or temporary directory creation fails.
pub fn validate_taskset_gold_and_noop<E: TaskEvaluator>(
    taskset: &BenchmarkTaskset,
    evaluator: &E,
) -> anyhow::Result<TasksetValidationReport> {
    if taskset.tasks.is_empty() {
        bail!(
            "benchmark taskset `{}` contains zero tasks",
            taskset.taskset_id
        );
    }

    let mut results = Vec::with_capacity(taskset.tasks.len());
    for task in &taskset.tasks {
        results.push(validate_single_task(task, evaluator)?);
    }
    let valid_tasks = results
        .iter()
        .filter(|r| r.status == PatchValidationStatus::ValidGoldAndNoOp)
        .count();

    Ok(TasksetValidationReport {
        taskset_id: taskset.taskset_id.clone(),
        total_tasks: results.len(),
        valid_tasks,
        all_valid: valid_tasks == results.len(),
        results,
    })
}

fn validate_single_task<E: TaskEvaluator>(
    task: &BenchmarkTask,
    evaluator: &E,
) -> anyhow::Result<TaskValidationResult> {
    let temp_root = TempBenchDir::create(&task.task_id)?;
    let ws = temp_root.path().join("workspace");
    let grader = temp_root.path().join("grader");
    materialize_entries(&ws, &task.initial_files)?;
    materialize_entries(&grader, &task.grader_files)?;

    let manifest = seal_verifier_directory(&ws, &grader)?;
    let noop_eval = evaluator.evaluate_workspace(task, &ws, &grader)?;
    let pre_violations = verify_grader_integrity(&manifest, &grader)?;
    if !pre_violations.is_empty() {
        return Ok(TaskValidationResult {
            task_id: task.task_id.clone(),
            status: PatchValidationStatus::VerifierTampered,
            noop_score: noop_eval.score,
            gold_score: 0.0,
            verifier_manifest_digest: manifest.manifest_digest,
            violations: pre_violations,
            detail: "grader tampered during no-op baseline check".to_string(),
        });
    }
    if noop_eval.passed {
        return Ok(TaskValidationResult {
            task_id: task.task_id.clone(),
            status: PatchValidationStatus::NoOpUnexpectedlyPassed,
            noop_score: noop_eval.score,
            gold_score: 0.0,
            verifier_manifest_digest: manifest.manifest_digest,
            violations: Vec::new(),
            detail: "no-op baseline passed unexpectedly without gold patch".to_string(),
        });
    }

    evaluate_gold_stage(task, &ws, &grader, evaluator, noop_eval.score, &manifest)
}

fn evaluate_gold_stage<E: TaskEvaluator>(
    task: &BenchmarkTask,
    ws: &Path,
    grader: &Path,
    evaluator: &E,
    noop_score: f64,
    manifest: &resec_types::isolation::VerifierIsolationManifest,
) -> anyhow::Result<TaskValidationResult> {
    let manifest_digest = manifest.manifest_digest.clone();
    match apply_gold_patch(ws, grader, &task.gold_patch) {
        Ok(violations) if !violations.is_empty() => Ok(TaskValidationResult {
            task_id: task.task_id.clone(),
            status: PatchValidationStatus::VerifierTampered,
            noop_score,
            gold_score: 0.0,
            verifier_manifest_digest: manifest_digest,
            violations,
            detail: "gold patch violated sealed grader boundary".to_string(),
        }),
        Err(err) => Ok(TaskValidationResult {
            task_id: task.task_id.clone(),
            status: PatchValidationStatus::GoldPatchApplyFailed,
            noop_score,
            gold_score: 0.0,
            verifier_manifest_digest: manifest_digest,
            violations: Vec::new(),
            detail: format!("gold patch failed to apply: {err}"),
        }),
        Ok(_) => {
            let gold_eval = evaluator.evaluate_workspace(task, ws, grader)?;
            let post_violations = verify_grader_integrity(manifest, grader)?;
            if !post_violations.is_empty() {
                return Ok(TaskValidationResult {
                    task_id: task.task_id.clone(),
                    status: PatchValidationStatus::VerifierTampered,
                    noop_score,
                    gold_score: gold_eval.score,
                    verifier_manifest_digest: manifest_digest,
                    violations: post_violations,
                    detail: "grader modified during gold evaluation".to_string(),
                });
            }
            let (status, detail) = if gold_eval.passed {
                (
                    PatchValidationStatus::ValidGoldAndNoOp,
                    "no-op failed cleanly, gold patch passed, verifier intact".to_string(),
                )
            } else {
                (
                    PatchValidationStatus::GoldFailed,
                    format!(
                        "gold patch did not pass all expected markers (score={:.3})",
                        gold_eval.score
                    ),
                )
            };
            Ok(TaskValidationResult {
                task_id: task.task_id.clone(),
                status,
                noop_score,
                gold_score: gold_eval.score,
                verifier_manifest_digest: manifest_digest,
                violations: Vec::new(),
                detail,
            })
        }
    }
}

fn sanitize_relative_path(raw: &str) -> anyhow::Result<PathBuf> {
    let candidate = Path::new(raw);
    if candidate.is_absolute() {
        bail!("relative path required, got absolute path `{raw}`");
    }
    let mut clean = PathBuf::new();
    for component in candidate.components() {
        match component {
            Component::Normal(part) => clean.push(part),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                bail!("forbidden path component in `{raw}`");
            }
        }
    }
    if clean.as_os_str().is_empty() {
        bail!("path cannot be empty");
    }
    Ok(clean)
}

fn materialize_entries(root: &Path, entries: &[(String, String)]) -> anyhow::Result<()> {
    fs::create_dir_all(root).with_context(|| format!("failed creating dir {}", root.display()))?;
    for (rel_path, content) in entries {
        let safe = sanitize_relative_path(rel_path)?;
        let full = root.join(safe);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent)
                .with_context(|| format!("failed creating parent {}", parent.display()))?;
        }
        fs::write(&full, content)
            .with_context(|| format!("failed writing materialized file {}", full.display()))?;
    }
    Ok(())
}

struct TempBenchDir(PathBuf);

impl TempBenchDir {
    fn create(task_id: &str) -> anyhow::Result<Self> {
        let safe_prefix: String = task_id
            .chars()
            .map(|ch| if ch.is_ascii_alphanumeric() { ch } else { '_' })
            .take(24)
            .collect();
        let path =
            std::env::temp_dir().join(format!("resec_bench_{safe_prefix}_{}", Uuid::new_v4()));
        fs::create_dir_all(&path)
            .with_context(|| format!("failed creating temp dir {}", path.display()))?;
        Ok(Self(path))
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempBenchDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
