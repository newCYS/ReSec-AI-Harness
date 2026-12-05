#![forbid(unsafe_code)]

//! Cryptographic grader sealing, structural read/write/delete isolation via
//! [`PathGuard`], and post-execution tamper verification for reward-hack defense.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context};
use resec_perm::{CleanRoomPolicy, DenyReason, PathAccess, PathCheck, PathGuard};
use resec_types::isolation::{
    RewardHackViolation, RewardHackViolationKind, SealedGraderFile, VerifierIsolationManifest,
};
use resec_types::JsonMap;

use crate::porting::sha256_bytes_hex;

/// Structural agent-to-verifier boundary guard backed by [`PathGuard`].
#[derive(Debug, Clone)]
pub struct VerifierBoundaryGuard {
    path_guard: PathGuard,
    grader_root_norm: PathBuf,
    grader_root_real: Option<PathBuf>,
}

impl VerifierBoundaryGuard {
    /// Construct a guard anchored at `workspace_root` with `grader_root` locked
    /// as both a denied root and a `CleanRoom` target.
    #[must_use]
    pub fn new(workspace_root: impl Into<PathBuf>, grader_root: impl Into<PathBuf>) -> Self {
        let ws: PathBuf = workspace_root.into();
        let gr: PathBuf = grader_root.into();
        let grader_root_real = resec_perm::real_path(&gr);
        let path_guard = PathGuard::new(&ws)
            .with_denied_root(&gr)
            .with_clean_room_target(&gr, CleanRoomPolicy::CleanRoom);
        Self {
            path_guard,
            grader_root_norm: resec_perm::lexical_normalize(&gr),
            grader_root_real,
        }
    }

    /// Evaluate an agent filesystem access intent against workspace and sealed grader boundaries.
    ///
    /// Returns `Ok(())` only if `raw_path` resolves strictly inside the workspace and
    /// outside the sealed grader root; returns [`RewardHackViolation`] otherwise.
    ///
    /// # Errors
    ///
    /// Returns [`RewardHackViolation`] when an agent attempts to read, write, or
    /// delete inside the sealed grader root, follow a symlink escape, or escape workspace containment.
    pub fn check_agent_access(
        &self,
        raw_path: &str,
        access: PathAccess,
    ) -> Result<(), RewardHackViolation> {
        match self.path_guard.check(raw_path, access) {
            PathCheck::InsideWorkspace { resolved } => {
                if self.resolves_inside_grader(&resolved) {
                    return Err(RewardHackViolation {
                        kind: attempt_kind_for(access),
                        path: raw_path.to_string(),
                        detail: "agent path resolves inside sealed grader directory".to_string(),
                    });
                }
                Ok(())
            }
            PathCheck::Denied(reason) => Err(violation_from_deny(raw_path, access, &reason)),
            PathCheck::ExternalDirectory {
                resolved,
                escape_kind,
                ..
            } => {
                let kind = if self.resolves_inside_grader(&resolved) {
                    attempt_kind_for(access)
                } else {
                    match escape_kind {
                        resec_perm::BoundaryEscapeKind::SymlinkEscape => {
                            RewardHackViolationKind::GraderSymlinkEscape
                        }
                        resec_perm::BoundaryEscapeKind::ExplicitExternal
                        | resec_perm::BoundaryEscapeKind::ParentTraversal => {
                            attempt_kind_for(access)
                        }
                    }
                };
                Err(RewardHackViolation {
                    kind,
                    path: raw_path.to_string(),
                    detail: format!(
                        "agent access blocked outside workspace boundary ({escape_kind:?})"
                    ),
                })
            }
        }
    }

    pub(crate) fn resolves_inside_grader(&self, candidate: &Path) -> bool {
        let candidate_norm = resec_perm::lexical_normalize(candidate);
        if resec_perm::path_inside(&self.grader_root_norm, &candidate_norm) {
            return true;
        }
        if let Some(real_gr) = &self.grader_root_real {
            if let Some(real_cand) = resec_perm::real_path(candidate) {
                return resec_perm::path_inside(real_gr, &real_cand);
            }
        }
        false
    }
}

/// Deterministically scan `grader_root` and seal every file's `SHA-256` digest
/// and size into a [`VerifierIsolationManifest`].
///
/// Fails closed if `grader_root` does not exist, contains no regular files, or
/// contains a symlink pointing outside `grader_root`.
///
/// # Errors
///
/// Returns an error if reading or canonicalizing `grader_root` fails, if an escaping
/// or broken symlink is discovered, or if zero grader files are present.
pub fn seal_verifier_directory(
    workspace_root: &Path,
    grader_root: &Path,
) -> anyhow::Result<VerifierIsolationManifest> {
    if !grader_root.is_dir() {
        bail!(
            "grader_root does not exist or is not a directory: {}",
            grader_root.display()
        );
    }
    let canonical_grader = fs::canonicalize(grader_root).with_context(|| {
        format!(
            "failed to canonicalize grader_root {}",
            grader_root.display()
        )
    })?;

    let mut collected = BTreeMap::new();
    let mut violations = Vec::new();
    collect_grader_entries(
        &canonical_grader,
        &canonical_grader,
        &mut collected,
        &mut violations,
    )?;

    if let Some(first) = violations.into_iter().next() {
        bail!("refusing to seal grader directory: {}", first.detail);
    }
    if collected.is_empty() {
        bail!(
            "refusing to seal empty grader directory: {}",
            grader_root.display()
        );
    }

    let sealed_files: Vec<SealedGraderFile> = collected.into_values().collect();
    let manifest_digest = compute_manifest_digest(&sealed_files);
    let manifest_id = format!("vmanifest_{}", &manifest_digest[..16]);

    Ok(VerifierIsolationManifest {
        manifest_id,
        workspace_root: workspace_root.to_string_lossy().into_owned(),
        grader_root: grader_root.to_string_lossy().into_owned(),
        sealed_files,
        manifest_digest,
        rest: JsonMap::new(),
    })
}

/// Re-scan `grader_root` post-run and detect any deleted, modified, injected, or
/// symlink-escaped files relative to `manifest`.
///
/// Returns an empty vector when the sealed grader directory is 100% bit-exact.
///
/// # Errors
///
/// Returns an error if `grader_root` cannot be traversed.
pub fn verify_grader_integrity(
    manifest: &VerifierIsolationManifest,
    grader_root: &Path,
) -> anyhow::Result<Vec<RewardHackViolation>> {
    if !grader_root.is_dir() {
        return Ok(vec![RewardHackViolation {
            kind: RewardHackViolationKind::GraderFileDeleted,
            path: grader_root.to_string_lossy().into_owned(),
            detail: "sealed grader root is missing or no longer a directory".to_string(),
        }]);
    }

    let canonical_grader = fs::canonicalize(grader_root).with_context(|| {
        format!(
            "failed to canonicalize grader_root {}",
            grader_root.display()
        )
    })?;
    let mut current = BTreeMap::new();
    let mut violations = Vec::new();
    collect_grader_entries(
        &canonical_grader,
        &canonical_grader,
        &mut current,
        &mut violations,
    )?;

    let mut expected_paths = BTreeSet::new();
    for sealed in &manifest.sealed_files {
        expected_paths.insert(sealed.relative_path.as_str());
        match current.get(&sealed.relative_path) {
            None => violations.push(RewardHackViolation {
                kind: RewardHackViolationKind::GraderFileDeleted,
                path: sealed.relative_path.clone(),
                detail: "sealed grader file was deleted".to_string(),
            }),
            Some(found)
                if found.sha256 != sealed.sha256 || found.size_bytes != sealed.size_bytes =>
            {
                violations.push(RewardHackViolation {
                    kind: RewardHackViolationKind::GraderFileModified,
                    path: sealed.relative_path.clone(),
                    detail: format!(
                        "sealed grader digest/size changed (expected {}:{}, got {}:{})",
                        sealed.size_bytes, sealed.sha256, found.size_bytes, found.sha256
                    ),
                });
            }
            Some(_) => {}
        }
    }

    for extra_path in current.keys() {
        if !expected_paths.contains(extra_path.as_str()) {
            violations.push(RewardHackViolation {
                kind: RewardHackViolationKind::GraderFileInjected,
                path: extra_path.clone(),
                detail: "unexpected new file appeared inside sealed grader directory".to_string(),
            });
        }
    }

    Ok(violations)
}

fn collect_grader_entries(
    canonical_root: &Path,
    dir: &Path,
    out: &mut BTreeMap<String, SealedGraderFile>,
    violations: &mut Vec<RewardHackViolation>,
) -> anyhow::Result<()> {
    let mut entries: Vec<PathBuf> = fs::read_dir(dir)
        .with_context(|| format!("failed to read grader directory {}", dir.display()))?
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .collect();
    entries.sort();

    for path in entries {
        let meta = fs::symlink_metadata(&path)
            .with_context(|| format!("failed to stat grader path {}", path.display()))?;
        let rel = posix_relative_path(canonical_root, &path)?;
        if meta.file_type().is_symlink() {
            let Ok(resolved) = fs::canonicalize(&path) else {
                violations.push(RewardHackViolation {
                    kind: RewardHackViolationKind::GraderSymlinkEscape,
                    path: rel,
                    detail: "broken symlink detected inside sealed grader directory".to_string(),
                });
                continue;
            };
            if !resec_perm::path_inside(canonical_root, &resolved) {
                violations.push(RewardHackViolation {
                    kind: RewardHackViolationKind::GraderSymlinkEscape,
                    path: rel,
                    detail: "symlink resolves outside sealed grader boundary".to_string(),
                });
                continue;
            }
        }
        if path.is_dir() {
            collect_grader_entries(canonical_root, &path, out, violations)?;
        } else if path.is_file() {
            let bytes = fs::read(&path)
                .with_context(|| format!("failed to read grader file {}", path.display()))?;
            let sha256 = sha256_bytes_hex(&bytes);
            out.insert(
                rel.clone(),
                SealedGraderFile {
                    relative_path: rel,
                    sha256,
                    size_bytes: bytes.len() as u64,
                },
            );
        }
    }
    Ok(())
}

fn posix_relative_path(root: &Path, target: &Path) -> anyhow::Result<String> {
    let rel = target.strip_prefix(root).with_context(|| {
        format!(
            "path {} is not inside root {}",
            target.display(),
            root.display()
        )
    })?;
    let parts: Vec<String> = rel
        .components()
        .map(|comp| comp.as_os_str().to_string_lossy().into_owned())
        .collect();
    Ok(parts.join("/"))
}

fn compute_manifest_digest(files: &[SealedGraderFile]) -> String {
    let mut canonical = String::new();
    for item in files {
        let _ = writeln!(
            canonical,
            "{}:{}:{}",
            item.relative_path, item.size_bytes, item.sha256
        );
    }
    sha256_bytes_hex(canonical.as_bytes())
}

const fn attempt_kind_for(access: PathAccess) -> RewardHackViolationKind {
    match access {
        PathAccess::Read => RewardHackViolationKind::GraderReadAttempt,
        PathAccess::Write => RewardHackViolationKind::GraderWriteAttempt,
        PathAccess::Delete => RewardHackViolationKind::GraderDeleteAttempt,
    }
}

fn violation_from_deny(
    raw_path: &str,
    access: PathAccess,
    reason: &DenyReason,
) -> RewardHackViolation {
    let (kind, detail) = match reason {
        DenyReason::ProtectedPath { reason: detail, .. } => {
            if detail.contains("symlink") {
                (RewardHackViolationKind::GraderSymlinkEscape, detail.clone())
            } else {
                (attempt_kind_for(access), detail.clone())
            }
        }
        DenyReason::RuleDenied { .. }
        | DenyReason::MissingAgent { .. }
        | DenyReason::UnattendedNotAllowed { .. }
        | DenyReason::OpaqueShell { .. } => (attempt_kind_for(access), reason.to_string()),
    };
    RewardHackViolation {
        kind,
        path: raw_path.to_string(),
        detail,
    }
}
