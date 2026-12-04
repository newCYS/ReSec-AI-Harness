#![forbid(unsafe_code)]

//! Deterministic SHA-256 verified relink/patch planner and atomic byte-range applier with
//! exact inverse rollback support.

use std::collections::HashSet;

use resec_types::porting::{PatchOp, RelinkPatchPlan};

use crate::craft::check_safety_scope;
use crate::porting::triage::sha256_bytes_hex;

/// Validates `plan` against `image` without mutating any bytes.
///
/// # Errors
///
/// Returns an error if `plan_id` is blank, `patches` is empty, `target_sha256` mismatches
/// `image`, any patch has invalid IDs/lengths/rationales/bounds, intervals overlap, or pre-image
/// bytes mismatch `expected_bytes`.
pub fn validate_patch_plan(image: &[u8], plan: &RelinkPatchPlan) -> Result<(), String> {
    if plan.plan_id.trim().is_empty() {
        return Err("patch plan_id must not be empty".to_owned());
    }
    if plan.patches.is_empty() {
        return Err("patch plan must contain at least one patch".to_owned());
    }
    let actual_sha = sha256_bytes_hex(image);
    if actual_sha != plan.target_sha256 {
        return Err(format!(
            "target_sha256 mismatch: expected {}, actual {actual_sha}",
            plan.target_sha256
        ));
    }

    let mut seen_ids = HashSet::with_capacity(plan.patches.len());
    let mut intervals = Vec::with_capacity(plan.patches.len());

    for patch in &plan.patches {
        let id = patch.patch_id.trim();
        if id.is_empty() || !seen_ids.insert(id) {
            return Err(format!(
                "invalid or duplicate patch_id '{}'",
                patch.patch_id
            ));
        }
        if patch.expected_bytes.is_empty()
            || patch.expected_bytes.len() != patch.replacement_bytes.len()
        {
            return Err(format!(
                "patch '{id}' requires non-empty equal-length expected_bytes and replacement_bytes"
            ));
        }
        if patch.rationale.trim().is_empty() {
            return Err(format!("patch '{id}' rationale must not be empty"));
        }
        check_safety_scope(&patch.rationale)?;

        let (start, end) = checked_patch_bounds(image.len(), patch)?;
        let Some(actual_slice) = image.get(start..end) else {
            return Err(format!("patch '{id}' range [{start}..{end}) out of bounds"));
        };
        if actual_slice != patch.expected_bytes.as_slice() {
            return Err(format!("patch '{id}' pre-image mismatch at offset {start}"));
        }
        intervals.push((start, end));
    }

    intervals.sort_unstable();
    for pair in intervals.windows(2) {
        if pair[0].1 > pair[1].0 {
            return Err(format!(
                "overlapping patch intervals [{}, {}) and [{}, {})",
                pair[0].0, pair[0].1, pair[1].0, pair[1].1
            ));
        }
    }
    Ok(())
}

/// Atomically applies `plan` to a copy of `image` and synthesizes an exact inverse rollback plan.
///
/// # Errors
///
/// Returns an error if [`validate_patch_plan`] fails or any target slice cannot be updated.
pub fn apply_patch_plan(
    image: &[u8],
    plan: &RelinkPatchPlan,
) -> Result<(Vec<u8>, RelinkPatchPlan), String> {
    validate_patch_plan(image, plan)?;
    let mut patched = image.to_vec();
    let mut inverse_patches = Vec::with_capacity(plan.patches.len());

    for patch in &plan.patches {
        let (start, end) = checked_patch_bounds(patched.len(), patch)?;
        let Some(dest) = patched.get_mut(start..end) else {
            return Err(format!(
                "patch '{}' failed bounds write at [{start}..{end})",
                patch.patch_id
            ));
        };
        dest.copy_from_slice(&patch.replacement_bytes);
        inverse_patches.push(PatchOp {
            patch_id: format!("{}_undo", patch.patch_id),
            offset: patch.offset,
            expected_bytes: patch.replacement_bytes.clone(),
            replacement_bytes: patch.expected_bytes.clone(),
            rationale: format!("rollback: {}", patch.rationale),
        });
    }

    let rollback_plan = RelinkPatchPlan {
        plan_id: format!("{}_rollback", plan.plan_id),
        target_sha256: sha256_bytes_hex(&patched),
        patches: inverse_patches,
        rollback_supported: true,
    };
    Ok((patched, rollback_plan))
}

fn checked_patch_bounds(image_len: usize, patch: &PatchOp) -> Result<(usize, usize), String> {
    let start = usize::try_from(patch.offset).map_err(|_| {
        format!(
            "patch '{}' offset {} exceeds usize",
            patch.patch_id, patch.offset
        )
    })?;
    let end = start
        .checked_add(patch.expected_bytes.len())
        .ok_or_else(|| format!("patch '{}' end offset overflow", patch.patch_id))?;
    if end > image_len {
        return Err(format!(
            "patch '{}' range [{start}..{end}) exceeds image len {image_len}",
            patch.patch_id
        ));
    }
    Ok((start, end))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn single_patch_applies_and_reverts_cleanly() {
        let image = b"ABCDEFGH".to_vec();
        let plan = RelinkPatchPlan {
            plan_id: "plan-1".to_owned(),
            target_sha256: sha256_bytes_hex(&image),
            patches: vec![PatchOp {
                patch_id: "p1".to_owned(),
                offset: 2,
                expected_bytes: b"CD".to_vec(),
                replacement_bytes: b"XY".to_vec(),
                rationale: "redirect stub slot".to_owned(),
            }],
            rollback_supported: true,
        };
        let (patched, rollback) = apply_patch_plan(&image, &plan).expect("apply");
        assert_eq!(&patched, b"ABXYEFGH");
        let (restored, _) = apply_patch_plan(&patched, &rollback).expect("rollback");
        assert_eq!(restored, image);
    }
}
