#![forbid(unsafe_code)]

use resec_types::porting::{PatchOp, RelinkPatchPlan};

use resec_core::porting::{apply_patch_plan, sha256_bytes_hex, validate_patch_plan};

fn sample_image() -> Vec<u8> {
    b"\x7fELF\x02\x01\x00\x00IMPORT_A_SLOT___IMPORT_B_SLOT___".to_vec()
}

fn multi_patch_plan(image: &[u8]) -> RelinkPatchPlan {
    RelinkPatchPlan {
        plan_id: "relink-01".to_owned(),
        target_sha256: sha256_bytes_hex(image),
        patches: vec![
            PatchOp {
                patch_id: "rebind-a".to_owned(),
                offset: 8,
                expected_bytes: b"IMPORT_A".to_vec(),
                replacement_bytes: b"SHIM_A__".to_vec(),
                rationale: "Redirect import A to clean-room shim".to_owned(),
            },
            PatchOp {
                patch_id: "rebind-b".to_owned(),
                offset: 24,
                expected_bytes: b"IMPORT_B".to_vec(),
                replacement_bytes: b"SHIM_B__".to_vec(),
                rationale: "Redirect import B to clean-room shim".to_owned(),
            },
        ],
        rollback_supported: true,
    }
}

#[test]
fn applies_multi_patch_plan_atomically_and_rolls_back_bit_exact() {
    let original = sample_image();
    let plan = multi_patch_plan(&original);

    validate_patch_plan(&original, &plan).expect("plan valid");
    let (patched, rollback) = apply_patch_plan(&original, &plan).expect("apply succeeds");
    assert_eq!(
        &patched[8..16],
        b"SHIM_A__",
        "first patch replacement applied"
    );
    assert_eq!(
        &patched[24..32],
        b"SHIM_B__",
        "second patch replacement applied"
    );
    assert_eq!(rollback.target_sha256, sha256_bytes_hex(&patched));

    let (restored, _) = apply_patch_plan(&patched, &rollback).expect("rollback succeeds");
    assert_eq!(restored, original);
}

#[test]
fn rejects_sha_mismatch_preimage_mismatch_overlap_oob_and_unsafe_rationale() {
    let original = sample_image();

    let mut wrong_sha = multi_patch_plan(&original);
    wrong_sha.target_sha256 = "0".repeat(64);
    assert!(apply_patch_plan(&original, &wrong_sha).is_err());

    let mut bad_preimage = multi_patch_plan(&original);
    bad_preimage.patches[0].expected_bytes = b"XXXXXXXX".to_vec();
    assert!(validate_patch_plan(&original, &bad_preimage).is_err());

    let mut overlap = multi_patch_plan(&original);
    overlap.patches[1].offset = 12;
    overlap.patches[1].expected_bytes = original[12..20].to_vec();
    assert!(validate_patch_plan(&original, &overlap).is_err());

    let mut oob = multi_patch_plan(&original);
    oob.patches[0].offset = u64::try_from(original.len()).expect("len fits u64");
    assert!(validate_patch_plan(&original, &oob).is_err());

    let mut unsafe_rationale = multi_patch_plan(&original);
    unsafe_rationale.patches[0].rationale = "Implement license bypass hook".to_owned();
    assert!(validate_patch_plan(&original, &unsafe_rationale).is_err());
}
