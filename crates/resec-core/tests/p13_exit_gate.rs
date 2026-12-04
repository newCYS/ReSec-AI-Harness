#![forbid(unsafe_code)]

use std::future::Future;
use std::sync::{Arc, Mutex};

use resec_core::kg::KnowledgeGraphStore;
use resec_core::porting::{
    apply_patch_plan, generate_shims, render_shim_module, sha256_bytes_hex, triage_binary_bytes,
    PortingBackend, PortingPipeline, PortingRunRequest,
};
use resec_types::porting::{
    AbiType, BinaryFormat, CallingConvention, DifferentialCase, ImportedSymbol, PatchOp,
    RelinkPatchPlan, TargetArch,
};
use resec_types::sentinel::SecurityGatePolicy;

fn elf64_with_slot() -> Vec<u8> {
    let mut img = vec![0_u8; 96];
    img[0..4].copy_from_slice(b"\x7fELF");
    img[4] = 2;
    img[5] = 1;
    img[18..20].copy_from_slice(&0x3e_u16.to_le_bytes());
    img[24..32].copy_from_slice(&0x40_2000_u64.to_le_bytes());
    img[64..72].copy_from_slice(b"SLOT_OLD");
    img
}

fn pe64_header() -> Vec<u8> {
    let mut img = vec![0_u8; 160];
    img[0..2].copy_from_slice(b"MZ");
    img[0x3c..0x40].copy_from_slice(&0x40_u32.to_le_bytes());
    img[0x40..0x44].copy_from_slice(b"PE\0\0");
    img[0x44..0x46].copy_from_slice(&0x8664_u16.to_le_bytes());
    img[0x46..0x48].copy_from_slice(&0_u16.to_le_bytes());
    img[0x54..0x56].copy_from_slice(&24_u16.to_le_bytes());
    img[0x58..0x5a].copy_from_slice(&0x020b_u16.to_le_bytes());
    img[0x68..0x6c].copy_from_slice(&0x2400_u32.to_le_bytes());
    img
}

fn macho64_header() -> Vec<u8> {
    let mut img = vec![0_u8; 32];
    img[0..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
    img[4..8].copy_from_slice(&0x0100_000c_u32.to_le_bytes());
    img
}

fn codec_import() -> ImportedSymbol {
    ImportedSymbol {
        module: "libframe".to_owned(),
        name: "checksum_xor".to_owned(),
        convention: CallingConvention::SysVAmd64,
        params: vec![AbiType::Buffer],
        return_type: AbiType::U32,
        required: true,
    }
}

struct XorBackend {
    xor_mask: u8,
}
impl PortingBackend for XorBackend {
    fn execute(&self, input: &[u8]) -> impl Future<Output = anyhow::Result<(Vec<u8>, i32)>> + Send {
        let mut acc = 0_u8;
        for byte in input {
            acc ^= *byte ^ self.xor_mask;
        }
        std::future::ready(Ok((vec![acc], 0)))
    }
}

#[test]
fn gate_1_multi_format_triage_and_safety_scope() {
    let elf = triage_binary_bytes("bin/codec.elf", &elf64_with_slot(), vec![codec_import()])
        .expect("elf");
    assert_eq!(elf.format, BinaryFormat::Elf64);
    assert_eq!(elf.arch, TargetArch::X86_64);
    assert_eq!(elf.entry_point, 0x40_2000);

    let pe = triage_binary_bytes("bin/codec.dll", &pe64_header(), Vec::new()).expect("pe");
    assert_eq!(pe.format, BinaryFormat::Pe64);
    assert_eq!(pe.arch, TargetArch::X86_64);
    assert_eq!(pe.entry_point, 0x2400);

    let macho =
        triage_binary_bytes("bin/codec.dylib", &macho64_header(), Vec::new()).expect("macho");
    assert_eq!(macho.format, BinaryFormat::MachO64);
    assert_eq!(macho.arch, TargetArch::Aarch64);

    assert!(triage_binary_bytes("bin/console key tool.bin", b"MZ\0\0", Vec::new()).is_err());
}

#[test]
fn gate_2_clean_room_shim_generation_and_sentinel_gate() {
    let triage = triage_binary_bytes("bin/codec.elf", &elf64_with_slot(), vec![codec_import()])
        .expect("triage");
    let shims = generate_shims(
        &triage,
        CallingConvention::Win64,
        &SecurityGatePolicy::default(),
    )
    .expect("generate shims");
    assert_eq!(shims.len(), 1);
    assert!(shims[0].safe_wrapper_only);
    assert!(shims[0].adapter_body.contains("rdi -> rcx"));

    let rendered = render_shim_module("codec_shims", &shims).expect("render");
    assert!(rendered.contains("#![forbid(unsafe_code)]"));
    assert!(rendered.contains("pub fn checksum_xor(arg0: &[u8]) -> u32"));
}

#[test]
fn gate_3_transactional_patch_apply_and_exact_rollback() {
    let image = elf64_with_slot();
    let plan = RelinkPatchPlan {
        plan_id: "gate-patch".to_owned(),
        target_sha256: sha256_bytes_hex(&image),
        patches: vec![PatchOp {
            patch_id: "slot-0".to_owned(),
            offset: 64,
            expected_bytes: b"SLOT_OLD".to_vec(),
            replacement_bytes: b"SLOT_NEW".to_vec(),
            rationale: "Redirect export slot to clean-room adapter".to_owned(),
        }],
        rollback_supported: true,
    };

    let (patched, rollback) = apply_patch_plan(&image, &plan).expect("apply");
    assert_eq!(&patched[64..72], b"SLOT_NEW");
    let (restored, _) = apply_patch_plan(&patched, &rollback).expect("rollback");
    assert_eq!(restored, image);
}

#[tokio::test]
async fn gate_4_full_porting_pipeline_differential_parity_and_sqlite_kg_reopen() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("porting_kg.sqlite");
    let store = Arc::new(Mutex::new(
        KnowledgeGraphStore::open(&db_path).expect("open kg"),
    ));

    let image = elf64_with_slot();
    let patch_plan = RelinkPatchPlan {
        plan_id: "pipe-patch".to_owned(),
        target_sha256: sha256_bytes_hex(&image),
        patches: vec![PatchOp {
            patch_id: "slot-0".to_owned(),
            offset: 64,
            expected_bytes: b"SLOT_OLD".to_vec(),
            replacement_bytes: b"SLOT_NEW".to_vec(),
            rationale: "Bind clean-room shim".to_owned(),
        }],
        rollback_supported: true,
    };
    let cases = vec![DifferentialCase {
        case_id: "vec-xor".to_owned(),
        input_hex: "010204".to_owned(),
        expected_output_hex: "07".to_owned(),
        expected_exit_code: 0,
    }];

    let pipeline =
        PortingPipeline::new(SecurityGatePolicy::default()).with_kg_store(Arc::clone(&store));
    let pass_report = pipeline
        .run(
            PortingRunRequest {
                artifact_path: "bin/codec.elf",
                image: &image,
                imports: vec![codec_import()],
                target_convention: CallingConvention::Win64,
                patch_plan: Some(&patch_plan),
                cases: &cases,
            },
            &XorBackend { xor_mask: 0 },
            &XorBackend { xor_mask: 0 },
        )
        .await
        .expect("passing run");
    assert!(pass_report.passed);
    assert_eq!(pass_report.patch_count, 1);

    let fail_report = pipeline
        .run(
            PortingRunRequest {
                artifact_path: "bin/codec.elf",
                image: &image,
                imports: vec![codec_import()],
                target_convention: CallingConvention::Win64,
                patch_plan: None,
                cases: &cases,
            },
            &XorBackend { xor_mask: 0 },
            &XorBackend { xor_mask: 0xff },
        )
        .await
        .expect("failing run");
    assert!(!fail_report.passed);
    assert!(!fail_report.differential_results[0].passed);

    drop(pipeline);
    drop(store);

    let reopened = KnowledgeGraphStore::open(&db_path).expect("reopen kg");
    let target_id = format!("port_target_{}", pass_report.triage.sha256_hex);
    let target_ent = reopened
        .get_entity(&target_id)
        .expect("query target")
        .expect("PortingTarget exists");
    assert_eq!(target_ent.kind, "PortingTarget");

    let run_ent = reopened
        .get_entity(&pass_report.run_id)
        .expect("query run")
        .expect("PortingRun exists");
    assert_eq!(run_ent.kind, "PortingRun");

    let nbrs = reopened
        .neighbors(&pass_report.run_id, Some("ported_from"), 1, false)
        .expect("neighbors");
    assert!(nbrs
        .relations
        .iter()
        .any(|rel| rel.relation == "ported_from" && rel.target_id == target_ent.id));
}
