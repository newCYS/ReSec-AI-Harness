#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use resec_core::kg::KnowledgeGraphStore;
use resec_core::shader::{
    compare_rendered_images, emit_shader, parse_shader_subset, render_fragment_ir,
    shader_ir_sha256, translate_shader, validate_shader_ir, ShaderPipelineConfig,
    ShaderTranslationPipeline,
};
use resec_types::shader::{
    ShaderBinding, ShaderIoVar, ShaderLanguage, ShaderModuleIr, ShaderOp, ShaderScalarType,
    ShaderStage, ShaderType,
};

fn pbr_shader_ir() -> ShaderModuleIr {
    let v4 = ShaderType::Vec4(ShaderScalarType::F32);
    ShaderModuleIr {
        module_id: "pbr_surface".to_owned(),
        stage: ShaderStage::Fragment,
        entry_point: "fs_surface".to_owned(),
        inputs: vec![ShaderIoVar {
            location: 0,
            name: "v_uv".to_owned(),
            ty: v4,
        }],
        outputs: vec![ShaderIoVar {
            location: 0,
            name: "frag_out".to_owned(),
            ty: v4,
        }],
        bindings: vec![ShaderBinding {
            set: 0,
            binding: 1,
            name: "u_albedo".to_owned(),
            ty: v4,
            read_only: true,
        }],
        ops: vec![
            ShaderOp::LoadInput {
                dst: "uv".to_owned(),
                input_name: "v_uv".to_owned(),
            },
            ShaderOp::LoadUniform {
                dst: "albedo".to_owned(),
                binding_name: "u_albedo".to_owned(),
            },
            ShaderOp::Mul {
                dst: "tinted".to_owned(),
                lhs: "uv".to_owned(),
                rhs: "albedo".to_owned(),
            },
            ShaderOp::Clamp01 {
                dst: "final_px".to_owned(),
                src: "tinted".to_owned(),
            },
            ShaderOp::StoreOutput {
                output_name: "frag_out".to_owned(),
                src: "final_px".to_owned(),
            },
        ],
    }
}

#[test]
fn gate_1_shader_ir_validation_and_safety_scope() {
    let ir = pbr_shader_ir();
    assert!(validate_shader_ir(&ir).is_ok());

    let mut undefined_reg = ir.clone();
    undefined_reg.ops[2] = ShaderOp::Mul {
        dst: "tinted".to_owned(),
        lhs: "uv".to_owned(),
        rhs: "ghost".to_owned(),
    };
    assert!(validate_shader_ir(&undefined_reg).is_err());

    let mut unsafe_ir = ir;
    unsafe_ir.module_id = "malware shader obfuscator".to_owned();
    assert!(validate_shader_ir(&unsafe_ir).is_err());
}

#[test]
fn gate_2_five_target_translation_roundtrip_parity() {
    let ir = pbr_shader_ir();
    let expected_hash = shader_ir_sha256(&ir).expect("ir hash");
    let glsl = emit_shader(&ir, ShaderLanguage::Glsl, ShaderLanguage::Glsl)
        .expect("glsl")
        .source_code;

    let wgsl = translate_shader(ShaderLanguage::Glsl, ShaderLanguage::Wgsl, &glsl).expect("wgsl");
    let hlsl = translate_shader(
        ShaderLanguage::Wgsl,
        ShaderLanguage::Hlsl,
        &wgsl.source_code,
    )
    .expect("hlsl");
    let msl = translate_shader(ShaderLanguage::Hlsl, ShaderLanguage::Msl, &hlsl.source_code)
        .expect("msl");
    let spirv = translate_shader(
        ShaderLanguage::Msl,
        ShaderLanguage::SpirvAsm,
        &msl.source_code,
    )
    .expect("spirv");
    let back_to_glsl = translate_shader(
        ShaderLanguage::SpirvAsm,
        ShaderLanguage::Glsl,
        &spirv.source_code,
    )
    .expect("spirv -> glsl");

    for translated in [&wgsl, &hlsl, &msl, &spirv, &back_to_glsl] {
        assert_eq!(translated.ir_sha256_hex, expected_hash);
    }
    assert_eq!(
        parse_shader_subset(ShaderLanguage::Glsl, &back_to_glsl.source_code).expect("final ir"),
        ir
    );
}

#[test]
fn gate_3_rendered_differential_comparison_detects_drift() {
    let ir = pbr_shader_ir();
    let mut uniforms = BTreeMap::new();
    uniforms.insert("u_albedo".to_owned(), [0.9, 0.5, 0.25, 1.0]);

    let img_a = render_fragment_ir(&ir, 8, 8, &uniforms).expect("render a");
    let mut uniforms_shifted = BTreeMap::new();
    uniforms_shifted.insert("u_albedo".to_owned(), [0.2, 0.5, 0.25, 1.0]);
    let img_b = render_fragment_ir(&ir, 8, 8, &uniforms_shifted).expect("render b");

    let same = compare_rendered_images(&img_a, &img_a, 0, 0.0).expect("same");
    assert!(same.passed);
    assert_eq!(same.mismatched_pixels, 0);

    let shifted = compare_rendered_images(&img_a, &img_b, 0, 0.0).expect("shifted");
    assert!(!shifted.passed);
    assert!(shifted.max_channel_delta > 0);
    assert!(shifted.mismatched_pixels > 0);
}

#[test]
fn gate_4_shader_pipeline_persists_to_sqlite_kg_across_reopen() {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("shader_kg.sqlite");
    let store = Arc::new(Mutex::new(
        KnowledgeGraphStore::open(&db_path).expect("open kg"),
    ));

    let ir = pbr_shader_ir();
    let src_hash = shader_ir_sha256(&ir).expect("ir hash");
    let glsl = emit_shader(&ir, ShaderLanguage::Glsl, ShaderLanguage::Glsl)
        .expect("emit glsl")
        .source_code;

    let mut uniforms = BTreeMap::new();
    uniforms.insert("u_albedo".to_owned(), [0.75, 0.5, 0.25, 1.0]);
    let config = ShaderPipelineConfig {
        render_width: 8,
        render_height: 8,
        max_channel_delta: 0,
        max_mae: 0.0,
        uniforms,
    };

    let targets = [
        ShaderLanguage::Glsl,
        ShaderLanguage::Hlsl,
        ShaderLanguage::Wgsl,
        ShaderLanguage::Msl,
        ShaderLanguage::SpirvAsm,
    ];
    let pipeline = ShaderTranslationPipeline::new(config).with_kg_store(Arc::clone(&store));
    let report = pipeline
        .run(ShaderLanguage::Glsl, &glsl, &targets)
        .expect("pipeline run");

    assert!(report.passed);
    assert_eq!(report.translations.len(), 5);
    assert_eq!(report.diff_reports.len(), 5);
    drop(pipeline);
    drop(store);

    let reopened = KnowledgeGraphStore::open(&db_path).expect("reopen kg");
    let mod_id = format!("shader_mod_{src_hash}");
    let mod_ent = reopened
        .get_entity(&mod_id)
        .expect("query ShaderModule")
        .expect("ShaderModule exists");
    assert_eq!(mod_ent.kind, "ShaderModule");

    let run_ent = reopened
        .get_entity(&report.run_id)
        .expect("query ShaderTranslationRun")
        .expect("ShaderTranslationRun exists");
    assert_eq!(run_ent.kind, "ShaderTranslationRun");

    let nbrs = reopened
        .neighbors(&report.run_id, Some("translated_from"), 1, false)
        .expect("query translated_from");
    assert!(nbrs
        .relations
        .iter()
        .any(|rel| rel.relation == "translated_from" && rel.target_id == mod_ent.id));
}
