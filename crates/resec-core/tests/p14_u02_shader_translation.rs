#![forbid(unsafe_code)]

use resec_types::shader::{
    ShaderBinding, ShaderIoVar, ShaderLanguage, ShaderModuleIr, ShaderOp, ShaderScalarType,
    ShaderStage, ShaderType,
};

use resec_core::shader::{emit_shader, parse_shader_subset, translate_shader};

fn full_test_ir() -> ShaderModuleIr {
    let v4 = ShaderType::Vec4(ShaderScalarType::F32);
    ShaderModuleIr {
        module_id: "pbr_tint".to_owned(),
        stage: ShaderStage::Fragment,
        entry_point: "ps_tint".to_owned(),
        inputs: vec![ShaderIoVar {
            location: 0,
            name: "v_uv".to_owned(),
            ty: v4,
        }],
        outputs: vec![ShaderIoVar {
            location: 0,
            name: "frag_color".to_owned(),
            ty: v4,
        }],
        bindings: vec![ShaderBinding {
            set: 1,
            binding: 2,
            name: "u_tint".to_owned(),
            ty: v4,
            read_only: true,
        }],
        ops: vec![
            ShaderOp::LoadInput {
                dst: "uv".to_owned(),
                input_name: "v_uv".to_owned(),
            },
            ShaderOp::LoadUniform {
                dst: "tint".to_owned(),
                binding_name: "u_tint".to_owned(),
            },
            ShaderOp::ConstVec4 {
                dst: "bias".to_owned(),
                value: [0.1, 0.2, 0.3, 1.0],
            },
            ShaderOp::Mul {
                dst: "scaled".to_owned(),
                lhs: "uv".to_owned(),
                rhs: "tint".to_owned(),
            },
            ShaderOp::Add {
                dst: "shifted".to_owned(),
                lhs: "scaled".to_owned(),
                rhs: "bias".to_owned(),
            },
            ShaderOp::Mix {
                dst: "blended".to_owned(),
                a: "uv".to_owned(),
                b: "shifted".to_owned(),
                factor: 0.5,
            },
            ShaderOp::Clamp01 {
                dst: "clamped".to_owned(),
                src: "blended".to_owned(),
            },
            ShaderOp::StoreOutput {
                output_name: "frag_color".to_owned(),
                src: "clamped".to_owned(),
            },
        ],
    }
}

#[test]
fn round_trips_five_shader_languages_with_identical_ir_sha256() {
    let ir = full_test_ir();
    let initial = emit_shader(&ir, ShaderLanguage::Glsl, ShaderLanguage::Glsl).expect("emit glsl");

    let chain = [
        (ShaderLanguage::Glsl, ShaderLanguage::Wgsl),
        (ShaderLanguage::Wgsl, ShaderLanguage::Hlsl),
        (ShaderLanguage::Hlsl, ShaderLanguage::Msl),
        (ShaderLanguage::Msl, ShaderLanguage::SpirvAsm),
        (ShaderLanguage::SpirvAsm, ShaderLanguage::Glsl),
    ];

    let mut current_source = initial.source_code;
    for (src_lang, dst_lang) in chain {
        let translated = translate_shader(src_lang, dst_lang, &current_source)
            .expect("cross-target translation");
        assert_eq!(translated.ir_sha256_hex, initial.ir_sha256_hex);
        assert_eq!(translated.entry_point, "ps_tint");
        current_source = translated.source_code;
    }

    assert_eq!(
        parse_shader_subset(ShaderLanguage::Glsl, &current_source).expect("final glsl"),
        ir
    );
}

#[test]
fn parser_rejects_mismatched_language_and_malformed_sources() {
    let ir = full_test_ir();
    let wgsl = emit_shader(&ir, ShaderLanguage::Glsl, ShaderLanguage::Wgsl).expect("emit wgsl");
    assert!(parse_shader_subset(ShaderLanguage::Glsl, &wgsl.source_code).is_err());
    assert!(parse_shader_subset(ShaderLanguage::Hlsl, &wgsl.source_code).is_err());
    assert!(parse_shader_subset(ShaderLanguage::Msl, &wgsl.source_code).is_err());
    assert!(parse_shader_subset(ShaderLanguage::SpirvAsm, &wgsl.source_code).is_err());
    assert!(parse_shader_subset(ShaderLanguage::Wgsl, "not valid wgsl code").is_err());
}
