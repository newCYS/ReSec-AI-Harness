#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use resec_types::shader::{
    ShaderBinding, ShaderIoVar, ShaderLanguage, ShaderModuleIr, ShaderOp, ShaderScalarType,
    ShaderStage, ShaderType,
};

use resec_core::shader::{
    compare_rendered_images, parse_shader_subset, render_fragment_ir, translate_shader,
};

fn tinted_gradient_ir() -> ShaderModuleIr {
    let v4 = ShaderType::Vec4(ShaderScalarType::F32);
    ShaderModuleIr {
        module_id: "tint_grad".to_owned(),
        stage: ShaderStage::Fragment,
        entry_point: "ps_main".to_owned(),
        inputs: vec![ShaderIoVar {
            location: 0,
            name: "v_uv".to_owned(),
            ty: v4,
        }],
        outputs: vec![ShaderIoVar {
            location: 0,
            name: "out_rgba".to_owned(),
            ty: v4,
        }],
        bindings: vec![ShaderBinding {
            set: 0,
            binding: 0,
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
            ShaderOp::Mul {
                dst: "scaled".to_owned(),
                lhs: "uv".to_owned(),
                rhs: "tint".to_owned(),
            },
            ShaderOp::Clamp01 {
                dst: "clamped".to_owned(),
                src: "scaled".to_owned(),
            },
            ShaderOp::StoreOutput {
                output_name: "out_rgba".to_owned(),
                src: "clamped".to_owned(),
            },
        ],
    }
}

#[test]
fn translated_targets_rasterize_to_identical_rgba_framebuffers() {
    let ir = tinted_gradient_ir();
    let mut uniforms = BTreeMap::new();
    uniforms.insert("u_tint".to_owned(), [0.8, 0.6, 0.4, 1.0]);

    let reference = render_fragment_ir(&ir, 8, 8, &uniforms).expect("render reference");
    assert_eq!(reference.pixels.len(), 64);

    let wgsl = translate_shader(
        ShaderLanguage::Glsl,
        ShaderLanguage::Wgsl,
        &resec_core::shader::emit_shader(&ir, ShaderLanguage::Glsl, ShaderLanguage::Glsl)
            .expect("emit glsl")
            .source_code,
    )
    .expect("glsl -> wgsl");
    let wgsl_ir = parse_shader_subset(ShaderLanguage::Wgsl, &wgsl.source_code).expect("parse wgsl");
    let candidate = render_fragment_ir(&wgsl_ir, 8, 8, &uniforms).expect("render wgsl");

    let diff = compare_rendered_images(&reference, &candidate, 0, 0.0).expect("compare");
    assert!(diff.passed);
    assert_eq!(diff.max_channel_delta, 0);
    assert_eq!(diff.mismatched_pixels, 0);
}

#[test]
fn rendered_diff_detects_drift_and_rejects_invalid_inputs() {
    let mut ir = tinted_gradient_ir();
    let mut uniforms = BTreeMap::new();
    uniforms.insert("u_tint".to_owned(), [1.0, 1.0, 1.0, 1.0]);
    let img_a = render_fragment_ir(&ir, 4, 4, &uniforms).expect("render a");

    let mut img_drifted = img_a.clone();
    img_drifted.pixels[0][0] = img_drifted.pixels[0][0].saturating_add(10);

    let tolerant = compare_rendered_images(&img_a, &img_drifted, 12, 1.0).expect("tolerant diff");
    assert!(tolerant.passed);
    assert_eq!(tolerant.max_channel_delta, 10);

    let strict = compare_rendered_images(&img_a, &img_drifted, 0, 0.0).expect("strict diff");
    assert!(!strict.passed);
    assert_eq!(strict.mismatched_pixels, 1);

    assert!(render_fragment_ir(&ir, 4, 4, &BTreeMap::new()).is_err());
    assert!(render_fragment_ir(&ir, 0, 4, &uniforms).is_err());
    ir.stage = ShaderStage::Vertex;
    assert!(render_fragment_ir(&ir, 4, 4, &uniforms).is_err());
    assert!(compare_rendered_images(
        &img_a,
        &render_fragment_ir(&tinted_gradient_ir(), 2, 2, &uniforms).expect("2x2"),
        0,
        0.0
    )
    .is_err());
}
