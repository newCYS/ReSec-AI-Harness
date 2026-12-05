#![forbid(unsafe_code)]

use resec_types::shader::{
    ShaderBinding, ShaderIoVar, ShaderModuleIr, ShaderOp, ShaderScalarType, ShaderStage, ShaderType,
};

use resec_core::shader::{shader_ir_sha256, validate_shader_ir};

fn base_ir() -> ShaderModuleIr {
    ShaderModuleIr {
        module_id: "tint_shader".to_owned(),
        stage: ShaderStage::Fragment,
        entry_point: "fs_main".to_owned(),
        inputs: vec![ShaderIoVar {
            location: 0,
            name: "in_uv".to_owned(),
            ty: ShaderType::Vec4(ShaderScalarType::F32),
        }],
        outputs: vec![ShaderIoVar {
            location: 0,
            name: "out_color".to_owned(),
            ty: ShaderType::Vec4(ShaderScalarType::F32),
        }],
        bindings: vec![ShaderBinding {
            set: 0,
            binding: 0,
            name: "u_tint".to_owned(),
            ty: ShaderType::Vec4(ShaderScalarType::F32),
            read_only: true,
        }],
        ops: vec![
            ShaderOp::LoadInput {
                dst: "uv".to_owned(),
                input_name: "in_uv".to_owned(),
            },
            ShaderOp::LoadUniform {
                dst: "tint".to_owned(),
                binding_name: "u_tint".to_owned(),
            },
            ShaderOp::Mul {
                dst: "lit".to_owned(),
                lhs: "uv".to_owned(),
                rhs: "tint".to_owned(),
            },
            ShaderOp::Clamp01 {
                dst: "final_rgba".to_owned(),
                src: "lit".to_owned(),
            },
            ShaderOp::StoreOutput {
                output_name: "out_color".to_owned(),
                src: "final_rgba".to_owned(),
            },
        ],
    }
}

#[test]
fn valid_ir_passes_and_produces_stable_sha256() {
    let ir = base_ir();
    assert!(validate_shader_ir(&ir).is_ok());
    let h1 = shader_ir_sha256(&ir).expect("hash 1");
    let h2 = shader_ir_sha256(&ir).expect("hash 2");
    assert_eq!(h1, h2);
    assert_eq!(h1.len(), 64);
}

#[test]
fn rejects_duplicate_slots_undefined_regs_non_finite_floats_and_unsafe_scope() {
    let mut dup_loc = base_ir();
    dup_loc.inputs.push(ShaderIoVar {
        location: 0,
        name: "in_extra".to_owned(),
        ty: ShaderType::Vec4(ShaderScalarType::F32),
    });
    assert!(validate_shader_ir(&dup_loc).is_err());

    let mut dup_bind = base_ir();
    dup_bind.bindings.push(ShaderBinding {
        set: 0,
        binding: 0,
        name: "u_extra".to_owned(),
        ty: ShaderType::Vec4(ShaderScalarType::F32),
        read_only: true,
    });
    assert!(validate_shader_ir(&dup_bind).is_err());

    let mut use_before_def = base_ir();
    use_before_def.ops[0] = ShaderOp::Add {
        dst: "uv".to_owned(),
        lhs: "missing_reg".to_owned(),
        rhs: "missing_reg".to_owned(),
    };
    assert!(validate_shader_ir(&use_before_def).is_err());

    let mut nan_const = base_ir();
    nan_const.ops.insert(
        2,
        ShaderOp::ConstVec4 {
            dst: "c".to_owned(),
            value: [f32::NAN, 0.0, 0.0, 1.0],
        },
    );
    assert!(validate_shader_ir(&nan_const).is_err());

    let mut unsafe_mod = base_ir();
    unsafe_mod.module_id = "drm bypass shader".to_owned();
    assert!(validate_shader_ir(&unsafe_mod).is_err());
}
