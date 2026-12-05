#![forbid(unsafe_code)]

//! Shader SSA IR validator and canonical SHA-256 content addressing.

use std::collections::HashSet;

use resec_types::shader::{ShaderBinding, ShaderIoVar, ShaderModuleIr, ShaderOp};

use crate::craft::check_safety_scope;
use crate::porting::sha256_bytes_hex;

/// Validates `ir` structure, uniqueness of locations/bindings, SSA definition-before-use,
/// finite floating-point literals, output stores, and repository safety scope.
///
/// # Errors
///
/// Returns an error describing the first malformed identifier, duplicate interface/binding slot,
/// undefined SSA register/input, non-finite constant, missing output store, or safety-scope
/// breach.
pub fn validate_shader_ir(ir: &ShaderModuleIr) -> Result<(), String> {
    if ir.module_id.trim().is_empty() {
        return Err("shader module_id must not be empty".to_owned());
    }
    check_safety_scope(&ir.module_id)?;
    validate_shader_ident(&ir.entry_point, "entry_point")?;
    check_safety_scope(&ir.entry_point)?;

    if ir.outputs.is_empty() {
        return Err("shader module must declare at least one output".to_owned());
    }

    let mut used_names = HashSet::new();
    let input_names = validate_io_vars(&ir.inputs, "input", &mut used_names)?;
    let output_names = validate_io_vars(&ir.outputs, "output", &mut used_names)?;
    let binding_names = validate_bindings(&ir.bindings, &mut used_names)?;

    let mut defined_regs = HashSet::new();
    let mut store_count = 0_usize;
    for op in &ir.ops {
        validate_shader_op(
            op,
            &input_names,
            &output_names,
            &binding_names,
            &mut defined_regs,
            &mut store_count,
        )?;
    }

    if store_count == 0 {
        return Err("shader module must execute at least one StoreOutput op".to_owned());
    }
    Ok(())
}

/// Validates `ir` and computes a canonical lowercase SHA-256 hex digest over serialized JSON.
///
/// # Errors
///
/// Returns an error if [`validate_shader_ir`] or JSON serialization fails.
pub fn shader_ir_sha256(ir: &ShaderModuleIr) -> Result<String, String> {
    validate_shader_ir(ir)?;
    let canonical =
        serde_json::to_string(ir).map_err(|err| format!("failed to serialize shader IR: {err}"))?;
    Ok(sha256_bytes_hex(canonical.as_bytes()))
}

pub(crate) fn validate_shader_ident(raw: &str, role: &str) -> Result<(), String> {
    let trimmed = raw.trim();
    let mut chars = trimmed.chars();
    let Some(first) = chars.next() else {
        return Err(format!("shader {role} identifier must not be empty"));
    };
    if trimmed != raw || !(first.is_ascii_alphabetic() || first == '_') {
        return Err(format!("invalid shader {role} identifier '{raw}'"));
    }
    if !chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_') {
        return Err(format!("invalid shader {role} identifier '{raw}'"));
    }
    Ok(())
}

fn validate_io_vars<'a>(
    vars: &'a [ShaderIoVar],
    role: &str,
    global_names: &mut HashSet<&'a str>,
) -> Result<HashSet<&'a str>, String> {
    let mut role_names = HashSet::with_capacity(vars.len());
    let mut locations = HashSet::with_capacity(vars.len());
    for var in vars {
        validate_shader_ident(&var.name, role)?;
        check_safety_scope(&var.name)?;
        if !locations.insert(var.location) {
            return Err(format!("duplicate {role} location {}", var.location));
        }
        if !global_names.insert(var.name.as_str()) {
            return Err(format!(
                "duplicate shader interface identifier '{}'",
                var.name
            ));
        }
        role_names.insert(var.name.as_str());
    }
    Ok(role_names)
}

fn validate_bindings<'a>(
    bindings: &'a [ShaderBinding],
    global_names: &mut HashSet<&'a str>,
) -> Result<HashSet<&'a str>, String> {
    let mut names = HashSet::with_capacity(bindings.len());
    let mut slots = HashSet::with_capacity(bindings.len());
    for bind in bindings {
        validate_shader_ident(&bind.name, "binding")?;
        check_safety_scope(&bind.name)?;
        if !slots.insert((bind.set, bind.binding)) {
            return Err(format!(
                "duplicate descriptor binding ({}, {})",
                bind.set, bind.binding
            ));
        }
        if !global_names.insert(bind.name.as_str()) {
            return Err(format!(
                "duplicate shader binding identifier '{}'",
                bind.name
            ));
        }
        names.insert(bind.name.as_str());
    }
    Ok(names)
}

fn validate_shader_op<'a>(
    op: &'a ShaderOp,
    inputs: &HashSet<&'a str>,
    outputs: &HashSet<&'a str>,
    bindings: &HashSet<&'a str>,
    defined_regs: &mut HashSet<&'a str>,
    store_count: &mut usize,
) -> Result<(), String> {
    match op {
        ShaderOp::LoadInput { dst, input_name } => {
            if !inputs.contains(input_name.as_str()) {
                return Err(format!("LoadInput references unknown input '{input_name}'"));
            }
            define_ssa_reg(dst, defined_regs)
        }
        ShaderOp::LoadUniform { dst, binding_name } => {
            if !bindings.contains(binding_name.as_str()) {
                return Err(format!(
                    "LoadUniform references unknown binding '{binding_name}'"
                ));
            }
            define_ssa_reg(dst, defined_regs)
        }
        ShaderOp::ConstVec4 { dst, value } => {
            if !value.iter().all(|v| v.is_finite()) {
                return Err("ConstVec4 contains non-finite float".to_owned());
            }
            define_ssa_reg(dst, defined_regs)
        }
        ShaderOp::Add { dst, lhs, rhs } | ShaderOp::Mul { dst, lhs, rhs } => {
            require_ssa_reg(lhs, defined_regs)?;
            require_ssa_reg(rhs, defined_regs)?;
            define_ssa_reg(dst, defined_regs)
        }
        ShaderOp::Clamp01 { dst, src } => {
            require_ssa_reg(src, defined_regs)?;
            define_ssa_reg(dst, defined_regs)
        }
        ShaderOp::Mix { dst, a, b, factor } => {
            if !factor.is_finite() || !(0.0..=1.0).contains(factor) {
                return Err(format!(
                    "Mix factor must be finite within [0.0, 1.0], got {factor}"
                ));
            }
            require_ssa_reg(a, defined_regs)?;
            require_ssa_reg(b, defined_regs)?;
            define_ssa_reg(dst, defined_regs)
        }
        ShaderOp::StoreOutput { output_name, src } => {
            if !outputs.contains(output_name.as_str()) {
                return Err(format!(
                    "StoreOutput references unknown output '{output_name}'"
                ));
            }
            require_ssa_reg(src, defined_regs)?;
            *store_count = store_count.saturating_add(1);
            Ok(())
        }
    }
}

fn define_ssa_reg<'a>(dst: &'a str, defined: &mut HashSet<&'a str>) -> Result<(), String> {
    validate_shader_ident(dst, "register")?;
    if !defined.insert(dst) {
        return Err(format!("SSA register '{dst}' defined more than once"));
    }
    Ok(())
}

fn require_ssa_reg(reg: &str, defined: &HashSet<&str>) -> Result<(), String> {
    if !defined.contains(reg) {
        return Err(format!("SSA register '{reg}' used before definition"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use resec_types::shader::{ShaderScalarType, ShaderStage, ShaderType};

    use super::*;

    #[test]
    fn valid_shader_ir_hashes_deterministically() {
        let ir = ShaderModuleIr {
            module_id: "mod-unit".to_owned(),
            stage: ShaderStage::Fragment,
            entry_point: "main".to_owned(),
            inputs: vec![ShaderIoVar {
                location: 0,
                name: "v_uv".to_owned(),
                ty: ShaderType::Vec4(ShaderScalarType::F32),
            }],
            outputs: vec![ShaderIoVar {
                location: 0,
                name: "frag_color".to_owned(),
                ty: ShaderType::Vec4(ShaderScalarType::F32),
            }],
            bindings: Vec::new(),
            ops: vec![
                ShaderOp::LoadInput {
                    dst: "uv".to_owned(),
                    input_name: "v_uv".to_owned(),
                },
                ShaderOp::Clamp01 {
                    dst: "clamped".to_owned(),
                    src: "uv".to_owned(),
                },
                ShaderOp::StoreOutput {
                    output_name: "frag_color".to_owned(),
                    src: "clamped".to_owned(),
                },
            ],
        };
        let a = shader_ir_sha256(&ir).expect("hash a");
        let b = shader_ir_sha256(&ir).expect("hash b");
        assert_eq!(a, b);
        assert_eq!(a.len(), 64);
    }
}
