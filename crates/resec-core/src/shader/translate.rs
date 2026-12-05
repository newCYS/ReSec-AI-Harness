#![forbid(unsafe_code)]

//! Clean-room shader translator supporting `GLSL`, `HLSL`, `WGSL`, `MSL`, and `SPIR-V` assembly.

use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;

use resec_types::shader::{
    ShaderBinding, ShaderIoVar, ShaderLanguage, ShaderModuleIr, ShaderOp, ShaderScalarType,
    ShaderStage, ShaderType, TranslatedShader,
};

use crate::shader::ir::{shader_ir_sha256, validate_shader_ir};

/// Emits target source code in `target_language` from a validated [`ShaderModuleIr`].
///
/// # Errors
///
/// Returns an error if `ir` fails [`validate_shader_ir`] or uses an unsupported stage for syntax
/// emission.
pub fn emit_shader(
    ir: &ShaderModuleIr,
    source_language: ShaderLanguage,
    target_language: ShaderLanguage,
) -> Result<TranslatedShader, String> {
    let ir_sha256_hex = shader_ir_sha256(ir)?;
    if ir.stage != ShaderStage::Fragment {
        return Err(format!(
            "only Fragment shaders are supported for translation, got {:?}",
            ir.stage
        ));
    }
    let source_code = match target_language {
        ShaderLanguage::Glsl => emit_glsl(ir),
        ShaderLanguage::Hlsl => emit_hlsl(ir),
        ShaderLanguage::Wgsl => emit_wgsl(ir),
        ShaderLanguage::Msl => emit_msl(ir),
        ShaderLanguage::SpirvAsm => emit_spirv(ir),
    };
    Ok(TranslatedShader {
        source_language,
        target_language,
        entry_point: ir.entry_point.clone(),
        source_code,
        ir_sha256_hex,
    })
}

/// Parses shader source written in `language` into a validated [`ShaderModuleIr`].
///
/// # Errors
///
/// Returns an error if language markers are missing, syntax is malformed, or the resulting IR
/// fails [`validate_shader_ir`].
pub fn parse_shader_subset(
    language: ShaderLanguage,
    source: &str,
) -> Result<ShaderModuleIr, String> {
    let ir = match language {
        ShaderLanguage::Glsl => parse_glsl(source)?,
        ShaderLanguage::Hlsl => parse_hlsl(source)?,
        ShaderLanguage::Wgsl => parse_wgsl(source)?,
        ShaderLanguage::Msl => parse_msl(source)?,
        ShaderLanguage::SpirvAsm => parse_spirv(source)?,
    };
    validate_shader_ir(&ir)?;
    Ok(ir)
}

/// Parses `source` from `source_language`, validates the SSA IR, and emits `target_language`.
///
/// # Errors
///
/// Returns an error if parsing, IR validation, or target emission fails.
pub fn translate_shader(
    source_language: ShaderLanguage,
    target_language: ShaderLanguage,
    source: &str,
) -> Result<TranslatedShader, String> {
    let ir = parse_shader_subset(source_language, source)?;
    emit_shader(&ir, source_language, target_language)
}

fn emit_glsl(ir: &ShaderModuleIr) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "// resec-module: {} stage=fragment", ir.module_id);
    out.push_str("#version 450\n\n");
    for inp in &ir.inputs {
        let _ = writeln!(
            out,
            "layout(location = {}) in vec4 {};",
            inp.location, inp.name
        );
    }
    for out_var in &ir.outputs {
        let _ = writeln!(
            out,
            "layout(location = {}) out vec4 {};",
            out_var.location, out_var.name
        );
    }
    for bind in &ir.bindings {
        let _ = writeln!(
            out,
            "layout(set = {}, binding = {}) uniform {}_ubo {{ vec4 {}; }};",
            bind.set, bind.binding, bind.name, bind.name
        );
    }
    let _ = writeln!(out, "\nvoid {}() {{", ir.entry_point);
    for op in &ir.ops {
        emit_glsl_op(op, &mut out);
    }
    out.push_str("}\n");
    out
}

fn emit_glsl_op(op: &ShaderOp, out: &mut String) {
    match op {
        ShaderOp::LoadInput { dst, input_name } => {
            let _ = writeln!(out, "    vec4 {dst} = {input_name};");
        }
        ShaderOp::LoadUniform { dst, binding_name } => {
            let _ = writeln!(out, "    vec4 {dst} = {binding_name};");
        }
        ShaderOp::ConstVec4 { dst, value } => {
            let _ = writeln!(
                out,
                "    vec4 {dst} = vec4({:?}, {:?}, {:?}, {:?});",
                value[0], value[1], value[2], value[3]
            );
        }
        ShaderOp::Add { dst, lhs, rhs } => {
            let _ = writeln!(out, "    vec4 {dst} = ({lhs} + {rhs});");
        }
        ShaderOp::Mul { dst, lhs, rhs } => {
            let _ = writeln!(out, "    vec4 {dst} = ({lhs} * {rhs});");
        }
        ShaderOp::Clamp01 { dst, src } => {
            let _ = writeln!(out, "    vec4 {dst} = clamp({src}, 0.0, 1.0);");
        }
        ShaderOp::Mix { dst, a, b, factor } => {
            let _ = writeln!(out, "    vec4 {dst} = mix({a}, {b}, {factor:?});");
        }
        ShaderOp::StoreOutput { output_name, src } => {
            let _ = writeln!(out, "    {output_name} = {src};");
        }
    }
}

fn emit_hlsl(ir: &ShaderModuleIr) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "// resec-module: {} stage=fragment", ir.module_id);
    out.push_str("struct VsIn {\n");
    for inp in &ir.inputs {
        let _ = writeln!(out, "    float4 {} : TEXCOORD{};", inp.name, inp.location);
    }
    out.push_str("};\nstruct PsOut {\n");
    for out_var in &ir.outputs {
        let _ = writeln!(
            out,
            "    float4 {} : SV_Target{};",
            out_var.name, out_var.location
        );
    }
    out.push_str("};\n");
    for bind in &ir.bindings {
        let _ = writeln!(
            out,
            "cbuffer Cb_{} : register(b{}, space{}) {{ float4 {}; }};",
            bind.name, bind.binding, bind.set, bind.name
        );
    }
    let _ = writeln!(out, "\nPsOut {}(VsIn input) {{", ir.entry_point);
    out.push_str("    PsOut output;\n");
    for op in &ir.ops {
        emit_hlsl_op(op, &mut out);
    }
    out.push_str("    return output;\n}\n");
    out
}

fn emit_hlsl_op(op: &ShaderOp, out: &mut String) {
    match op {
        ShaderOp::LoadInput { dst, input_name } => {
            let _ = writeln!(out, "    float4 {dst} = input.{input_name};");
        }
        ShaderOp::LoadUniform { dst, binding_name } => {
            let _ = writeln!(out, "    float4 {dst} = {binding_name};");
        }
        ShaderOp::ConstVec4 { dst, value } => {
            let _ = writeln!(
                out,
                "    float4 {dst} = float4({:?}, {:?}, {:?}, {:?});",
                value[0], value[1], value[2], value[3]
            );
        }
        ShaderOp::Add { dst, lhs, rhs } => {
            let _ = writeln!(out, "    float4 {dst} = ({lhs} + {rhs});");
        }
        ShaderOp::Mul { dst, lhs, rhs } => {
            let _ = writeln!(out, "    float4 {dst} = ({lhs} * {rhs});");
        }
        ShaderOp::Clamp01 { dst, src } => {
            let _ = writeln!(out, "    float4 {dst} = saturate({src});");
        }
        ShaderOp::Mix { dst, a, b, factor } => {
            let _ = writeln!(out, "    float4 {dst} = lerp({a}, {b}, {factor:?});");
        }
        ShaderOp::StoreOutput { output_name, src } => {
            let _ = writeln!(out, "    output.{output_name} = {src};");
        }
    }
}

fn emit_wgsl(ir: &ShaderModuleIr) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "// resec-module: {} stage=fragment", ir.module_id);
    for bind in &ir.bindings {
        let _ = writeln!(
            out,
            "@group({}) @binding({}) var<uniform> {}: vec4<f32>;",
            bind.set, bind.binding, bind.name
        );
    }
    out.push_str("struct StageIn {\n");
    for inp in &ir.inputs {
        let _ = writeln!(
            out,
            "    @location({}) {}: vec4<f32>,",
            inp.location, inp.name
        );
    }
    out.push_str("}\nstruct StageOut {\n");
    for out_var in &ir.outputs {
        let _ = writeln!(
            out,
            "    @location({}) {}: vec4<f32>,",
            out_var.location, out_var.name
        );
    }
    out.push_str("}\n");
    let _ = writeln!(
        out,
        "@fragment fn {}(in_stage: StageIn) -> StageOut {{",
        ir.entry_point
    );
    out.push_str("    var out_stage: StageOut;\n");
    for op in &ir.ops {
        emit_wgsl_op(op, &mut out);
    }
    out.push_str("    return out_stage;\n}\n");
    out
}

fn emit_wgsl_op(op: &ShaderOp, out: &mut String) {
    match op {
        ShaderOp::LoadInput { dst, input_name } => {
            let _ = writeln!(out, "    let {dst}: vec4<f32> = in_stage.{input_name};");
        }
        ShaderOp::LoadUniform { dst, binding_name } => {
            let _ = writeln!(out, "    let {dst}: vec4<f32> = {binding_name};");
        }
        ShaderOp::ConstVec4 { dst, value } => {
            let _ = writeln!(
                out,
                "    let {dst}: vec4<f32> = vec4<f32>({:?}, {:?}, {:?}, {:?});",
                value[0], value[1], value[2], value[3]
            );
        }
        ShaderOp::Add { dst, lhs, rhs } => {
            let _ = writeln!(out, "    let {dst}: vec4<f32> = ({lhs} + {rhs});");
        }
        ShaderOp::Mul { dst, lhs, rhs } => {
            let _ = writeln!(out, "    let {dst}: vec4<f32> = ({lhs} * {rhs});");
        }
        ShaderOp::Clamp01 { dst, src } => {
            let _ = writeln!(
                out,
                "    let {dst}: vec4<f32> = clamp({src}, vec4<f32>(0.0), vec4<f32>(1.0));"
            );
        }
        ShaderOp::Mix { dst, a, b, factor } => {
            let _ = writeln!(out, "    let {dst}: vec4<f32> = mix({a}, {b}, {factor:?});");
        }
        ShaderOp::StoreOutput { output_name, src } => {
            let _ = writeln!(out, "    out_stage.{output_name} = {src};");
        }
    }
}

fn emit_msl(ir: &ShaderModuleIr) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "// resec-module: {} stage=fragment", ir.module_id);
    out.push_str("#include <metal_stdlib>\nusing namespace metal;\n");
    for bind in &ir.bindings {
        let _ = writeln!(out, "// msl-set: {}={}", bind.name, bind.set);
    }
    out.push_str("struct MslIn {\n");
    for inp in &ir.inputs {
        let _ = writeln!(
            out,
            "    float4 {} [[attribute({})]];",
            inp.name, inp.location
        );
    }
    out.push_str("};\nstruct MslOut {\n");
    for out_var in &ir.outputs {
        let _ = writeln!(
            out,
            "    float4 {} [[color({})]];",
            out_var.name, out_var.location
        );
    }
    out.push_str("};\n");
    let mut params = String::from("MslIn in_stage [[stage_in]]");
    for bind in &ir.bindings {
        let _ = write!(
            params,
            ", constant float4& {} [[buffer({})]]",
            bind.name, bind.binding
        );
    }
    let _ = writeln!(out, "fragment MslOut {}({params}) {{", ir.entry_point);
    out.push_str("    MslOut out_stage;\n");
    for op in &ir.ops {
        emit_msl_op(op, &mut out);
    }
    out.push_str("    return out_stage;\n}\n");
    out
}

fn emit_msl_op(op: &ShaderOp, out: &mut String) {
    match op {
        ShaderOp::LoadInput { dst, input_name } => {
            let _ = writeln!(out, "    float4 {dst} = in_stage.{input_name};");
        }
        ShaderOp::LoadUniform { dst, binding_name } => {
            let _ = writeln!(out, "    float4 {dst} = {binding_name};");
        }
        ShaderOp::ConstVec4 { dst, value } => {
            let _ = writeln!(
                out,
                "    float4 {dst} = float4({:?}, {:?}, {:?}, {:?});",
                value[0], value[1], value[2], value[3]
            );
        }
        ShaderOp::Add { dst, lhs, rhs } => {
            let _ = writeln!(out, "    float4 {dst} = ({lhs} + {rhs});");
        }
        ShaderOp::Mul { dst, lhs, rhs } => {
            let _ = writeln!(out, "    float4 {dst} = ({lhs} * {rhs});");
        }
        ShaderOp::Clamp01 { dst, src } => {
            let _ = writeln!(out, "    float4 {dst} = clamp({src}, 0.0, 1.0);");
        }
        ShaderOp::Mix { dst, a, b, factor } => {
            let _ = writeln!(out, "    float4 {dst} = mix({a}, {b}, {factor:?});");
        }
        ShaderOp::StoreOutput { output_name, src } => {
            let _ = writeln!(out, "    out_stage.{output_name} = {src};");
        }
    }
}

fn emit_spirv(ir: &ShaderModuleIr) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "; resec-module: {} stage=fragment", ir.module_id);
    out.push_str("OpCapability Shader\nOpMemoryModel Logical GLSL450\n");
    let _ = writeln!(
        out,
        "OpEntryPoint Fragment %{} \"{}\"",
        ir.entry_point, ir.entry_point
    );
    for inp in &ir.inputs {
        let _ = writeln!(out, "OpDecorate %in_{} Location {}", inp.name, inp.location);
    }
    for out_var in &ir.outputs {
        let _ = writeln!(
            out,
            "OpDecorate %out_{} Location {}",
            out_var.name, out_var.location
        );
    }
    for bind in &ir.bindings {
        let _ = writeln!(
            out,
            "OpDecorate %ubo_{} DescriptorSet {}",
            bind.name, bind.set
        );
        let _ = writeln!(
            out,
            "OpDecorate %ubo_{} Binding {}",
            bind.name, bind.binding
        );
    }
    for inp in &ir.inputs {
        let _ = writeln!(out, "%in_{} = OpVariable %ptr_Input Input", inp.name);
    }
    for out_var in &ir.outputs {
        let _ = writeln!(out, "%out_{} = OpVariable %ptr_Output Output", out_var.name);
    }
    for bind in &ir.bindings {
        let _ = writeln!(out, "%ubo_{} = OpVariable %ptr_Uniform Uniform", bind.name);
    }
    let _ = writeln!(out, "%{} = OpFunction %void None %fn_type", ir.entry_point);
    for op in &ir.ops {
        emit_spirv_op(op, &mut out);
    }
    out.push_str("OpFunctionEnd\n");
    out
}

fn emit_spirv_op(op: &ShaderOp, out: &mut String) {
    match op {
        ShaderOp::LoadInput { dst, input_name } => {
            let _ = writeln!(out, "%{dst} = OpLoad %v4float %in_{input_name}");
        }
        ShaderOp::LoadUniform { dst, binding_name } => {
            let _ = writeln!(out, "%{dst} = OpLoad %v4float %ubo_{binding_name}");
        }
        ShaderOp::ConstVec4 { dst, value } => {
            let _ = writeln!(
                out,
                "%{dst} = OpConstantComposite %v4float {:?} {:?} {:?} {:?}",
                value[0], value[1], value[2], value[3]
            );
        }
        ShaderOp::Add { dst, lhs, rhs } => {
            let _ = writeln!(out, "%{dst} = OpFAdd %v4float %{lhs} %{rhs}");
        }
        ShaderOp::Mul { dst, lhs, rhs } => {
            let _ = writeln!(out, "%{dst} = OpFMul %v4float %{lhs} %{rhs}");
        }
        ShaderOp::Clamp01 { dst, src } => {
            let _ = writeln!(
                out,
                "%{dst} = OpExtInst %v4float %glsl FClamp %{src} 0.0 1.0"
            );
        }
        ShaderOp::Mix { dst, a, b, factor } => {
            let _ = writeln!(
                out,
                "%{dst} = OpExtInst %v4float %glsl FMix %{a} %{b} {factor:?}"
            );
        }
        ShaderOp::StoreOutput { output_name, src } => {
            let _ = writeln!(out, "OpStore %out_{output_name} %{src}");
        }
    }
}

fn parse_module_header(source: &str, prefix: &str) -> String {
    for line in source.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            if let Some(id) = rest.split_whitespace().next() {
                if !id.is_empty() {
                    return id.to_owned();
                }
            }
        }
    }
    "shader_module".to_owned()
}

#[derive(Clone, Copy)]
enum IoDirection {
    Input,
    Output,
}

#[derive(Clone, Copy)]
enum OutputSyntax {
    Bare,
    HlslOutput,
    MslOutStage,
}

enum SpirvMetaAction {
    EntryPoint(String),
    Handled,
    NotMeta,
}

fn vec4_f32_ty() -> ShaderType {
    ShaderType::Vec4(ShaderScalarType::F32)
}

fn parse_glsl(source: &str) -> Result<ShaderModuleIr, String> {
    if !source.contains("#version") {
        return Err("GLSL source must contain #version directive".to_owned());
    }
    let module_id = parse_module_header(source, "// resec-module:");
    let mut entry_point = None;
    let mut inputs = Vec::new();
    let mut outputs = Vec::new();
    let mut bindings = Vec::new();
    let mut ops = Vec::new();

    for raw in source.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with("//") || line.starts_with('#') || line == "}" {
            continue;
        }
        if parse_glsl_decl(line, &mut inputs, &mut outputs, &mut bindings)? {
            continue;
        }
        if let Some(after) = line.strip_prefix("void ") {
            let name = after
                .split('(')
                .next()
                .map(str::trim)
                .ok_or_else(|| "malformed GLSL entry point".to_owned())?;
            entry_point = Some(name.to_owned());
            continue;
        }
        let op = parse_c_like_op(line, "vec4 ", "", &bindings, OutputSyntax::Bare)?;
        ops.push(op);
    }

    Ok(ShaderModuleIr {
        module_id,
        stage: ShaderStage::Fragment,
        entry_point: entry_point.ok_or_else(|| "missing GLSL entry point".to_owned())?,
        inputs,
        outputs,
        bindings,
        ops,
    })
}

fn parse_glsl_decl(
    line: &str,
    inputs: &mut Vec<ShaderIoVar>,
    outputs: &mut Vec<ShaderIoVar>,
    bindings: &mut Vec<ShaderBinding>,
) -> Result<bool, String> {
    if let Some(rest) = line.strip_prefix("layout(location = ") {
        let (loc_str, tail) = rest
            .split_once(')')
            .ok_or_else(|| format!("malformed GLSL layout line: {line}"))?;
        let location = loc_str
            .trim()
            .parse::<u32>()
            .map_err(|err| format!("invalid GLSL location: {err}"))?;
        let tail = tail.trim();
        if let Some(name) = tail.strip_prefix("in vec4 ") {
            inputs.push(ShaderIoVar {
                location,
                name: strip_semi(name),
                ty: vec4_f32_ty(),
            });
            return Ok(true);
        }
        if let Some(name) = tail.strip_prefix("out vec4 ") {
            outputs.push(ShaderIoVar {
                location,
                name: strip_semi(name),
                ty: vec4_f32_ty(),
            });
            return Ok(true);
        }
        return Err(format!("unsupported GLSL layout declaration: {line}"));
    }
    if let Some(rest) = line.strip_prefix("layout(set = ") {
        let (coords, tail) = rest
            .split_once(')')
            .ok_or_else(|| format!("malformed GLSL binding: {line}"))?;
        let (set_s, bind_s) = coords
            .split_once(',')
            .ok_or_else(|| format!("malformed GLSL set/binding: {line}"))?;
        let set = set_s
            .trim()
            .parse::<u32>()
            .map_err(|err| format!("invalid set: {err}"))?;
        let binding = bind_s
            .trim()
            .strip_prefix("binding =")
            .map(str::trim)
            .ok_or_else(|| format!("missing binding= in: {line}"))?
            .parse::<u32>()
            .map_err(|err| format!("invalid binding: {err}"))?;
        let inner = tail
            .split('{')
            .nth(1)
            .and_then(|s| s.split('}').next())
            .and_then(|s| s.trim().strip_prefix("vec4 "))
            .ok_or_else(|| format!("malformed GLSL uniform block: {line}"))?;
        bindings.push(ShaderBinding {
            set,
            binding,
            name: strip_semi(inner),
            ty: vec4_f32_ty(),
            read_only: true,
        });
        return Ok(true);
    }
    Ok(false)
}

fn parse_hlsl(source: &str) -> Result<ShaderModuleIr, String> {
    if !source.contains("SV_Target") {
        return Err("HLSL source must contain SV_Target output semantic".to_owned());
    }
    let module_id = parse_module_header(source, "// resec-module:");
    let mut inputs = Vec::new();
    let mut outputs = Vec::new();
    let mut bindings = Vec::new();
    let mut ops = Vec::new();
    let mut entry_point = None;
    let mut section = "";

    for raw in source.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with("//") {
            continue;
        }
        if line == "struct VsIn {" {
            section = "in";
            continue;
        }
        if line == "struct PsOut {" {
            section = "out";
            continue;
        }
        if line == "};" {
            section = "";
            continue;
        }
        if section == "in" || section == "out" {
            let dir = if section == "in" {
                IoDirection::Input
            } else {
                IoDirection::Output
            };
            parse_hlsl_struct_field(line, dir, &mut inputs, &mut outputs)?;
            continue;
        }
        if line.starts_with("cbuffer ") {
            bindings.push(parse_hlsl_cbuffer(line)?);
            continue;
        }
        if line == "PsOut output;" || line == "return output;" || line == "}" {
            continue;
        }
        if let Some(after) = line.strip_prefix("PsOut ") {
            if after.contains('(') {
                entry_point = after.split('(').next().map(|s| s.trim().to_owned());
                continue;
            }
        }
        ops.push(parse_c_like_op(
            line,
            "float4 ",
            "input.",
            &bindings,
            OutputSyntax::HlslOutput,
        )?);
    }

    Ok(ShaderModuleIr {
        module_id,
        stage: ShaderStage::Fragment,
        entry_point: entry_point.ok_or_else(|| "missing HLSL entry point".to_owned())?,
        inputs,
        outputs,
        bindings,
        ops,
    })
}

fn parse_hlsl_struct_field(
    line: &str,
    dir: IoDirection,
    inputs: &mut Vec<ShaderIoVar>,
    outputs: &mut Vec<ShaderIoVar>,
) -> Result<(), String> {
    let body = strip_semi(line);
    let (lhs, semantic) = body
        .split_once(':')
        .ok_or_else(|| format!("malformed HLSL field: {line}"))?;
    let name = lhs
        .trim()
        .strip_prefix("float4 ")
        .map(str::trim)
        .ok_or_else(|| format!("malformed HLSL float4 field: {line}"))?
        .to_owned();
    let sem = semantic.trim();
    match dir {
        IoDirection::Input => {
            let loc = sem
                .strip_prefix("TEXCOORD")
                .ok_or_else(|| format!("expected TEXCOORD semantic in: {line}"))?
                .parse::<u32>()
                .map_err(|err| format!("invalid TEXCOORD index: {err}"))?;
            inputs.push(ShaderIoVar {
                location: loc,
                name,
                ty: vec4_f32_ty(),
            });
        }
        IoDirection::Output => {
            let loc = sem
                .strip_prefix("SV_Target")
                .ok_or_else(|| format!("expected SV_Target semantic in: {line}"))?
                .parse::<u32>()
                .map_err(|err| format!("invalid SV_Target index: {err}"))?;
            outputs.push(ShaderIoVar {
                location: loc,
                name,
                ty: vec4_f32_ty(),
            });
        }
    }
    Ok(())
}

fn parse_hlsl_cbuffer(line: &str) -> Result<ShaderBinding, String> {
    let reg = line
        .split("register(")
        .nth(1)
        .and_then(|s| s.split(')').next())
        .ok_or_else(|| format!("malformed HLSL cbuffer register: {line}"))?;
    let (b_str, s_str) = reg
        .split_once(',')
        .ok_or_else(|| format!("malformed HLSL register args: {line}"))?;
    let binding = b_str
        .trim()
        .strip_prefix('b')
        .ok_or_else(|| format!("invalid HLSL b-register: {line}"))?
        .parse::<u32>()
        .map_err(|err| format!("invalid b-register index: {err}"))?;
    let set = s_str
        .trim()
        .strip_prefix("space")
        .ok_or_else(|| format!("invalid HLSL space: {line}"))?
        .parse::<u32>()
        .map_err(|err| format!("invalid space index: {err}"))?;
    let name = line
        .split('{')
        .nth(1)
        .and_then(|s| s.split('}').next())
        .and_then(|s| s.trim().strip_prefix("float4 "))
        .map(strip_semi)
        .ok_or_else(|| format!("malformed HLSL cbuffer field: {line}"))?;
    Ok(ShaderBinding {
        set,
        binding,
        name,
        ty: vec4_f32_ty(),
        read_only: true,
    })
}

fn parse_wgsl(source: &str) -> Result<ShaderModuleIr, String> {
    if !source.contains("@fragment") {
        return Err("WGSL source must contain @fragment entry point".to_owned());
    }
    let module_id = parse_module_header(source, "// resec-module:");
    let mut inputs = Vec::new();
    let mut outputs = Vec::new();
    let mut bindings = Vec::new();
    let mut ops = Vec::new();
    let mut entry_point = None;
    let mut section = "";

    for raw in source.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with("//") {
            continue;
        }
        if line == "struct StageIn {" {
            section = "in";
            continue;
        }
        if line == "struct StageOut {" {
            section = "out";
            continue;
        }
        if line == "}" {
            section = "";
            continue;
        }
        if section == "in" || section == "out" {
            let io = parse_wgsl_io_var(line)?;
            if section == "in" {
                inputs.push(io);
            } else {
                outputs.push(io);
            }
            continue;
        }
        if line.starts_with("@group(") {
            bindings.push(parse_wgsl_binding(line)?);
            continue;
        }
        if let Some(after) = line.strip_prefix("@fragment fn ") {
            entry_point = after.split('(').next().map(|s| s.trim().to_owned());
            continue;
        }
        if line == "var out_stage: StageOut;" || line == "return out_stage;" {
            continue;
        }
        ops.push(parse_wgsl_op(line, &bindings)?);
    }

    Ok(ShaderModuleIr {
        module_id,
        stage: ShaderStage::Fragment,
        entry_point: entry_point.ok_or_else(|| "missing WGSL entry point".to_owned())?,
        inputs,
        outputs,
        bindings,
        ops,
    })
}

fn parse_wgsl_io_var(line: &str) -> Result<ShaderIoVar, String> {
    let rest = line
        .strip_prefix("@location(")
        .ok_or_else(|| format!("malformed WGSL struct field: {line}"))?;
    let (loc_s, tail) = rest
        .split_once(')')
        .ok_or_else(|| format!("malformed WGSL @location: {line}"))?;
    let location = loc_s
        .trim()
        .parse::<u32>()
        .map_err(|err| format!("invalid WGSL location: {err}"))?;
    let name = tail
        .split(':')
        .next()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("missing WGSL field name: {line}"))?;
    Ok(ShaderIoVar {
        location,
        name,
        ty: vec4_f32_ty(),
    })
}

fn parse_wgsl_binding(line: &str) -> Result<ShaderBinding, String> {
    let rest = line
        .strip_prefix("@group(")
        .ok_or_else(|| format!("malformed WGSL @group: {line}"))?;
    let (set_s, after_group) = rest
        .split_once(')')
        .ok_or_else(|| format!("malformed WGSL @group: {line}"))?;
    let after_bind = after_group
        .trim()
        .strip_prefix("@binding(")
        .ok_or_else(|| format!("missing WGSL @binding: {line}"))?;
    let (bind_s, tail) = after_bind
        .split_once(')')
        .ok_or_else(|| format!("malformed WGSL @binding: {line}"))?;
    let name = tail
        .trim()
        .strip_prefix("var<uniform>")
        .and_then(|s| s.split(':').next())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("malformed WGSL var<uniform>: {line}"))?;
    Ok(ShaderBinding {
        set: set_s
            .trim()
            .parse::<u32>()
            .map_err(|err| format!("invalid WGSL group: {err}"))?,
        binding: bind_s
            .trim()
            .parse::<u32>()
            .map_err(|err| format!("invalid WGSL binding: {err}"))?,
        name,
        ty: vec4_f32_ty(),
        read_only: true,
    })
}

fn parse_wgsl_op(line: &str, bindings: &[ShaderBinding]) -> Result<ShaderOp, String> {
    let clean = strip_semi(line);
    if let Some(rest) = clean.strip_prefix("out_stage.") {
        let (out_name, src) = rest
            .split_once('=')
            .ok_or_else(|| format!("malformed WGSL store: {line}"))?;
        return Ok(ShaderOp::StoreOutput {
            output_name: out_name.trim().to_owned(),
            src: src.trim().to_owned(),
        });
    }
    let body = clean
        .strip_prefix("let ")
        .ok_or_else(|| format!("unsupported WGSL statement: {line}"))?;
    let (lhs_part, expr) = body
        .split_once('=')
        .ok_or_else(|| format!("malformed WGSL let: {line}"))?;
    let dst = lhs_part
        .split(':')
        .next()
        .map(|s| s.trim().to_owned())
        .ok_or_else(|| format!("missing WGSL binding target: {line}"))?;
    parse_expr_rhs(&dst, expr.trim(), "in_stage.", "vec4<f32>(", bindings)
}

fn parse_msl(source: &str) -> Result<ShaderModuleIr, String> {
    if !source.contains("#include <metal_stdlib>") {
        return Err("MSL source must contain #include <metal_stdlib>".to_owned());
    }
    let module_id = parse_module_header(source, "// resec-module:");
    let mut set_overrides = BTreeMap::new();
    let mut inputs = Vec::new();
    let mut outputs = Vec::new();
    let mut bindings = Vec::new();
    let mut ops = Vec::new();
    let mut entry_point = None;
    let mut section = "";

    for raw in source.lines() {
        let line = raw.trim();
        if let Some(rest) = line.strip_prefix("// msl-set:") {
            if let Some((name, set_s)) = rest.trim().split_once('=') {
                if let Ok(set) = set_s.trim().parse::<u32>() {
                    set_overrides.insert(name.trim().to_owned(), set);
                }
            }
            continue;
        }
        if line.is_empty()
            || line.starts_with("//")
            || line.starts_with('#')
            || line == "using namespace metal;"
        {
            continue;
        }
        if line == "struct MslIn {" {
            section = "in";
            continue;
        }
        if line == "struct MslOut {" {
            section = "out";
            continue;
        }
        if line == "};" {
            section = "";
            continue;
        }
        if section == "in" || section == "out" {
            let dir = if section == "in" {
                IoDirection::Input
            } else {
                IoDirection::Output
            };
            parse_msl_struct_field(line, dir, &mut inputs, &mut outputs)?;
            continue;
        }
        if let Some(after) = line.strip_prefix("fragment MslOut ") {
            entry_point = Some(parse_msl_signature(after, &set_overrides, &mut bindings)?);
            continue;
        }
        if line == "MslOut out_stage;" || line == "return out_stage;" || line == "}" {
            continue;
        }
        ops.push(parse_c_like_op(
            line,
            "float4 ",
            "in_stage.",
            &bindings,
            OutputSyntax::MslOutStage,
        )?);
    }

    Ok(ShaderModuleIr {
        module_id,
        stage: ShaderStage::Fragment,
        entry_point: entry_point.ok_or_else(|| "missing MSL entry point".to_owned())?,
        inputs,
        outputs,
        bindings,
        ops,
    })
}

fn parse_msl_struct_field(
    line: &str,
    dir: IoDirection,
    inputs: &mut Vec<ShaderIoVar>,
    outputs: &mut Vec<ShaderIoVar>,
) -> Result<(), String> {
    let body = line
        .trim()
        .strip_prefix("float4 ")
        .ok_or_else(|| format!("malformed MSL struct field: {line}"))?;
    let (name, attr) = body
        .split_once("[[")
        .ok_or_else(|| format!("missing MSL attribute: {line}"))?;
    let tag = match dir {
        IoDirection::Input => "attribute(",
        IoDirection::Output => "color(",
    };
    let loc = attr
        .strip_prefix(tag)
        .and_then(|s| s.split(')').next())
        .ok_or_else(|| format!("malformed MSL location attr: {line}"))?
        .trim()
        .parse::<u32>()
        .map_err(|err| format!("invalid MSL slot index: {err}"))?;
    let var = ShaderIoVar {
        location: loc,
        name: name.trim().to_owned(),
        ty: vec4_f32_ty(),
    };
    match dir {
        IoDirection::Input => inputs.push(var),
        IoDirection::Output => outputs.push(var),
    }
    Ok(())
}

fn parse_msl_signature(
    sig: &str,
    set_overrides: &BTreeMap<String, u32>,
    bindings: &mut Vec<ShaderBinding>,
) -> Result<String, String> {
    let (entry, rest) = sig
        .split_once('(')
        .ok_or_else(|| format!("malformed MSL entry signature: {sig}"))?;
    let params = rest
        .rsplit_once(')')
        .map(|(p, _)| p)
        .ok_or_else(|| format!("missing closing paren in MSL signature: {sig}"))?;
    for param in params.split(',') {
        let p = param.trim();
        if let Some(after) = p.strip_prefix("constant float4& ") {
            let (name_s, buf_s) = after
                .split_once("[[buffer(")
                .ok_or_else(|| format!("malformed MSL buffer param: {p}"))?;
            let name = name_s.trim().to_owned();
            let binding = buf_s
                .split(')')
                .next()
                .ok_or_else(|| format!("malformed MSL buffer index: {p}"))?
                .trim()
                .parse::<u32>()
                .map_err(|err| format!("invalid MSL buffer index: {err}"))?;
            let set = set_overrides.get(&name).copied().unwrap_or(0);
            bindings.push(ShaderBinding {
                set,
                binding,
                name,
                ty: vec4_f32_ty(),
                read_only: true,
            });
        }
    }
    Ok(entry.trim().to_owned())
}

fn parse_spirv(source: &str) -> Result<ShaderModuleIr, String> {
    if !source.contains("OpCapability Shader") {
        return Err("SPIR-V assembly must contain OpCapability Shader".to_owned());
    }
    let module_id = parse_module_header(source, "; resec-module:");
    let mut entry_point = None;
    let mut in_locs = BTreeMap::new();
    let mut out_locs = BTreeMap::new();
    let mut ubo_sets = BTreeMap::new();
    let mut ubo_binds = BTreeMap::new();
    let mut inputs = Vec::new();
    let mut outputs = Vec::new();
    let mut bindings = Vec::new();
    let mut ops = Vec::new();

    for raw in source.lines() {
        let line = raw.trim();
        if line.is_empty()
            || line.starts_with(';')
            || line.starts_with("OpCapability")
            || line.starts_with("OpMemoryModel")
            || line == "OpFunctionEnd"
        {
            continue;
        }
        match parse_spirv_entry_or_meta(
            line,
            &mut in_locs,
            &mut out_locs,
            &mut ubo_sets,
            &mut ubo_binds,
            &mut inputs,
            &mut outputs,
            &mut bindings,
        )? {
            SpirvMetaAction::EntryPoint(ep) => {
                entry_point = Some(ep);
                continue;
            }
            SpirvMetaAction::Handled => continue,
            SpirvMetaAction::NotMeta => {}
        }
        ops.push(parse_spirv_op(line)?);
    }

    Ok(ShaderModuleIr {
        module_id,
        stage: ShaderStage::Fragment,
        entry_point: entry_point.ok_or_else(|| "missing SPIR-V OpEntryPoint".to_owned())?,
        inputs,
        outputs,
        bindings,
        ops,
    })
}

#[allow(clippy::too_many_arguments)]
fn parse_spirv_entry_or_meta(
    line: &str,
    in_locs: &mut BTreeMap<String, u32>,
    out_locs: &mut BTreeMap<String, u32>,
    ubo_sets: &mut BTreeMap<String, u32>,
    ubo_binds: &mut BTreeMap<String, u32>,
    inputs: &mut Vec<ShaderIoVar>,
    outputs: &mut Vec<ShaderIoVar>,
    bindings: &mut Vec<ShaderBinding>,
) -> Result<SpirvMetaAction, String> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.first() == Some(&"OpEntryPoint") {
        let ep = parts
            .get(2)
            .and_then(|s| s.strip_prefix('%'))
            .ok_or_else(|| format!("malformed OpEntryPoint: {line}"))?;
        return Ok(SpirvMetaAction::EntryPoint(ep.to_owned()));
    }
    if parts.first() == Some(&"OpDecorate") && parts.len() == 4 {
        let val = parts[3]
            .parse::<u32>()
            .map_err(|err| format!("invalid OpDecorate number: {err}"))?;
        if parts[2] == "Location" {
            if let Some(name) = parts[1].strip_prefix("%in_") {
                in_locs.insert(name.to_owned(), val);
            } else if let Some(name) = parts[1].strip_prefix("%out_") {
                out_locs.insert(name.to_owned(), val);
            }
        } else if let Some(name) = parts[1].strip_prefix("%ubo_") {
            if parts[2] == "DescriptorSet" {
                ubo_sets.insert(name.to_owned(), val);
            } else if parts[2] == "Binding" {
                ubo_binds.insert(name.to_owned(), val);
            }
        }
        return Ok(SpirvMetaAction::Handled);
    }
    if parts.len() >= 3 && parts[1] == "=" && parts[2] == "OpFunction" {
        return Ok(SpirvMetaAction::Handled);
    }
    if parts.len() == 5 && parts[1] == "=" && parts[2] == "OpVariable" {
        parse_spirv_variable(
            line, &parts, in_locs, out_locs, ubo_sets, ubo_binds, inputs, outputs, bindings,
        )?;
        return Ok(SpirvMetaAction::Handled);
    }
    Ok(SpirvMetaAction::NotMeta)
}

#[allow(clippy::too_many_arguments)]
fn parse_spirv_variable(
    line: &str,
    parts: &[&str],
    in_locs: &BTreeMap<String, u32>,
    out_locs: &BTreeMap<String, u32>,
    ubo_sets: &BTreeMap<String, u32>,
    ubo_binds: &BTreeMap<String, u32>,
    inputs: &mut Vec<ShaderIoVar>,
    outputs: &mut Vec<ShaderIoVar>,
    bindings: &mut Vec<ShaderBinding>,
) -> Result<(), String> {
    if parts[4] == "Input" {
        let name = parts[0]
            .strip_prefix("%in_")
            .ok_or_else(|| format!("malformed SPIR-V input variable: {line}"))?;
        inputs.push(ShaderIoVar {
            location: in_locs.get(name).copied().unwrap_or(0),
            name: name.to_owned(),
            ty: vec4_f32_ty(),
        });
    } else if parts[4] == "Output" {
        let name = parts[0]
            .strip_prefix("%out_")
            .ok_or_else(|| format!("malformed SPIR-V output variable: {line}"))?;
        outputs.push(ShaderIoVar {
            location: out_locs.get(name).copied().unwrap_or(0),
            name: name.to_owned(),
            ty: vec4_f32_ty(),
        });
    } else if parts[4] == "Uniform" {
        let name = parts[0]
            .strip_prefix("%ubo_")
            .ok_or_else(|| format!("malformed SPIR-V uniform variable: {line}"))?;
        bindings.push(ShaderBinding {
            set: ubo_sets.get(name).copied().unwrap_or(0),
            binding: ubo_binds.get(name).copied().unwrap_or(0),
            name: name.to_owned(),
            ty: vec4_f32_ty(),
            read_only: true,
        });
    } else {
        return Err(format!(
            "unsupported SPIR-V OpVariable storage class: {line}"
        ));
    }
    Ok(())
}

fn parse_spirv_op(line: &str) -> Result<ShaderOp, String> {
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.first() == Some(&"OpStore") && parts.len() == 3 {
        let out_name = parts[1]
            .strip_prefix("%out_")
            .ok_or_else(|| format!("malformed OpStore target: {line}"))?;
        let src = strip_pct(parts[2], line)?;
        return Ok(ShaderOp::StoreOutput {
            output_name: out_name.to_owned(),
            src,
        });
    }
    if parts.len() < 4 || parts[1] != "=" {
        return Err(format!("unrecognized SPIR-V instruction: {line}"));
    }
    let dst = strip_pct(parts[0], line)?;
    match parts[2] {
        "OpLoad" if parts.len() == 5 => {
            if let Some(name) = parts[4].strip_prefix("%in_") {
                Ok(ShaderOp::LoadInput {
                    dst,
                    input_name: name.to_owned(),
                })
            } else if let Some(name) = parts[4].strip_prefix("%ubo_") {
                Ok(ShaderOp::LoadUniform {
                    dst,
                    binding_name: name.to_owned(),
                })
            } else {
                Err(format!("unsupported OpLoad source: {line}"))
            }
        }
        "OpConstantComposite" if parts.len() == 8 => Ok(ShaderOp::ConstVec4 {
            dst,
            value: [
                parse_f32(parts[4])?,
                parse_f32(parts[5])?,
                parse_f32(parts[6])?,
                parse_f32(parts[7])?,
            ],
        }),
        "OpFAdd" if parts.len() == 6 => Ok(ShaderOp::Add {
            dst,
            lhs: strip_pct(parts[4], line)?,
            rhs: strip_pct(parts[5], line)?,
        }),
        "OpFMul" if parts.len() == 6 => Ok(ShaderOp::Mul {
            dst,
            lhs: strip_pct(parts[4], line)?,
            rhs: strip_pct(parts[5], line)?,
        }),
        "OpExtInst" if parts.get(5) == Some(&"FClamp") && parts.len() == 9 => {
            Ok(ShaderOp::Clamp01 {
                dst,
                src: strip_pct(parts[6], line)?,
            })
        }
        "OpExtInst" if parts.get(5) == Some(&"FMix") && parts.len() == 9 => Ok(ShaderOp::Mix {
            dst,
            a: strip_pct(parts[6], line)?,
            b: strip_pct(parts[7], line)?,
            factor: parse_f32(parts[8])?,
        }),
        other => Err(format!("unsupported SPIR-V instruction '{other}': {line}")),
    }
}

fn parse_c_like_op(
    line: &str,
    decl_prefix: &str,
    in_prefix: &str,
    bindings: &[ShaderBinding],
    output_syntax: OutputSyntax,
) -> Result<ShaderOp, String> {
    let clean = strip_semi(line);
    if let Some(after_decl) = clean.strip_prefix(decl_prefix) {
        let (dst, expr) = after_decl
            .split_once('=')
            .ok_or_else(|| format!("malformed assignment: {line}"))?;
        let ctor = if decl_prefix == "vec4 " {
            "vec4("
        } else {
            "float4("
        };
        return parse_expr_rhs(dst.trim(), expr.trim(), in_prefix, ctor, bindings);
    }
    let out_lhs = match output_syntax {
        OutputSyntax::Bare => clean.as_str(),
        OutputSyntax::HlslOutput => clean
            .strip_prefix("output.")
            .ok_or_else(|| format!("expected HLSL output. assignment: {line}"))?,
        OutputSyntax::MslOutStage => clean
            .strip_prefix("out_stage.")
            .ok_or_else(|| format!("expected MSL out_stage. assignment: {line}"))?,
    };
    let (out_name, src) = out_lhs
        .split_once('=')
        .ok_or_else(|| format!("malformed output store: {line}"))?;
    Ok(ShaderOp::StoreOutput {
        output_name: out_name.trim().to_owned(),
        src: src.trim().to_owned(),
    })
}

fn parse_expr_rhs(
    dst: &str,
    expr: &str,
    in_prefix: &str,
    ctor_prefix: &str,
    bindings: &[ShaderBinding],
) -> Result<ShaderOp, String> {
    if let Some(op) = parse_vec4_ctor(dst, expr, ctor_prefix)? {
        return Ok(op);
    }
    if let Some(op) = parse_binary_op(dst, expr) {
        return Ok(op);
    }
    if let Some(op) = parse_builtin_call(dst, expr)? {
        return Ok(op);
    }
    parse_var_load(dst, expr, in_prefix, bindings)
}

fn parse_vec4_ctor(dst: &str, expr: &str, ctor_prefix: &str) -> Result<Option<ShaderOp>, String> {
    let Some(args) = expr
        .strip_prefix(ctor_prefix)
        .and_then(|s| s.strip_suffix(')'))
    else {
        return Ok(None);
    };
    let vals: Vec<&str> = args.split(',').map(str::trim).collect();
    if vals.len() != 4 {
        return Err(format!("vec4/float4 constructor expects 4 args: {expr}"));
    }
    Ok(Some(ShaderOp::ConstVec4 {
        dst: dst.to_owned(),
        value: [
            parse_f32(vals[0])?,
            parse_f32(vals[1])?,
            parse_f32(vals[2])?,
            parse_f32(vals[3])?,
        ],
    }))
}

fn parse_binary_op(dst: &str, expr: &str) -> Option<ShaderOp> {
    let inner = expr.strip_prefix('(')?.strip_suffix(')')?;
    if let Some((lhs, rhs)) = inner.split_once('+') {
        return Some(ShaderOp::Add {
            dst: dst.to_owned(),
            lhs: lhs.trim().to_owned(),
            rhs: rhs.trim().to_owned(),
        });
    }
    if let Some((lhs, rhs)) = inner.split_once('*') {
        return Some(ShaderOp::Mul {
            dst: dst.to_owned(),
            lhs: lhs.trim().to_owned(),
            rhs: rhs.trim().to_owned(),
        });
    }
    None
}

fn parse_builtin_call(dst: &str, expr: &str) -> Result<Option<ShaderOp>, String> {
    if let Some(src) = expr
        .strip_prefix("saturate(")
        .and_then(|s| s.strip_suffix(')'))
    {
        return Ok(Some(ShaderOp::Clamp01 {
            dst: dst.to_owned(),
            src: src.trim().to_owned(),
        }));
    }
    if let Some(args) = expr
        .strip_prefix("clamp(")
        .and_then(|s| s.strip_suffix(')'))
    {
        let parts: Vec<&str> = args.split(',').map(str::trim).collect();
        if parts.len() != 3 {
            return Err(format!("clamp expects 3 args: {expr}"));
        }
        return Ok(Some(ShaderOp::Clamp01 {
            dst: dst.to_owned(),
            src: parts[0].to_owned(),
        }));
    }
    if let Some(args) = expr
        .strip_prefix("mix(")
        .or_else(|| expr.strip_prefix("lerp("))
        .and_then(|s| s.strip_suffix(')'))
    {
        let parts: Vec<&str> = args.split(',').map(str::trim).collect();
        if parts.len() != 3 {
            return Err(format!("mix/lerp expects 3 args: {expr}"));
        }
        return Ok(Some(ShaderOp::Mix {
            dst: dst.to_owned(),
            a: parts[0].to_owned(),
            b: parts[1].to_owned(),
            factor: parse_f32(parts[2])?,
        }));
    }
    Ok(None)
}

fn parse_var_load(
    dst: &str,
    expr: &str,
    in_prefix: &str,
    bindings: &[ShaderBinding],
) -> Result<ShaderOp, String> {
    let binding_names: HashSet<&str> = bindings.iter().map(|b| b.name.as_str()).collect();
    if !in_prefix.is_empty() {
        if let Some(in_name) = expr.strip_prefix(in_prefix) {
            return Ok(ShaderOp::LoadInput {
                dst: dst.to_owned(),
                input_name: in_name.trim().to_owned(),
            });
        }
    }
    if binding_names.contains(expr) {
        return Ok(ShaderOp::LoadUniform {
            dst: dst.to_owned(),
            binding_name: expr.to_owned(),
        });
    }
    if !in_prefix.is_empty() {
        return Err(format!(
            "unrecognized expression '{expr}' (expected '{in_prefix}<input>' or uniform)"
        ));
    }
    Ok(ShaderOp::LoadInput {
        dst: dst.to_owned(),
        input_name: expr.to_owned(),
    })
}

fn strip_semi(line: &str) -> String {
    line.trim().trim_end_matches(';').trim().to_owned()
}

fn strip_pct(tok: &str, line: &str) -> Result<String, String> {
    tok.strip_prefix('%')
        .map(str::to_owned)
        .ok_or_else(|| format!("expected %register in SPIR-V line: {line}"))
}

fn parse_f32(raw: &str) -> Result<f32, String> {
    raw.trim()
        .parse::<f32>()
        .map_err(|err| format!("invalid f32 literal '{raw}': {err}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emits_and_reparses_wgsl_preserving_hash() {
        let ir = ShaderModuleIr {
            module_id: "mod-rt".to_owned(),
            stage: ShaderStage::Fragment,
            entry_point: "main".to_owned(),
            inputs: vec![ShaderIoVar {
                location: 0,
                name: "v_uv".to_owned(),
                ty: vec4_f32_ty(),
            }],
            outputs: vec![ShaderIoVar {
                location: 0,
                name: "out_col".to_owned(),
                ty: vec4_f32_ty(),
            }],
            bindings: Vec::new(),
            ops: vec![
                ShaderOp::LoadInput {
                    dst: "uv".to_owned(),
                    input_name: "v_uv".to_owned(),
                },
                ShaderOp::Clamp01 {
                    dst: "c".to_owned(),
                    src: "uv".to_owned(),
                },
                ShaderOp::StoreOutput {
                    output_name: "out_col".to_owned(),
                    src: "c".to_owned(),
                },
            ],
        };
        let emitted = emit_shader(&ir, ShaderLanguage::Glsl, ShaderLanguage::Wgsl).expect("emit");
        let reparsed =
            parse_shader_subset(ShaderLanguage::Wgsl, &emitted.source_code).expect("parse");
        assert_eq!(
            shader_ir_sha256(&reparsed).expect("hash"),
            emitted.ir_sha256_hex
        );
    }
}
