#![forbid(unsafe_code)]

//! Deterministic `RGBA` fragment rasterizer and pixel-level differential verification.

use std::collections::{BTreeMap, HashMap};

use resec_types::shader::{RenderedDiffReport, RgbaImage, ShaderModuleIr, ShaderOp, ShaderStage};

use crate::shader::ir::validate_shader_ir;

const MAX_RENDER_DIMENSION: u32 = 256;

/// Deterministically rasterizes a validated [`ShaderStage::Fragment`] IR into an 8-bit `RGBA`
/// image of `(width, height)` (`1..=256`).
///
/// # Errors
///
/// Returns an error if dimensions are outside `1..=256`, `ir.stage` is not `Fragment`, `ir` fails
/// validation, a referenced uniform binding is missing, or a uniform contains non-finite floats.
pub fn render_fragment_ir(
    ir: &ShaderModuleIr,
    width: u32,
    height: u32,
    uniforms: &BTreeMap<String, [f32; 4]>,
) -> Result<RgbaImage, String> {
    if !(1..=MAX_RENDER_DIMENSION).contains(&width) || !(1..=MAX_RENDER_DIMENSION).contains(&height)
    {
        return Err(format!(
            "render dimensions must be within 1..={MAX_RENDER_DIMENSION}, got {width}x{height}"
        ));
    }
    if ir.stage != ShaderStage::Fragment {
        return Err(format!(
            "only Fragment shaders can be rasterized, got {:?}",
            ir.stage
        ));
    }
    validate_shader_ir(ir)?;
    validate_uniforms(uniforms)?;

    let total = usize::try_from(width)
        .ok()
        .and_then(|w| usize::try_from(height).ok().and_then(|h| w.checked_mul(h)))
        .ok_or_else(|| "framebuffer size overflow".to_owned())?;
    let mut pixels = Vec::with_capacity(total);
    let primary_output = ir
        .outputs
        .first()
        .map(|out| out.name.as_str())
        .ok_or_else(|| "shader module has no output".to_owned())?;

    let w_f32 = f64::from(width) as f32;
    let h_f32 = f64::from(height) as f32;

    for py in 0..height {
        let v = (f64::from(py) as f32 + 0.5) / h_f32;
        for px in 0..width {
            let u = (f64::from(px) as f32 + 0.5) / w_f32;
            let rgba = eval_fragment_pixel(ir, [u, v, 0.0, 1.0], uniforms, primary_output)?;
            pixels.push(quantize_rgba(rgba));
        }
    }

    Ok(RgbaImage {
        width,
        height,
        pixels,
    })
}

/// Compares `candidate` against `reference` pixel-by-pixel within channel delta and `MAE` limits.
///
/// # Errors
///
/// Returns an error if image dimensions are zero or mismatched, pixel buffer lengths mismatch
/// `width * height`, or `max_allowed_mae` is negative/non-finite.
pub fn compare_rendered_images(
    reference: &RgbaImage,
    candidate: &RgbaImage,
    max_allowed_channel_delta: u8,
    max_allowed_mae: f64,
) -> Result<RenderedDiffReport, String> {
    if !max_allowed_mae.is_finite() || max_allowed_mae < 0.0 {
        return Err(format!(
            "max_allowed_mae must be finite and >= 0.0, got {max_allowed_mae}"
        ));
    }
    validate_image_pair(reference, candidate)?;

    let mut mismatched_pixels = 0_usize;
    let mut max_channel_delta = 0_u8;
    let mut total_abs_error = 0_u64;

    for (ref_px, cand_px) in reference.pixels.iter().zip(candidate.pixels.iter()) {
        let mut px_exceeded = false;
        for ch in 0..4 {
            let delta = ref_px[ch].abs_diff(cand_px[ch]);
            if delta > max_channel_delta {
                max_channel_delta = delta;
            }
            if delta > max_allowed_channel_delta {
                px_exceeded = true;
            }
            total_abs_error = total_abs_error.saturating_add(u64::from(delta));
        }
        if px_exceeded {
            mismatched_pixels = mismatched_pixels.saturating_add(1);
        }
    }

    let total_pixels = reference.pixels.len();
    let total_channels = total_pixels.saturating_mul(4);
    let mean_abs_error = if total_channels == 0 {
        0.0
    } else {
        usize_or_u64_to_f64(total_abs_error) / usize_or_u64_to_f64(total_channels as u64)
    };
    let passed =
        max_channel_delta <= max_allowed_channel_delta && mean_abs_error <= max_allowed_mae;

    Ok(RenderedDiffReport {
        width: reference.width,
        height: reference.height,
        total_pixels,
        mismatched_pixels,
        max_channel_delta,
        mean_abs_error,
        max_allowed_channel_delta,
        max_allowed_mae,
        passed,
    })
}

fn validate_uniforms(uniforms: &BTreeMap<String, [f32; 4]>) -> Result<(), String> {
    for (name, val) in uniforms {
        if !val.iter().all(|c| c.is_finite()) {
            return Err(format!("uniform '{name}' contains non-finite value"));
        }
    }
    Ok(())
}

fn eval_fragment_pixel(
    ir: &ShaderModuleIr,
    uv: [f32; 4],
    uniforms: &BTreeMap<String, [f32; 4]>,
    primary_output: &str,
) -> Result<[f32; 4], String> {
    let mut regs: HashMap<&str, [f32; 4]> = HashMap::with_capacity(ir.ops.len());
    let mut outputs: HashMap<&str, [f32; 4]> = HashMap::with_capacity(ir.outputs.len());

    for op in &ir.ops {
        match op {
            ShaderOp::LoadInput { dst, .. } => {
                regs.insert(dst.as_str(), uv);
            }
            ShaderOp::LoadUniform { dst, binding_name } => {
                let val = uniforms
                    .get(binding_name)
                    .copied()
                    .ok_or_else(|| format!("missing uniform value for binding '{binding_name}'"))?;
                regs.insert(dst.as_str(), val);
            }
            ShaderOp::ConstVec4 { dst, value } => {
                regs.insert(dst.as_str(), *value);
            }
            ShaderOp::Add { dst, lhs, rhs } => {
                let a = get_reg(&regs, lhs)?;
                let b = get_reg(&regs, rhs)?;
                regs.insert(
                    dst.as_str(),
                    [a[0] + b[0], a[1] + b[1], a[2] + b[2], a[3] + b[3]],
                );
            }
            ShaderOp::Mul { dst, lhs, rhs } => {
                let a = get_reg(&regs, lhs)?;
                let b = get_reg(&regs, rhs)?;
                regs.insert(
                    dst.as_str(),
                    [a[0] * b[0], a[1] * b[1], a[2] * b[2], a[3] * b[3]],
                );
            }
            ShaderOp::Clamp01 { dst, src } => {
                let s = get_reg(&regs, src)?;
                regs.insert(
                    dst.as_str(),
                    [
                        s[0].clamp(0.0, 1.0),
                        s[1].clamp(0.0, 1.0),
                        s[2].clamp(0.0, 1.0),
                        s[3].clamp(0.0, 1.0),
                    ],
                );
            }
            ShaderOp::Mix { dst, a, b, factor } => {
                let va = get_reg(&regs, a)?;
                let vb = get_reg(&regs, b)?;
                let t = *factor;
                let inv = 1.0 - t;
                regs.insert(
                    dst.as_str(),
                    [
                        va[0] * inv + vb[0] * t,
                        va[1] * inv + vb[1] * t,
                        va[2] * inv + vb[2] * t,
                        va[3] * inv + vb[3] * t,
                    ],
                );
            }
            ShaderOp::StoreOutput { output_name, src } => {
                let val = get_reg(&regs, src)?;
                outputs.insert(output_name.as_str(), val);
            }
        }
    }

    outputs
        .get(primary_output)
        .copied()
        .ok_or_else(|| format!("shader execution did not populate output '{primary_output}'"))
}

fn get_reg(regs: &HashMap<&str, [f32; 4]>, name: &str) -> Result<[f32; 4], String> {
    regs.get(name)
        .copied()
        .ok_or_else(|| format!("undefined SSA register '{name}' during evaluation"))
}

fn quantize_rgba(val: [f32; 4]) -> [u8; 4] {
    [
        quantize_channel(val[0]),
        quantize_channel(val[1]),
        quantize_channel(val[2]),
        quantize_channel(val[3]),
    ]
}

fn quantize_channel(channel: f32) -> u8 {
    let clamped = if channel.is_finite() {
        channel.clamp(0.0, 1.0)
    } else {
        0.0
    };
    (clamped * 255.0).round() as u8
}

fn validate_image_pair(reference: &RgbaImage, candidate: &RgbaImage) -> Result<(), String> {
    if reference.width == 0 || reference.height == 0 {
        return Err("image dimensions must be non-zero".to_owned());
    }
    if reference.width != candidate.width || reference.height != candidate.height {
        return Err(format!(
            "image dimension mismatch: ref={}x{}, cand={}x{}",
            reference.width, reference.height, candidate.width, candidate.height
        ));
    }
    let expected_len = usize::try_from(reference.width)
        .ok()
        .and_then(|w| {
            usize::try_from(reference.height)
                .ok()
                .and_then(|h| w.checked_mul(h))
        })
        .ok_or_else(|| "image dimension pixel count overflow".to_owned())?;
    if reference.pixels.len() != expected_len || candidate.pixels.len() != expected_len {
        return Err(format!(
            "pixel buffer length mismatch: expected {expected_len}, ref={}, cand={}",
            reference.pixels.len(),
            candidate.pixels.len()
        ));
    }
    Ok(())
}

fn usize_or_u64_to_f64(value: u64) -> f64 {
    f64::from(u32::try_from(value).unwrap_or(u32::MAX))
}

#[cfg(test)]
mod tests {
    use resec_types::shader::{ShaderIoVar, ShaderScalarType, ShaderType};

    use super::*;

    #[test]
    fn identical_renders_produce_zero_delta_pass() {
        let v4 = ShaderType::Vec4(ShaderScalarType::F32);
        let ir = ShaderModuleIr {
            module_id: "grad".to_owned(),
            stage: ShaderStage::Fragment,
            entry_point: "main".to_owned(),
            inputs: vec![ShaderIoVar {
                location: 0,
                name: "v_uv".to_owned(),
                ty: v4,
            }],
            outputs: vec![ShaderIoVar {
                location: 0,
                name: "out_color".to_owned(),
                ty: v4,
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
                    output_name: "out_color".to_owned(),
                    src: "c".to_owned(),
                },
            ],
        };
        let uniforms = BTreeMap::new();
        let a = render_fragment_ir(&ir, 4, 4, &uniforms).expect("render a");
        let b = render_fragment_ir(&ir, 4, 4, &uniforms).expect("render b");
        let diff = compare_rendered_images(&a, &b, 0, 0.0).expect("compare");
        assert!(diff.passed);
        assert_eq!(diff.max_channel_delta, 0);
        assert_eq!(diff.mismatched_pixels, 0);
    }
}
