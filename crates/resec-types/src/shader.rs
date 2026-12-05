#![forbid(unsafe_code)]

//! Cross-target shader IR, translation artifacts, rasterized image diffing, and pipeline report types.

use serde::{Deserialize, Serialize};

/// Supported shader shading/intermediate languages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShaderLanguage {
    /// OpenGL / Vulkan GLSL (`#version 450`).
    Glsl,
    /// DirectX HLSL (Shader Model 6).
    Hlsl,
    /// WebGPU Shading Language (`WGSL`).
    Wgsl,
    /// Apple Metal Shading Language (`MSL`).
    Msl,
    /// Vulkan `SPIR-V` textual assembly (`SpirvAsm`).
    SpirvAsm,
}

/// Shader pipeline stage modeled by [`ShaderModuleIr`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShaderStage {
    /// Programmable vertex stage.
    Vertex,
    /// Programmable fragment / pixel stage.
    #[default]
    Fragment,
    /// Programmable compute stage.
    Compute,
}

/// Primitive scalar element type in shader type descriptors.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShaderScalarType {
    /// 32-bit IEEE float.
    F32,
    /// Signed 32-bit integer.
    I32,
    /// Unsigned 32-bit integer.
    U32,
    /// Boolean predicate.
    Bool,
}

/// Typed value classification for shader stage I/O and descriptor bindings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShaderType {
    /// Scalar primitive.
    Scalar(ShaderScalarType),
    /// Two-component vector.
    Vec2(ShaderScalarType),
    /// Three-component vector.
    Vec3(ShaderScalarType),
    /// Four-component vector.
    Vec4(ShaderScalarType),
    /// 4x4 single-precision float matrix (`Mat4F32`).
    Mat4F32,
}

/// Resource / uniform descriptor binding declared by a [`ShaderModuleIr`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShaderBinding {
    /// Descriptor set / bind group index.
    pub set: u32,
    /// Binding slot index within `set`.
    pub binding: u32,
    /// Uniform or buffer identifier.
    pub name: String,
    /// Value type of the bound resource.
    pub ty: ShaderType,
    /// Whether the resource is read-only.
    pub read_only: bool,
}

/// Stage input or output variable attached to an explicit location slot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShaderIoVar {
    /// Pipeline interface location index.
    pub location: u32,
    /// Interface variable name.
    pub name: String,
    /// Variable value type.
    pub ty: ShaderType,
}

/// Single SSA intermediate-representation instruction inside [`ShaderModuleIr`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShaderOp {
    /// Loads a stage input variable into SSA register `dst`.
    LoadInput { dst: String, input_name: String },
    /// Loads a uniform descriptor binding into SSA register `dst`.
    LoadUniform { dst: String, binding_name: String },
    /// Materializes a finite 4-component constant vector into `dst`.
    ConstVec4 { dst: String, value: [f32; 4] },
    /// Component-wise vector/scalar addition (`lhs + rhs`).
    Add {
        dst: String,
        lhs: String,
        rhs: String,
    },
    /// Component-wise vector/scalar multiplication (`lhs * rhs`).
    Mul {
        dst: String,
        lhs: String,
        rhs: String,
    },
    /// Clamps `src` component-wise to `[0.0, 1.0]`.
    Clamp01 { dst: String, src: String },
    /// Linearly interpolates `a` toward `b` by `factor` in `[0.0, 1.0]`.
    Mix {
        dst: String,
        a: String,
        b: String,
        factor: f32,
    },
    /// Writes SSA register `src` to stage output `output_name`.
    StoreOutput { output_name: String, src: String },
}

/// Validated typed SSA intermediate representation for a shader module.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShaderModuleIr {
    /// Unique module identifier.
    pub module_id: String,
    /// Pipeline execution stage.
    pub stage: ShaderStage,
    /// Entry-point function identifier.
    pub entry_point: String,
    /// Ordered stage input variables.
    #[serde(default)]
    pub inputs: Vec<ShaderIoVar>,
    /// Ordered stage output variables.
    #[serde(default)]
    pub outputs: Vec<ShaderIoVar>,
    /// Ordered descriptor / uniform bindings.
    #[serde(default)]
    pub bindings: Vec<ShaderBinding>,
    /// SSA instruction sequence terminating in one or more outputs.
    #[serde(default)]
    pub ops: Vec<ShaderOp>,
}

/// Emitted shader source artifact translated across [`ShaderLanguage`] targets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TranslatedShader {
    /// Original source shading language parsed into IR.
    pub source_language: ShaderLanguage,
    /// Emitted target shading language.
    pub target_language: ShaderLanguage,
    /// Entry-point symbol name.
    pub entry_point: String,
    /// Generated target source code.
    pub source_code: String,
    /// Canonical SHA-256 hex digest of the backing [`ShaderModuleIr`].
    pub ir_sha256_hex: String,
}

/// Deterministic 8-bit `RGBA` framebuffer image produced by software fragment rasterization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RgbaImage {
    /// Framebuffer width in pixels.
    pub width: u32,
    /// Framebuffer height in pixels.
    pub height: u32,
    /// Row-major `RGBA` pixel values (`width * height` entries).
    #[serde(default)]
    pub pixels: Vec<[u8; 4]>,
}

/// Quantitative pixel comparison report between reference and candidate rendered frames.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RenderedDiffReport {
    /// Framebuffer width in pixels.
    pub width: u32,
    /// Framebuffer height in pixels.
    pub height: u32,
    /// Total pixel count compared.
    pub total_pixels: usize,
    /// Count of pixels where at least one channel differed.
    pub mismatched_pixels: usize,
    /// Maximum absolute per-channel byte delta observed (`0..=255`).
    pub max_channel_delta: u8,
    /// Mean absolute error across all pixel channels (`0.0..=255.0`).
    pub mean_abs_error: f64,
    /// Configured maximum allowed per-channel delta.
    pub max_allowed_channel_delta: u8,
    /// Configured maximum allowed mean absolute error.
    pub max_allowed_mae: f64,
    /// `true` when both `max_channel_delta` and `mean_abs_error` stay within tolerances.
    pub passed: bool,
}

/// End-to-end audit report produced by `ShaderTranslationPipeline::run`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShaderPipelineReport {
    /// Unique translation run identifier.
    pub run_id: String,
    /// Source shader module identifier.
    pub module_id: String,
    /// Translated shader artifacts produced for requested targets.
    #[serde(default)]
    pub translations: Vec<TranslatedShader>,
    /// Per-target rendered differential comparison reports.
    #[serde(default)]
    pub diff_reports: Vec<(ShaderLanguage, RenderedDiffReport)>,
    /// `true` when all translations round-tripped cleanly, passed Sentinel, and cleared pixel diffs.
    pub passed: bool,
    /// Chronological pipeline audit entries.
    #[serde(default)]
    pub audit_log: Vec<String>,
}
