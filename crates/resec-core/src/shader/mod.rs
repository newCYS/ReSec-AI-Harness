#![forbid(unsafe_code)]

//! Cross-target shader IR validation, multi-language translation (`GLSL`/`HLSL`/`WGSL`/`MSL`/`SPIR-V`),
//! deterministic fragment rasterization, and rendered pixel differential verification.

pub mod ir;
pub mod pipeline;
pub mod render_diff;
pub mod translate;

pub use ir::{shader_ir_sha256, validate_shader_ir};
pub use pipeline::{ShaderPipelineConfig, ShaderTranslationPipeline};
pub use render_diff::{compare_rendered_images, render_fragment_ir};
pub use translate::{emit_shader, parse_shader_subset, translate_shader};
