#![forbid(unsafe_code)]

//! Cross-target shader IR validation, multi-language translation (`GLSL`/`HLSL`/`WGSL`/`MSL`/`SPIR-V`),
//! deterministic fragment rasterization, and rendered pixel differential verification.

pub mod ir;
pub mod translate;

pub use ir::{shader_ir_sha256, validate_shader_ir};
pub use translate::{emit_shader, parse_shader_subset, translate_shader};
