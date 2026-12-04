#![forbid(unsafe_code)]

//! Clean-room binary porting pipeline: multi-format container triage, ABI validation, shim
//! synthesis, transactional binary patching, and differential verification.

pub mod patch;
pub mod shim;
pub mod triage;

pub use patch::{apply_patch_plan, validate_patch_plan};
pub use shim::{calling_convention_arg_registers, generate_shims, render_shim_module};
pub use triage::{sha256_bytes_hex, triage_binary_bytes, validate_abi_imports};
