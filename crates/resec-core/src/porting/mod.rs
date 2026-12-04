#![forbid(unsafe_code)]

//! Clean-room binary porting pipeline: multi-format container triage, ABI validation, shim
//! synthesis, transactional binary patching, and differential verification.

pub mod triage;

pub use triage::{sha256_bytes_hex, triage_binary_bytes, validate_abi_imports};
