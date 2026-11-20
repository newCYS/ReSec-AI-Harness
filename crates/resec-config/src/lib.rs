//! `OpenCode`-compatible configuration schema, layered discovery, and markdown
//! definitions for ReSec AI.

#![forbid(unsafe_code)]

pub mod discover;
pub mod markdown;
pub mod schema;

pub use discover::*;
pub use markdown::*;
pub use schema::*;
