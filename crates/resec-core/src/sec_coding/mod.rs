#![forbid(unsafe_code)]

//! Secure-coding vulnerability finder, non-weaponized proof harness, minimal remediation patcher,
//! evaluation metrics, and `SQLite` KG audit pipeline.

pub mod finder;

pub use finder::find_vulnerabilities;
