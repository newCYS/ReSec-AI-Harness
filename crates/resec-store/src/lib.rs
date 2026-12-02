//! Persistent session storage and rebuildable `SQLite` index for ReSec AI.
//!
//! `resec-store` owns two complementary modules:
//! - [`jsonl`]: append-only `JSONL` session tree (the sole authoritative source of truth).
//! - [`index`]: disposable, `WAL`-backed `SQLite` + `FTS5` cache rebuilt on demand from `JSONL`.

pub mod index;
pub mod jsonl;
pub mod kg;
