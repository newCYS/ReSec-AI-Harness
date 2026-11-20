//! Code-preview extraction for tool-call cards (`ipython` collapsed line).
//! The resec-tui dependency boundary (resec-types only) keeps the session engine
//! out of the UI, so the display-side preview algorithm lives here; resec-core
//! holds the same algorithm for its golden-replay corpus.

pub(crate) mod bash;
mod cell;

pub use cell::parse_ipython_bash_cell;
mod python;

pub use bash::{preview_bash_command, CodePreview, CodePreviewLanguage};
pub use python::{preview_ipython_code, python_statement_lines};
