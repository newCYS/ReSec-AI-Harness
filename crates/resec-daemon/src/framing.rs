//! Private-frame codec re-export. The codec is the shared worker-socket wire
//! contract (served by this crate's workers, spoken by direct-attach clients
//! in resec-tui/resec-cli), so it lives in [`resec_types::daemon::framing`].

pub use resec_types::daemon::framing::*;
