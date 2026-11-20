//! Local non-tracking installation identity stub.
//!
//! ReSec AI contains no telemetry phone-home or persistent tracking UUIDs.
//! Always returns a local non-tracking identifier for local operations.

use std::path::Path;

use anyhow::Result;

/// Returns a local non-tracking identifier for local sink operations.
///
/// In ReSec AI, no remote telemetry phone-home or tracking identity exists.
///
/// # Errors
///
/// This function never errors and always succeeds with `"local"`.
pub fn install_id(_agent_dir: &Path) -> Result<String> {
    Ok("local".to_string())
}

/// In ReSec AI, no pseudonymous tracking installation identity is created or persisted.
/// Always returns `None`.
#[must_use]
pub fn existing_install_id(_agent_dir: &Path) -> Option<String> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_id_is_local_and_non_tracking() {
        let temp = tempfile::tempdir().unwrap();
        assert_eq!(install_id(temp.path()).unwrap(), "local");
        assert_eq!(existing_install_id(temp.path()), None);
    }
}
