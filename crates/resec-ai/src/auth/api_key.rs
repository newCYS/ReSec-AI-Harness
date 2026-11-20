//! API key discovery, precedence resolution, and credential storage.

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::{Arc, RwLock};

use serde::{Deserialize, Serialize};

pub use crate::env_api_keys::{find_env_keys, get_api_key_env_vars, get_env_api_key};

/// Stored OAuth credential attributes for a provider.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredOAuthCredential {
    pub access_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    #[serde(default = "default_token_type")]
    pub token_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
}

fn default_token_type() -> String {
    "Bearer".to_string()
}

/// Serialized schema for persistent credentials.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct StoredCredentials {
    #[serde(default)]
    pub api_keys: HashMap<String, String>,
    #[serde(default)]
    pub oauth: HashMap<String, StoredOAuthCredential>,
}

/// Thread-safe, in-memory and persistent credential store.
#[derive(Debug, Clone, Default)]
pub struct CredentialStore {
    state: Arc<RwLock<StoredCredentials>>,
}

impl CredentialStore {
    /// Create a new empty in-memory credential store.
    #[must_use]
    pub fn new() -> Self {
        Self {
            state: Arc::new(RwLock::new(StoredCredentials::default())),
        }
    }

    /// Explicit in-memory constructor.
    #[must_use]
    pub fn in_memory() -> Self {
        Self::new()
    }

    /// Load credentials from a JSON file. If file does not exist, returns empty store.
    ///
    /// # Errors
    /// Returns error message if file exists but contains invalid JSON.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, String> {
        let path = path.as_ref();
        if !path.exists() {
            return Ok(Self::new());
        }
        let content = fs::read_to_string(path)
            .map_err(|e| format!("Failed to read credential file {}: {e}", path.display()))?;
        let creds: StoredCredentials = serde_json::from_str(&content)
            .map_err(|e| format!("Invalid JSON in credential file {}: {e}", path.display()))?;
        Ok(Self {
            state: Arc::new(RwLock::new(creds)),
        })
    }

    /// Persist credentials to a JSON file atomically.
    ///
    /// # Errors
    /// Returns error message on I/O or serialization failure.
    pub fn save_to_file(&self, path: impl AsRef<Path>) -> Result<(), String> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("Failed to create directory {}: {e}", parent.display()))?;
        }

        let snapshot = {
            self.state
                .read()
                .map_err(|e| format!("Credential store lock error: {e}"))?
                .clone()
        };

        let json_text = serde_json::to_string_pretty(&snapshot)
            .map_err(|e| format!("Serialization error: {e}"))?;

        let temp_path = path.with_extension("tmp");
        fs::write(&temp_path, json_text)
            .map_err(|e| format!("Failed to write temporary file: {e}"))?;
        fs::rename(&temp_path, path)
            .map_err(|e| format!("Failed to persist credentials to {}: {e}", path.display()))?;
        Ok(())
    }

    /// Get API key for a provider if stored.
    #[must_use]
    pub fn get_api_key(&self, provider: &str) -> Option<String> {
        self.state
            .read()
            .ok()
            .and_then(|guard| guard.api_keys.get(provider).cloned())
    }

    /// Set API key for a provider.
    pub fn set_api_key(&self, provider: impl Into<String>, key: impl Into<String>) {
        if let Ok(mut guard) = self.state.write() {
            guard.api_keys.insert(provider.into(), key.into());
        }
    }

    /// Remove API key for a provider.
    #[must_use]
    pub fn remove_api_key(&self, provider: &str) -> Option<String> {
        self.state
            .write()
            .ok()
            .and_then(|mut guard| guard.api_keys.remove(provider))
    }

    /// Get OAuth credentials for a provider if stored.
    #[must_use]
    pub fn get_oauth(&self, provider: &str) -> Option<StoredOAuthCredential> {
        self.state
            .read()
            .ok()
            .and_then(|guard| guard.oauth.get(provider).cloned())
    }

    /// Set OAuth credentials for a provider.
    pub fn set_oauth(&self, provider: impl Into<String>, cred: StoredOAuthCredential) {
        if let Ok(mut guard) = self.state.write() {
            guard.oauth.insert(provider.into(), cred);
        }
    }

    /// Remove OAuth credentials for a provider.
    #[must_use]
    pub fn remove_oauth(&self, provider: &str) -> Option<StoredOAuthCredential> {
        self.state
            .write()
            .ok()
            .and_then(|mut guard| guard.oauth.remove(provider))
    }

    /// Serialize store state into `serde_json` Value.
    #[must_use]
    pub fn to_json_value(&self) -> serde_json::Value {
        self.state
            .read()
            .map(|guard| serde_json::to_value(&*guard).unwrap_or_default())
            .unwrap_or_default()
    }

    /// Create store from a `serde_json` Value.
    ///
    /// # Errors
    /// Returns error if Value does not match `StoredCredentials` structure.
    pub fn from_json_value(val: serde_json::Value) -> Result<Self, String> {
        let creds: StoredCredentials =
            serde_json::from_value(val).map_err(|e| format!("Invalid credentials JSON: {e}"))?;
        Ok(Self {
            state: Arc::new(RwLock::new(creds)),
        })
    }
}

/// Resolve an API key for a provider:
/// 1. Credential store check (if provided).
/// 2. Environment variable check (`get_env_api_key`).
#[must_use]
pub fn resolve_api_key(provider: &str, store: Option<&CredentialStore>) -> Option<String> {
    if let Some(store) = store {
        if let Some(key) = store.get_api_key(provider) {
            let trimmed = key.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }

    get_env_api_key(provider)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_credential_store_get_set_remove() {
        let store = CredentialStore::in_memory();
        assert_eq!(store.get_api_key("google"), None);

        store.set_api_key("google", "test-gemini-key");
        assert_eq!(
            store.get_api_key("google").as_deref(),
            Some("test-gemini-key")
        );

        let removed = store.remove_api_key("google");
        assert_eq!(removed.as_deref(), Some("test-gemini-key"));
        assert_eq!(store.get_api_key("google"), None);
    }

    #[test]
    fn test_credential_store_oauth_get_set_remove() {
        let store = CredentialStore::in_memory();
        let oauth_cred = StoredOAuthCredential {
            access_token: "ya29.test-access".to_string(),
            refresh_token: Some("1//test-refresh".to_string()),
            expires_at: Some(1_700_000_000_000),
            token_type: "Bearer".to_string(),
            scope: Some("https://www.googleapis.com/auth/generative-language".to_string()),
        };

        store.set_oauth("google", oauth_cred.clone());
        assert_eq!(store.get_oauth("google"), Some(oauth_cred));

        let removed = store.remove_oauth("google");
        assert!(removed.is_some());
        assert_eq!(store.get_oauth("google"), None);
    }

    #[test]
    fn test_credential_store_json_serialization() {
        let store = CredentialStore::in_memory();
        store.set_api_key("google", "AIzaSyTest");
        store.set_oauth(
            "google",
            StoredOAuthCredential {
                access_token: "access-token-123".to_string(),
                refresh_token: None,
                expires_at: None,
                token_type: "Bearer".to_string(),
                scope: None,
            },
        );

        let json_val = store.to_json_value();
        assert_eq!(json_val["api_keys"]["google"], "AIzaSyTest");
        assert_eq!(
            json_val["oauth"]["google"]["access_token"],
            "access-token-123"
        );

        let loaded = CredentialStore::from_json_value(json_val).unwrap();
        assert_eq!(loaded.get_api_key("google").as_deref(), Some("AIzaSyTest"));
    }

    #[test]
    fn test_resolve_api_key_precedence() {
        let store = CredentialStore::in_memory();
        store.set_api_key("google", "stored-key");

        // Stored key overrides env
        assert_eq!(
            resolve_api_key("google", Some(&store)),
            Some("stored-key".to_string())
        );

        // Empty store falls back to env if set, or None
        let empty_store = CredentialStore::in_memory();
        let _ = resolve_api_key("nonexistent-test-provider", Some(&empty_store));
    }
}
