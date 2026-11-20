//! Authentication and credential subsystem: API key discovery, credential storage,
//! and Google OAuth 2.0 PKCE installed-app loopback integration.

pub mod api_key;
pub mod google_oauth;

pub use api_key::{
    find_env_keys, get_api_key_env_vars, get_env_api_key, resolve_api_key, CredentialStore,
    StoredCredentials, StoredOAuthCredential,
};
pub use google_oauth::{
    login_google_oauth, refresh_google_token, GoogleCredentials, GoogleLoopbackServer,
    GoogleOAuthConfig, DEFAULT_GOOGLE_AUTH_URL, DEFAULT_GOOGLE_SCOPES, DEFAULT_GOOGLE_TOKEN_URL,
    LOGIN_CANCELLED as GOOGLE_LOGIN_CANCELLED,
};
