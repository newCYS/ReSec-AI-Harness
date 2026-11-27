//! Server configuration, defaults, and HTTP Basic authentication settings.

use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

/// Default bind host (`127.0.0.1`).
pub const DEFAULT_HOST: &str = "127.0.0.1";
/// Default TCP port (`4096`).
pub const DEFAULT_PORT: u16 = 4096;
/// Maximum HTTP JSON request body size (4 MiB).
pub const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
/// Default SSE heartbeat cadence.
pub const DEFAULT_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(30);

/// HTTP Basic authentication credentials for `resec-server`.
#[derive(Clone, PartialEq, Eq)]
pub struct BasicAuthConfig {
    pub username: String,
    pub password: String,
}

impl fmt::Debug for BasicAuthConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BasicAuthConfig")
            .field("username", &self.username)
            .field("password", &"[REDACTED]")
            .finish()
    }
}

impl BasicAuthConfig {
    /// Load Basic auth settings from `RESEC_SERVER_PASSWORD` (falling back to
    /// `OPENCODE_SERVER_PASSWORD`) and `RESEC_SERVER_USERNAME` (falling back to
    /// `OPENCODE_SERVER_USERNAME`, default `"resec"`).
    #[must_use]
    pub fn from_env() -> Option<Self> {
        let password = std::env::var("RESEC_SERVER_PASSWORD")
            .ok()
            .filter(|value| !value.is_empty())
            .or_else(|| {
                std::env::var("OPENCODE_SERVER_PASSWORD")
                    .ok()
                    .filter(|value| !value.is_empty())
            })?;
        let username = std::env::var("RESEC_SERVER_USERNAME")
            .ok()
            .filter(|value| !value.is_empty())
            .or_else(|| {
                std::env::var("OPENCODE_SERVER_USERNAME")
                    .ok()
                    .filter(|value| !value.is_empty())
            })
            .unwrap_or_else(|| "resec".to_string());
        Some(Self { username, password })
    }
}

/// Configuration for starting the `resec-server` HTTP/SSE listener.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub host: String,
    pub port: u16,
    pub cwd: PathBuf,
    pub agent_dir: PathBuf,
    pub sessions_dir: Option<PathBuf>,
    pub daemon_socket: PathBuf,
    pub cors_origins: Vec<String>,
    pub auth: Option<BasicAuthConfig>,
    pub heartbeat_interval: Duration,
}

impl ServerConfig {
    /// Construct a configuration bound to `127.0.0.1:4096` targeting `daemon_socket`.
    #[must_use]
    pub fn new(cwd: PathBuf, agent_dir: PathBuf, daemon_socket: PathBuf) -> Self {
        Self {
            host: DEFAULT_HOST.to_string(),
            port: DEFAULT_PORT,
            cwd,
            agent_dir,
            sessions_dir: None,
            daemon_socket,
            cors_origins: Vec::new(),
            auth: None,
            heartbeat_interval: DEFAULT_HEARTBEAT_INTERVAL,
        }
    }

    #[must_use]
    pub fn with_host(mut self, host: impl Into<String>) -> Self {
        self.host = host.into();
        self
    }

    #[must_use]
    pub const fn with_port(mut self, port: u16) -> Self {
        self.port = port;
        self
    }

    #[must_use]
    pub fn with_sessions_dir(mut self, sessions_dir: Option<PathBuf>) -> Self {
        self.sessions_dir = sessions_dir;
        self
    }

    #[must_use]
    pub fn with_cors_origins(mut self, origins: Vec<String>) -> Self {
        self.cors_origins = origins;
        self
    }

    #[must_use]
    pub fn with_auth(mut self, auth: Option<BasicAuthConfig>) -> Self {
        self.auth = auth;
        self
    }

    #[must_use]
    pub const fn with_heartbeat_interval(mut self, interval: Duration) -> Self {
        self.heartbeat_interval = interval;
        self
    }

    /// Resolve the active sessions directory (`sessions_dir` override or `<agent_dir>/sessions`).
    #[must_use]
    pub fn effective_sessions_dir(&self) -> PathBuf {
        self.sessions_dir
            .clone()
            .unwrap_or_else(|| self.agent_dir.join("sessions"))
    }

    /// Build `DiscoveryOptions` scoped to `cwd`, isolating global/system config layers
    /// whenever `agent_dir` points to a non-default directory (such as a sandbox or test harness).
    #[must_use]
    pub fn discovery_options(&self) -> resec_config::DiscoveryOptions {
        let mut opts = resec_config::DiscoveryOptions::from_process_env(&self.cwd);
        let is_default_agent_dir = opts
            .home_dir
            .as_ref()
            .is_some_and(|home| home.join(".resec") == self.agent_dir);
        if !is_default_agent_dir {
            opts.home_dir = Some(self.agent_dir.clone());
            opts.global_config_dir = Some(self.agent_dir.clone());
            opts.include_system = false;
        }
        opts
    }
}
