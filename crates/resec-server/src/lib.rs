//! OpenCode-compatible HTTP and Server-Sent Events server backed by `resec-daemon`.

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Context as _;
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

mod auth;
mod bridge;
pub mod config;
mod events;
mod http1;
mod openapi;
mod router;
mod routes;

pub use config::{
    BasicAuthConfig, ServerConfig, DEFAULT_HEARTBEAT_INTERVAL, DEFAULT_HOST, DEFAULT_PORT,
    MAX_BODY_BYTES,
};
pub use events::ServerEvent;

use bridge::DaemonBridge;
use events::EventBus;
use resec_config::{discover_and_load, DiscoveryOptions};
use resec_core::auth::AuthStorage;
use resec_core::mcp::{McpClientManager, McpOAuth};
use resec_core::pty::{PtyEvent, PtyManager};
use routes::AppState;

/// Running HTTP/SSE server handle. Dropping it signals shutdown.
pub struct ServerHandle {
    addr: SocketAddr,
    mcp: Arc<McpClientManager>,
    pty: Arc<PtyManager>,
    shutdown: CancellationToken,
    accept_task: Option<JoinHandle<()>>,
}

impl ServerHandle {
    /// Socket address the listener bound to.
    #[must_use]
    pub const fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// HTTP base URL (`http://<ip>:<port>`).
    #[must_use]
    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Stop accepting new connections, close active SSE streams, MCP transports, and PTYs, and await the listener task.
    pub async fn shutdown(mut self) {
        self.shutdown.cancel();
        self.mcp.shutdown().await;
        self.pty.shutdown().await;
        if let Some(handle) = self.accept_task.take() {
            let _ = handle.await;
        }
    }
}

impl Drop for ServerHandle {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

/// Bind and serve the OpenCode-compatible HTTP/SSE API on `config.host:config.port`.
///
/// # Errors
///
/// Returns an error if binding the TCP listener fails or if the configured socket/host is invalid.
pub async fn start_server(config: ServerConfig) -> anyhow::Result<ServerHandle> {
    let bind_target = format!("{}:{}", config.host, config.port);
    let listener = TcpListener::bind(&bind_target)
        .await
        .with_context(|| format!("bind HTTP server on {bind_target}"))?;
    let addr = listener.local_addr().context("read server local_addr")?;

    let events = EventBus::new();
    let bridge = DaemonBridge::new(config.daemon_socket.clone(), events.clone());
    let auth = Arc::new(tokio::sync::Mutex::new(AuthStorage::create_with_oauth(
        &config.agent_dir,
        Arc::new(McpOAuth::new()),
    )));
    let mcp = Arc::new(McpClientManager::new(config.cwd.clone(), Some(auth)));
    let discovery_options = DiscoveryOptions::from_process_env(&config.cwd);
    if let Ok(discovered) = discover_and_load(&discovery_options) {
        if let Some(mcp_cfg) = &discovered.config.mcp {
            mcp.register_config(mcp_cfg).await;
        }
    }

    let pty = Arc::new(PtyManager::new(config.cwd.clone()));
    let shutdown = CancellationToken::new();
    spawn_pty_event_forwarder(&pty, events.clone(), shutdown.clone());
    let state = Arc::new(AppState {
        config,
        bridge,
        events,
        mcp: Arc::clone(&mcp),
        pty: Arc::clone(&pty),
        shutdown: shutdown.clone(),
        version: env!("CARGO_PKG_VERSION"),
    });

    let accept_shutdown = shutdown.clone();
    let accept_task = tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                () = accept_shutdown.cancelled() => break,
                res = listener.accept() => res,
            };
            let Ok((stream, _peer)) = accepted else {
                break;
            };
            let conn_state = Arc::clone(&state);
            let conn_shutdown = accept_shutdown.clone();
            tokio::spawn(async move {
                http1::serve_connection(stream, conn_state, conn_shutdown).await;
            });
        }
    });

    Ok(ServerHandle {
        addr,
        mcp,
        pty,
        shutdown,
        accept_task: Some(accept_task),
    })
}

fn spawn_pty_event_forwarder(pty: &PtyManager, events: EventBus, shutdown: CancellationToken) {
    let mut rx = pty.subscribe_events();
    tokio::spawn(async move {
        loop {
            let ev = tokio::select! {
                () = shutdown.cancelled() => break,
                received = rx.recv() => match received {
                    Ok(ev) => ev,
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                },
            };
            let server_ev = match ev {
                PtyEvent::Created { info } => {
                    ServerEvent::new("pty.created", serde_json::json!({ "info": info }))
                }
                PtyEvent::Updated { info } => {
                    ServerEvent::new("pty.updated", serde_json::json!({ "info": info }))
                }
                PtyEvent::Exited {
                    id,
                    exit_code,
                    info,
                } => ServerEvent::new(
                    "pty.exited",
                    serde_json::json!({ "id": id, "exitCode": exit_code, "info": info }),
                ),
                PtyEvent::Deleted { id } => {
                    ServerEvent::new("pty.deleted", serde_json::json!({ "id": id }))
                }
            };
            events.publish(server_ev);
        }
    });
}
