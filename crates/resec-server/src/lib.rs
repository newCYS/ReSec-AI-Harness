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
use routes::AppState;

/// Running HTTP/SSE server handle. Dropping it signals shutdown.
pub struct ServerHandle {
    addr: SocketAddr,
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

    /// Stop accepting new connections, close active SSE streams, and await the listener task.
    pub async fn shutdown(mut self) {
        self.shutdown.cancel();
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
    let shutdown = CancellationToken::new();
    let state = Arc::new(AppState {
        config,
        bridge,
        events,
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
        shutdown,
        accept_task: Some(accept_task),
    })
}
