//! Multiplexed async bridge to the `resec-daemon` supervisor transport.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use resec_types::daemon::{DAEMON_PROTOCOL_NAME, DAEMON_PROTOCOL_VERSION};
use resec_types::platform::transport::connect_transport;
use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, oneshot, Mutex};

use crate::events::{translate_daemon_event, EventBus};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

struct LiveConnection {
    writer: mpsc::UnboundedSender<String>,
    pending: Arc<std::sync::Mutex<HashMap<String, oneshot::Sender<Value>>>>,
    closed: Arc<AtomicBool>,
}

/// Thread-safe, lazy-connecting bridge speaking protocol-7 NDJSON over the daemon socket/pipe.
#[derive(Clone)]
pub(crate) struct DaemonBridge {
    socket_path: PathBuf,
    events: EventBus,
    conn: Arc<Mutex<Option<LiveConnection>>>,
    attached: Arc<Mutex<HashSet<String>>>,
    next_id: Arc<AtomicU64>,
}

impl DaemonBridge {
    pub(crate) fn new(socket_path: PathBuf, events: EventBus) -> Self {
        Self {
            socket_path,
            events,
            conn: Arc::new(Mutex::new(None)),
            attached: Arc::new(Mutex::new(HashSet::new())),
            next_id: Arc::new(AtomicU64::new(1)),
        }
    }

    async fn open_connection(&self) -> Result<LiveConnection> {
        let stream = tokio::time::timeout(CONNECT_TIMEOUT, connect_transport(&self.socket_path))
            .await
            .map_err(|_| anyhow!("timed out connecting to daemon socket"))?
            .with_context(|| {
                format!("connect to daemon transport {}", self.socket_path.display())
            })?;
        let (read_half, write_half) = stream.split();
        let (line_tx, mut line_rx) = mpsc::unbounded_channel::<String>();
        let (hello_tx, hello_rx) = oneshot::channel::<Value>();
        let pending: Arc<std::sync::Mutex<HashMap<String, oneshot::Sender<Value>>>> =
            Arc::new(std::sync::Mutex::new(HashMap::new()));
        let closed = Arc::new(AtomicBool::new(false));

        tokio::spawn(async move {
            let mut writer = write_half;
            while let Some(line) = line_rx.recv().await {
                let mut payload = line.into_bytes();
                payload.push(b'\n');
                if writer.write_all(&payload).await.is_err() {
                    break;
                }
                if writer.flush().await.is_err() {
                    break;
                }
            }
            let _ = writer.shutdown().await;
        });

        let reader_pending = Arc::clone(&pending);
        let reader_closed = Arc::clone(&closed);
        let events = self.events.clone();
        let attached = Arc::clone(&self.attached);
        tokio::spawn(async move {
            let mut reader = BufReader::new(read_half);
            let mut line = String::new();
            let mut hello_tx = Some(hello_tx);
            loop {
                line.clear();
                match reader.read_line(&mut line).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let Ok(value) = serde_json::from_str::<Value>(trimmed) else {
                    continue;
                };
                match value
                    .get("type")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                {
                    "daemon_hello" => {
                        if let Some(tx) = hello_tx.take() {
                            let _ = tx.send(value);
                        }
                    }
                    "response" => {
                        if let Some(id) = value.get("id").and_then(Value::as_str) {
                            let sender = reader_pending
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .remove(id);
                            if let Some(sender) = sender {
                                let _ = sender.send(value);
                            }
                        }
                    }
                    "session_event" => {
                        for translated in translate_daemon_event(&value) {
                            events.publish(translated);
                        }
                    }
                    _ => {}
                }
            }
            reader_closed.store(true, Ordering::SeqCst);
            attached.lock().await.clear();
            let waiters = {
                let mut guard = reader_pending
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                std::mem::take(&mut *guard)
            };
            drop(waiters);
        });

        let hello = tokio::time::timeout(CONNECT_TIMEOUT, hello_rx)
            .await
            .map_err(|_| anyhow!("timed out awaiting daemon_hello"))?
            .map_err(|_| anyhow!("daemon closed connection before daemon_hello"))?;
        if hello.get("type").and_then(Value::as_str) != Some("daemon_hello") {
            return Err(anyhow!("unexpected daemon handshake frame: {hello}"));
        }

        Ok(LiveConnection {
            writer: line_tx,
            pending,
            closed,
        })
    }

    async fn active_connection(
        &self,
    ) -> Result<(
        mpsc::UnboundedSender<String>,
        Arc<std::sync::Mutex<HashMap<String, oneshot::Sender<Value>>>>,
        Arc<AtomicBool>,
    )> {
        let mut guard = self.conn.lock().await;
        let stale = guard
            .as_ref()
            .is_none_or(|c| c.closed.load(Ordering::SeqCst));
        if stale {
            let fresh = self.open_connection().await?;
            *guard = Some(fresh);
        }
        let active = guard
            .as_ref()
            .ok_or_else(|| anyhow!("missing daemon connection"))?;
        Ok((
            active.writer.clone(),
            Arc::clone(&active.pending),
            Arc::clone(&active.closed),
        ))
    }

    /// Send one protocol-7 command to the daemon supervisor and await its `response` frame.
    pub(crate) async fn request(&self, command: Value, timeout: Duration) -> Result<Value> {
        let (writer, pending, closed) = self.active_connection().await?;
        let seq = self.next_id.fetch_add(1, Ordering::Relaxed);
        let id = format!("srv-{seq}");
        let envelope = json!({
            "type": "command",
            "id": id,
            "protocol": {
                "name": DAEMON_PROTOCOL_NAME,
                "version": DAEMON_PROTOCOL_VERSION,
            },
            "command": command,
        });
        let serialized = serde_json::to_string(&envelope).context("serialize daemon command")?;
        let (tx, rx) = oneshot::channel();
        pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(id.clone(), tx);

        if closed.load(Ordering::SeqCst) || writer.send(serialized).is_err() {
            pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&id);
            return Err(anyhow!("daemon connection closed while sending command"));
        }

        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(response)) => Ok(response),
            Ok(Err(_)) => Err(anyhow!("daemon closed connection awaiting response {id}")),
            Err(_) => {
                pending
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .remove(&id);
                Err(anyhow!("timed out awaiting daemon response {id}"))
            }
        }
    }

    /// Attach this bridge to `session_id` if not already attached so turn events flow to SSE.
    pub(crate) async fn ensure_attached(&self, session_id: &str) -> Result<()> {
        if self.attached.lock().await.contains(session_id) {
            return Ok(());
        }
        let resp = self
            .request(
                json!({
                    "type": "attach",
                    "activeSessionId": session_id,
                }),
                Duration::from_secs(15),
            )
            .await?;
        if resp.get("success").and_then(Value::as_bool) != Some(true) {
            let msg = resp
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("attach failed");
            return Err(anyhow!("{msg}"));
        }
        self.attached.lock().await.insert(session_id.to_string());
        Ok(())
    }

    /// Remove `session_id` from the attached cache (after `DELETE /session/:id`).
    pub(crate) async fn forget_attached(&self, session_id: &str) {
        self.attached.lock().await.remove(session_id);
    }

    /// Check whether the bridge holds an active socket or the supervisor accepts connections.
    pub(crate) async fn is_connected(&self) -> bool {
        {
            let guard = self.conn.lock().await;
            if guard
                .as_ref()
                .is_some_and(|c| !c.closed.load(Ordering::SeqCst))
            {
                return true;
            }
        }
        resec_daemon::socket::can_connect(&self.socket_path, Duration::from_millis(200)).await
    }
}
