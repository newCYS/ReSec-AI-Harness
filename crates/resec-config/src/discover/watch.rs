//! Debounced configuration file watcher emitting hot-reload events.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, UNIX_EPOCH};

use tokio::sync::{broadcast, watch};
use tokio::task::JoinHandle;

use crate::schema::ConfigSchemaError;

use super::{discover_and_load, discover_watch_paths, DiscoveredConfig, DiscoveryOptions};

/// Hot-reload notification emitted when watched configuration sources change.
#[derive(Debug, Clone, PartialEq)]
pub struct ConfigReloadEvent {
    pub config: DiscoveredConfig,
    pub changed_paths: Vec<PathBuf>,
}

/// Lifecycle handle for the debounced config watcher background task.
pub struct ConfigWatcherHandle {
    tx: broadcast::Sender<ConfigReloadEvent>,
    stop_tx: watch::Sender<bool>,
    task: JoinHandle<()>,
}

impl ConfigWatcherHandle {
    /// Subscribe to debounced configuration reload notifications.
    #[must_use]
    pub fn subscribe(&self) -> broadcast::Receiver<ConfigReloadEvent> {
        self.tx.subscribe()
    }

    /// Request the background watcher task to stop cleanly.
    pub fn stop(&self) {
        let _ = self.stop_tx.send(true);
    }

    /// Stop the watcher and await task shutdown.
    pub async fn shutdown(self) {
        self.stop();
        let _ = self.task.await;
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileFingerprint {
    exists: bool,
    is_dir: bool,
    len: u64,
    mtime_nanos: u128,
}

/// Start watching discovered config files and directories with `debounce` coalescing.
///
/// # Errors
///
/// Returns [`ConfigSchemaError`] if the initial [`discover_and_load`] pass fails.
pub fn start_config_watcher(
    options: DiscoveryOptions,
    debounce: Duration,
    poll_interval: Duration,
) -> Result<ConfigWatcherHandle, ConfigSchemaError> {
    let mut last_loaded = discover_and_load(&options)?;
    let (tx, _) = broadcast::channel(32);
    let (stop_tx, mut stop_rx) = watch::channel(false);
    let tx_clone = tx.clone();

    let task = tokio::spawn(async move {
        let mut last_snap = snapshot_paths(&discover_watch_paths(&options));
        let mut pending_changes: Vec<PathBuf> = Vec::new();
        let mut last_change_at: Option<Instant> = None;
        let step = poll_interval.max(Duration::from_millis(10));

        loop {
            tokio::select! {
                biased;
                res = stop_rx.changed() => {
                    if res.is_err() || *stop_rx.borrow() {
                        break;
                    }
                }
                () = tokio::time::sleep(step) => {}
            }

            if *stop_rx.borrow() {
                break;
            }

            let watch_paths = discover_watch_paths(&options);
            let next_snap = snapshot_paths(&watch_paths);
            let changed = diff_snapshots(&last_snap, &next_snap);
            if !changed.is_empty() {
                last_snap = next_snap;
                for path in changed {
                    if !pending_changes.contains(&path) {
                        pending_changes.push(path);
                    }
                }
                last_change_at = Some(Instant::now());
            }

            if let Some(ts) = last_change_at {
                if ts.elapsed() >= debounce {
                    let changed_paths = std::mem::take(&mut pending_changes);
                    last_change_at = None;
                    match discover_and_load(&options) {
                        Ok(next_loaded) => {
                            if next_loaded != last_loaded {
                                last_loaded = next_loaded.clone();
                                let _ = tx_clone.send(ConfigReloadEvent {
                                    config: next_loaded,
                                    changed_paths,
                                });
                            }
                        }
                        Err(err) => {
                            tracing::warn!(error = %err, "config reload skipped after invalid edit");
                        }
                    }
                }
            }
        }
    });

    Ok(ConfigWatcherHandle { tx, stop_tx, task })
}

fn snapshot_paths(paths: &[PathBuf]) -> BTreeMap<PathBuf, FileFingerprint> {
    let mut out = BTreeMap::new();
    for path in paths {
        out.insert(path.clone(), fingerprint(path));
    }
    out
}

fn fingerprint(path: &Path) -> FileFingerprint {
    match std::fs::metadata(path) {
        Ok(meta) => {
            let mtime_nanos = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_nanos());
            FileFingerprint {
                exists: true,
                is_dir: meta.is_dir(),
                len: meta.len(),
                mtime_nanos,
            }
        }
        Err(_) => FileFingerprint {
            exists: false,
            is_dir: false,
            len: 0,
            mtime_nanos: 0,
        },
    }
}

fn diff_snapshots(
    prev: &BTreeMap<PathBuf, FileFingerprint>,
    next: &BTreeMap<PathBuf, FileFingerprint>,
) -> Vec<PathBuf> {
    let mut changed = Vec::new();
    for (path, fp) in next {
        if prev.get(path) != Some(fp) {
            changed.push(path.clone());
        }
    }
    for path in prev.keys() {
        if !next.contains_key(path) {
            changed.push(path.clone());
        }
    }
    changed
}
