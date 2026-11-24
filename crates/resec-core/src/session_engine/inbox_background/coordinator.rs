//! Single-flight session run coordination (`RunCoordinator` + RAII [`RunLeaseGuard`])
//! preventing concurrent client runs on the same `session_id` both in memory and across
//! atomic filesystem lock files with TTL-based stale-lease reclamation.

#![forbid(unsafe_code)]

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex};

use serde::{Deserialize, Serialize};

use super::super::now_millis;
use super::CoordinationError;

/// Default time-to-live (ms) before an un-heartbeated lock-file lease is considered stale.
pub const DEFAULT_LEASE_TTL_MS: u64 = 30_000;

/// Serializable ownership metadata persisted in optional `.run.lock` files.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RunLeaseMetadata {
    /// Target session id protected by this lease.
    pub session_id: String,
    /// Unique identifier of the active execution run.
    pub run_id: String,
    /// Identifier of the client holding the lease.
    pub client_id: String,
    /// OS process id that acquired the lease.
    pub pid: u32,
    /// Acquisition timestamp (Unix ms).
    pub acquired_at_ms: u64,
    /// Last heartbeat timestamp (Unix ms).
    pub heartbeat_at_ms: u64,
    /// Lease expiry duration after `heartbeat_at_ms` (ms).
    pub ttl_ms: u64,
}

impl RunLeaseMetadata {
    /// Returns `true` when `now_ms` exceeds `heartbeat_at_ms + ttl_ms`.
    #[must_use]
    pub const fn is_expired_at(&self, now_ms: u64) -> bool {
        now_ms > self.heartbeat_at_ms.saturating_add(self.ttl_ms)
    }
}

/// Configuration for [`RunCoordinator`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunCoordinatorConfig {
    /// Optional directory where atomic `<session_id>.run.lock` files are stored for
    /// cross-process coordination. When `None`, coordination operates in memory only.
    pub lock_dir: Option<PathBuf>,
    /// Lease TTL in milliseconds before a silent holder's lease may be reclaimed.
    pub lease_ttl_ms: u64,
}

impl Default for RunCoordinatorConfig {
    fn default() -> Self {
        Self {
            lock_dir: None,
            lease_ttl_ms: DEFAULT_LEASE_TTL_MS,
        }
    }
}

#[derive(Default)]
struct CoordinatorInner {
    leases: HashMap<String, RunLeaseMetadata>,
}

/// Single-flight coordinator ensuring at most one active run lease per `session_id`.
#[derive(Clone)]
pub struct RunCoordinator {
    config: RunCoordinatorConfig,
    inner: Arc<StdMutex<CoordinatorInner>>,
}

impl Default for RunCoordinator {
    fn default() -> Self {
        Self::in_memory()
    }
}

impl RunCoordinator {
    /// Creates a [`RunCoordinator`] with explicit lock-directory and TTL settings.
    #[must_use]
    pub fn new(config: RunCoordinatorConfig) -> Self {
        Self {
            config,
            inner: Arc::new(StdMutex::new(CoordinatorInner::default())),
        }
    }

    /// Creates an in-memory [`RunCoordinator`] using [`DEFAULT_LEASE_TTL_MS`].
    #[must_use]
    pub fn in_memory() -> Self {
        Self::new(RunCoordinatorConfig::default())
    }

    /// Attempts to acquire the exclusive run lease for `session_id` on behalf of `client_id`.
    ///
    /// Automatically reclaims stale expired leases when `now_ms > heartbeat_at_ms + ttl_ms`.
    ///
    /// # Errors
    ///
    /// Returns [`CoordinationError::SessionBusy`] if another non-expired lease already owns
    /// `session_id`, or [`CoordinationError::LockIo`] on lock-file I/O failure.
    pub fn try_acquire(
        &self,
        session_id: &str,
        client_id: &str,
        run_id: Option<String>,
    ) -> Result<RunLeaseGuard, CoordinationError> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = now_millis();

        if let Some(existing) = guard.leases.get(session_id) {
            if !existing.is_expired_at(now) {
                return Err(CoordinationError::SessionBusy {
                    session_id: session_id.to_string(),
                    active_run_id: existing.run_id.clone(),
                    owner_client_id: existing.client_id.clone(),
                });
            }
            guard.leases.remove(session_id);
        }

        let assigned_run_id = run_id.unwrap_or_else(|| {
            let raw = uuid::Uuid::new_v4().simple().to_string();
            format!("run-{}", &raw[..12])
        });
        let metadata = RunLeaseMetadata {
            session_id: session_id.to_string(),
            run_id: assigned_run_id,
            client_id: client_id.to_string(),
            pid: std::process::id(),
            acquired_at_ms: now,
            heartbeat_at_ms: now,
            ttl_ms: self.config.lease_ttl_ms,
        };

        if let Some(lock_dir) = &self.config.lock_dir {
            acquire_lock_file(lock_dir, session_id, &metadata, now)?;
        }

        guard
            .leases
            .insert(session_id.to_string(), metadata.clone());
        drop(guard);

        Ok(RunLeaseGuard {
            coordinator: self.clone(),
            metadata,
            released: false,
        })
    }

    /// Refreshes `heartbeat_at_ms` for the active lease owned by `(session_id, run_id, client_id)`.
    ///
    /// # Errors
    ///
    /// Returns [`CoordinationError::LeaseNotFound`], [`CoordinationError::LeaseOwnerMismatch`], or
    /// [`CoordinationError::LockIo`].
    pub fn heartbeat(
        &self,
        session_id: &str,
        run_id: &str,
        client_id: &str,
    ) -> Result<RunLeaseMetadata, CoordinationError> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = now_millis();
        let existing =
            guard
                .leases
                .get(session_id)
                .ok_or_else(|| CoordinationError::LeaseNotFound {
                    session_id: session_id.to_string(),
                    run_id: run_id.to_string(),
                })?;

        if existing.run_id != run_id {
            return Err(CoordinationError::LeaseNotFound {
                session_id: session_id.to_string(),
                run_id: run_id.to_string(),
            });
        }
        if existing.client_id != client_id {
            return Err(CoordinationError::LeaseOwnerMismatch {
                session_id: session_id.to_string(),
                run_id: run_id.to_string(),
                expected_client_id: existing.client_id.clone(),
                actual_client_id: client_id.to_string(),
            });
        }

        if existing.is_expired_at(now) {
            guard.leases.remove(session_id);
            return Err(CoordinationError::LeaseNotFound {
                session_id: session_id.to_string(),
                run_id: run_id.to_string(),
            });
        }

        let mut updated = existing.clone();
        updated.heartbeat_at_ms = now;
        if let Some(lock_dir) = &self.config.lock_dir {
            let lock_path = lock_file_path(lock_dir, session_id);
            let on_disk = read_lock_file(&lock_path)?;
            if on_disk.as_ref().is_none_or(|meta| meta.run_id != run_id) {
                guard.leases.remove(session_id);
                return Err(CoordinationError::LeaseNotFound {
                    session_id: session_id.to_string(),
                    run_id: run_id.to_string(),
                });
            }
            write_lock_file_overwrite(&lock_path, &updated)?;
        }

        if let Some(slot) = guard.leases.get_mut(session_id) {
            *slot = updated.clone();
        }
        Ok(updated)
    }

    /// Returns the currently active (non-expired) lease metadata for `session_id`, if any.
    #[must_use]
    pub fn active_lease(&self, session_id: &str) -> Option<RunLeaseMetadata> {
        let now = now_millis();
        {
            let guard = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(meta) = guard
                .leases
                .get(session_id)
                .filter(|meta| !meta.is_expired_at(now))
            {
                return Some(meta.clone());
            }
        }
        let lock_dir = self.config.lock_dir.as_ref()?;
        let path = lock_file_path(lock_dir, session_id);
        let raw = fs::read_to_string(path).ok()?;
        let parsed = serde_json::from_str::<RunLeaseMetadata>(&raw).ok()?;
        (!parsed.is_expired_at(now)).then_some(parsed)
    }

    /// Lists all active non-expired in-memory run leases tracked by this coordinator.
    #[must_use]
    pub fn active_leases(&self) -> Vec<RunLeaseMetadata> {
        let now = now_millis();
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard
            .leases
            .values()
            .filter(|meta| !meta.is_expired_at(now))
            .cloned()
            .collect()
    }

    /// Releases the run lease for `(session_id, run_id, client_id)`.
    ///
    /// # Errors
    ///
    /// Returns [`CoordinationError::LeaseNotFound`] or
    /// [`CoordinationError::LeaseOwnerMismatch`] if no matching owned lease exists, or
    /// [`CoordinationError::LockIo`] if removing the lock file fails.
    pub fn release(
        &self,
        session_id: &str,
        run_id: &str,
        client_id: &str,
    ) -> Result<(), CoordinationError> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let existing =
            guard
                .leases
                .get(session_id)
                .ok_or_else(|| CoordinationError::LeaseNotFound {
                    session_id: session_id.to_string(),
                    run_id: run_id.to_string(),
                })?;

        if existing.run_id != run_id {
            return Err(CoordinationError::LeaseNotFound {
                session_id: session_id.to_string(),
                run_id: run_id.to_string(),
            });
        }
        if existing.client_id != client_id {
            return Err(CoordinationError::LeaseOwnerMismatch {
                session_id: session_id.to_string(),
                run_id: run_id.to_string(),
                expected_client_id: existing.client_id.clone(),
                actual_client_id: client_id.to_string(),
            });
        }

        guard.leases.remove(session_id);
        drop(guard);

        if let Some(lock_dir) = &self.config.lock_dir {
            remove_owned_lock_file(&lock_file_path(lock_dir, session_id), run_id)?;
        }
        Ok(())
    }
}

/// RAII handle holding an active [`RunCoordinator`] lease until dropped or explicitly released.
pub struct RunLeaseGuard {
    coordinator: RunCoordinator,
    metadata: RunLeaseMetadata,
    released: bool,
}

impl RunLeaseGuard {
    /// Returns the active lease metadata.
    #[must_use]
    pub const fn metadata(&self) -> &RunLeaseMetadata {
        &self.metadata
    }

    /// Refreshes the lease heartbeat timestamp.
    ///
    /// # Errors
    ///
    /// Propagates [`RunCoordinator::heartbeat`] failures.
    pub fn heartbeat(&mut self) -> Result<RunLeaseMetadata, CoordinationError> {
        let updated = self.coordinator.heartbeat(
            &self.metadata.session_id,
            &self.metadata.run_id,
            &self.metadata.client_id,
        )?;
        self.metadata = updated.clone();
        Ok(updated)
    }

    /// Explicitly releases the lease before drop.
    ///
    /// # Errors
    ///
    /// Propagates [`RunCoordinator::release`] failures.
    pub fn release(mut self) -> Result<(), CoordinationError> {
        self.released = true;
        self.coordinator.release(
            &self.metadata.session_id,
            &self.metadata.run_id,
            &self.metadata.client_id,
        )
    }
}

impl Drop for RunLeaseGuard {
    fn drop(&mut self) {
        if !self.released {
            let _ = self.coordinator.release(
                &self.metadata.session_id,
                &self.metadata.run_id,
                &self.metadata.client_id,
            );
        }
    }
}

fn lock_stem(session_id: &str) -> String {
    let sanitized: String = session_id
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
                ch
            } else {
                '_'
            }
        })
        .collect();
    if sanitized.is_empty() {
        "session".to_string()
    } else {
        sanitized
    }
}

fn lock_file_path(lock_dir: &Path, session_id: &str) -> PathBuf {
    let stem = lock_stem(session_id);
    lock_dir.join(format!("{stem}.run.lock"))
}

fn write_temp_lock_file(
    dir: &Path,
    prefix: &str,
    encoded: &[u8],
) -> Result<PathBuf, CoordinationError> {
    let tmp_id = uuid::Uuid::new_v4().simple().to_string();
    let tmp_path = dir.join(format!("{prefix}.{tmp_id}.tmp"));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp_path)
        .map_err(|err| CoordinationError::LockIo {
            path: tmp_path.clone(),
            reason: err.to_string(),
        })?;
    if let Err(err) = file.write_all(encoded).and_then(|()| file.flush()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(CoordinationError::LockIo {
            path: tmp_path,
            reason: err.to_string(),
        });
    }
    drop(file);
    Ok(tmp_path)
}

fn acquire_lock_file(
    lock_dir: &Path,
    session_id: &str,
    metadata: &RunLeaseMetadata,
    now_ms: u64,
) -> Result<(), CoordinationError> {
    fs::create_dir_all(lock_dir).map_err(|err| CoordinationError::LockIo {
        path: lock_dir.to_path_buf(),
        reason: err.to_string(),
    })?;
    let stem = lock_stem(session_id);
    let lock_path = lock_dir.join(format!("{stem}.run.lock"));
    let encoded = serde_json::to_vec_pretty(metadata)?;

    for attempt in 0..2 {
        let tmp_path = write_temp_lock_file(lock_dir, &format!("{stem}.run.lock"), &encoded)?;
        let link_res = fs::hard_link(&tmp_path, &lock_path);
        let _ = fs::remove_file(&tmp_path);

        let publish_res = match link_res {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == ErrorKind::Unsupported => {
                match OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&lock_path)
                {
                    Ok(mut file) => {
                        if let Err(write_err) = file.write_all(&encoded).and_then(|()| file.flush())
                        {
                            drop(file);
                            let _ = fs::remove_file(&lock_path);
                            Err(write_err)
                        } else {
                            Ok(())
                        }
                    }
                    Err(open_err) => Err(open_err),
                }
            }
            Err(err) => Err(err),
        };

        match publish_res {
            Ok(()) => return Ok(()),
            Err(err) if err.kind() == ErrorKind::AlreadyExists => {
                match read_lock_file(&lock_path) {
                    Ok(Some(existing)) if !existing.is_expired_at(now_ms) => {
                        return Err(CoordinationError::SessionBusy {
                            session_id: session_id.to_string(),
                            active_run_id: existing.run_id,
                            owner_client_id: existing.client_id,
                        });
                    }
                    Ok(_) if attempt == 0 => {
                        // Lock is either stale/expired or corrupt: reclaim once and retry.
                        match fs::remove_file(&lock_path) {
                            Ok(()) => {}
                            Err(rm_err) if rm_err.kind() == ErrorKind::NotFound => {}
                            Err(rm_err) => {
                                return Err(CoordinationError::LockIo {
                                    path: lock_path,
                                    reason: rm_err.to_string(),
                                });
                            }
                        }
                    }
                    Ok(_) => {
                        return Err(CoordinationError::LockIo {
                            path: lock_path,
                            reason: "concurrent lock acquisition contention".to_string(),
                        });
                    }
                    Err(read_err) => {
                        return Err(read_err);
                    }
                }
            }
            Err(err) => {
                return Err(CoordinationError::LockIo {
                    path: lock_path,
                    reason: err.to_string(),
                });
            }
        }
    }

    Err(CoordinationError::LockIo {
        path: lock_path,
        reason: "exhausted lock acquisition retries".to_string(),
    })
}

fn read_lock_file(path: &Path) -> Result<Option<RunLeaseMetadata>, CoordinationError> {
    let raw = match fs::read_to_string(path) {
        Ok(raw) => raw,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(CoordinationError::LockIo {
                path: path.to_path_buf(),
                reason: err.to_string(),
            });
        }
    };
    Ok(serde_json::from_str::<RunLeaseMetadata>(&raw).ok())
}

fn write_lock_file_overwrite(
    path: &Path,
    metadata: &RunLeaseMetadata,
) -> Result<(), CoordinationError> {
    let encoded = serde_json::to_vec_pretty(metadata)?;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let prefix = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("session.run.lock");
    let tmp_path = write_temp_lock_file(parent, prefix, &encoded)?;
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CoordinationError::LockIo {
            path: path.to_path_buf(),
            reason: err.to_string(),
        });
    }
    Ok(())
}

fn remove_owned_lock_file(path: &Path, expected_run_id: &str) -> Result<(), CoordinationError> {
    let Some(existing) = read_lock_file(path)? else {
        return Ok(());
    };
    if existing.run_id != expected_run_id {
        return Ok(());
    }
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(()),
        Err(err) => Err(CoordinationError::LockIo {
            path: path.to_path_buf(),
            reason: err.to_string(),
        }),
    }
}
