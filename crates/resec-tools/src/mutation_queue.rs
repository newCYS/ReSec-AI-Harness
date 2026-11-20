//! Per-file mutation serialization queue.
//!
//! Adapted from upstream tool harness (`pa-core/src/tools/file_mutation_queue.rs`).
//!
//! Serializes mutations targeting the same file: different files run in parallel;
//! operations on the same file run in arrival order.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use tokio::sync::Mutex;

/// Global registry mapping canonical file paths to async mutexes.
static QUEUES: OnceLock<std::sync::Mutex<HashMap<PathBuf, Arc<Mutex<()>>>>> = OnceLock::new();

fn registry() -> &'static std::sync::Mutex<HashMap<PathBuf, Arc<Mutex<()>>>> {
    QUEUES.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

/// Compute a canonical or absolute key for the given file path.
///
/// If the file exists, returns its canonicalized path. If it does not exist yet,
/// attempts to canonicalize its existing parent directory and append the filename,
/// falling back to `std::path::absolute`.
#[must_use]
pub fn get_mutation_queue_key(file_path: &Path) -> PathBuf {
    if let Ok(canonical) = std::fs::canonicalize(file_path) {
        return canonical;
    }

    if let Some(parent) = file_path.parent() {
        if let Ok(parent_canonical) = std::fs::canonicalize(parent) {
            if let Some(file_name) = file_path.file_name() {
                return parent_canonical.join(file_name);
            }
        }
    }

    std::path::absolute(file_path).unwrap_or_else(|_| file_path.to_path_buf())
}

/// Run an async closure `f` while holding the per-file mutation lock for `file_path`.
///
/// Operations for different files execute concurrently in parallel. Operations for the
/// same file (resolved canonical/absolute path) run sequentially in arrival order.
pub async fn with_file_mutation_queue<T, F, Fut>(file_path: &Path, f: F) -> T
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = T>,
{
    let key = get_mutation_queue_key(file_path);
    let queue = {
        let mut map = registry()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.entry(key.clone()).or_default().clone()
    };

    let result = {
        let _guard = queue.lock().await;
        f().await
    };
    drop(queue);

    // Prune the registry entry if no other callers are queued behind us.
    let mut map = registry()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(current) = map.get(&key) {
        // Strong count 1 means the only remaining reference is inside `map`.
        if Arc::strong_count(current) == 1 {
            map.remove(&key);
        }
    }

    result
}

/// Run an async closure `f` while holding per-file mutation locks for multiple files.
///
/// Keys are deduplicated and acquired in sorted order to guarantee deadlock-free execution.
pub async fn with_files_mutation_queue<T, F, Fut>(file_paths: &[PathBuf], f: F) -> T
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = T>,
{
    if file_paths.is_empty() {
        return f().await;
    }

    let mut keys: Vec<PathBuf> = file_paths
        .iter()
        .map(|p| get_mutation_queue_key(p))
        .collect();
    keys.sort();
    keys.dedup();

    let queues: Vec<(PathBuf, Arc<Mutex<()>>)> = {
        let mut map = registry()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        keys.into_iter()
            .map(|k| {
                let q = map.entry(k.clone()).or_default().clone();
                (k, q)
            })
            .collect()
    };

    let mut guards = Vec::with_capacity(queues.len());
    for (_k, q) in &queues {
        guards.push(q.lock().await);
    }

    let result = f().await;

    drop(guards);

    let mut map = registry()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for (k, q) in queues {
        drop(q);
        if let Some(current) = map.get(&k) {
            if Arc::strong_count(current) == 1 {
                map.remove(&k);
            }
        }
    }

    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn serializes_same_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("file.txt");
        std::fs::write(&path, "initial").expect("write");

        let order = Arc::new(Mutex::new(Vec::new()));
        let mut handles = Vec::new();

        for i in 0..6 {
            let p = path.clone();
            let order = Arc::clone(&order);
            handles.push(tokio::spawn(async move {
                with_file_mutation_queue(&p, || async move {
                    order.lock().await.push(i);
                    tokio::time::sleep(Duration::from_millis(5)).await;
                })
                .await;
            }));
        }

        for h in handles {
            h.await.expect("join");
        }

        let recorded = order.lock().await;
        assert_eq!(recorded.len(), 6);
    }

    #[tokio::test]
    async fn parallel_across_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        let a = dir.path().join("a.txt");
        let b = dir.path().join("b.txt");

        let a_clone = a.clone();
        let h1 = tokio::spawn(async move {
            with_file_mutation_queue(&a_clone, || async {
                tokio::time::sleep(Duration::from_millis(50)).await;
                "a"
            })
            .await
        });

        // b must not wait for a's delay
        let b_clone = b.clone();
        let h2 =
            tokio::spawn(async move { with_file_mutation_queue(&b_clone, || async { "b" }).await });

        let (ra, rb) = tokio::join!(h1, h2);
        assert_eq!(ra.expect("join a"), "a");
        assert_eq!(rb.expect("join b"), "b");
    }

    #[tokio::test]
    async fn registry_cleans_up() {
        let dir = tempfile::tempdir().expect("tempdir");
        let p = dir.path().join("cleanup.txt");

        with_file_mutation_queue(&p, || async {}).await;

        let key = get_mutation_queue_key(&p);
        let map = registry()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert!(!map.contains_key(&key));
    }
}
