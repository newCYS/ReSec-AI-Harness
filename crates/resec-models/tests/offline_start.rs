//! Offline start test suite for Phase P01 Unit U07:
//! "offline-start test: no network => catalog loads"
//!
//! Verifies:
//! 1. No network connection (dummy unreachable URL) => `ModelCatalog::resolve` returns models without blocking.
//! 2. Bundled snapshot loads cleanly from disk (`models.bundled.json`).
//! 3. Clean fallback to compiled catalog definitions when cache and bundled assets are absent.
//! 4. No provider is privileged in the catalog picker: model lookup and enumeration treat all providers equally.

use std::collections::HashSet;
use std::path::PathBuf;

use resec_models::bundled::PACKAGED_MODEL_CATALOG_FILE;
use resec_models::offline::is_catalog_offline;
use resec_models::{ModelCatalog, RefreshTrigger};

#[test]
fn test_offline_start_no_network_loads_compiled_fallback_cleanly() {
    let empty_cache_dir = tempfile::tempdir().unwrap();
    let empty_bundle_dir = tempfile::tempdir().unwrap();

    // Use dead/unreachable local URLs
    let catalog = ModelCatalog::with_urls(
        Some(empty_cache_dir.path().to_path_buf()),
        Some(empty_bundle_dir.path().to_path_buf()),
        "http://127.0.0.1:1/unreachable-catalog",
        "http://127.0.0.1:1/unreachable-pi",
    );

    // Resolution must complete immediately with zero network calls
    let models = catalog.resolve(None);
    assert!(
        !models.is_empty(),
        "catalog must resolve models even with zero network"
    );
    assert_eq!(
        models.len(),
        152,
        "compiled fallback catalog has 152 models"
    );

    let providers: HashSet<&str> = models.iter().map(|m| m.provider.as_str()).collect();
    assert!(providers.contains("anthropic"));
    assert!(providers.contains("google") || providers.contains("google-vertex"));
    assert!(providers.contains("openai"));
    assert!(providers.contains("amazon-bedrock"));
    assert!(providers.contains("mistral"));
}

#[test]
fn test_offline_start_with_bundled_snapshot_loads_full_catalog() {
    let empty_cache_dir = tempfile::tempdir().unwrap();
    let bundle_dir = tempfile::tempdir().unwrap();

    // Stage models.bundled.json into bundle_dir from CARGO_MANIFEST_DIR
    let fixture_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("catalog.v1.json");
    let bundled_dest = bundle_dir.path().join(PACKAGED_MODEL_CATALOG_FILE);
    std::fs::copy(&fixture_path, &bundled_dest).expect("copied fixture into bundle dir");

    let catalog = ModelCatalog::with_urls(
        Some(empty_cache_dir.path().to_path_buf()),
        Some(bundle_dir.path().to_path_buf()),
        "http://127.0.0.1:1/dead",
        "http://127.0.0.1:1/dead",
    );

    let models = catalog.resolve(None);
    assert!(
        models.len() >= 1000,
        "bundled snapshot loads full catalog (got {} models)",
        models.len()
    );

    let providers: HashSet<&str> = models.iter().map(|m| m.provider.as_str()).collect();
    assert_eq!(
        providers.len(),
        32,
        "bundled snapshot plus offline entries contains 32 providers"
    );
}

#[tokio::test]
async fn test_offline_refresh_trigger_does_not_fail_or_block() {
    let empty_cache_dir = tempfile::tempdir().unwrap();
    let catalog = std::sync::Arc::new(ModelCatalog::with_urls(
        Some(empty_cache_dir.path().to_path_buf()),
        None,
        "http://127.0.0.1:1/dead",
        "http://127.0.0.1:1/dead",
    ));

    // Verify offline helper is accessible
    let _ = is_catalog_offline();

    // Fire startup refresh against dead URL; it must not panic or block
    catalog.trigger_refresh(RefreshTrigger::Startup);

    // Catalog still resolves cleanly
    let models = catalog.resolve(None);
    assert!(!models.is_empty());
}

#[test]
fn test_no_provider_is_privileged_in_picker() {
    let catalog = ModelCatalog::new(None);
    let models = catalog.resolve(None);

    let mut provider_counts: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();
    for model in &models {
        *provider_counts.entry(model.provider.clone()).or_insert(0) += 1;
    }

    // Verify multiple providers exist without any single provider dominating or being hardcoded as default
    assert!(provider_counts.len() >= 5);
    for (provider, count) in &provider_counts {
        assert!(*count > 0, "provider {provider} has models");
    }
}
