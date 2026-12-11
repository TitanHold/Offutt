use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use ed25519_dalek::VerifyingKey;
use fips204::ml_dsa_87;
use offutt_core::catalog::{
    validate_epoch_monotonic, verify_and_decode_with_options, Catalog, PayloadArtifact,
    SignedCatalogEnvelope,
};
use offutt_core::StorageBackend;
use tokio::sync::RwLock;

#[derive(Debug, Clone)]
pub struct LoadedCatalog {
    pub envelope: SignedCatalogEnvelope,
    pub catalog: Catalog,
    pub loaded_at: DateTime<Utc>,
}

#[derive(Debug, Default)]
pub struct ServerMetrics {
    pub omaha_requests_total: AtomicU64,
    pub omaha_updates_served_total: AtomicU64,
    pub omaha_noupdate_total: AtomicU64,
    pub payload_downloads_total: AtomicU64,
    pub catalog_reloads_total: AtomicU64,
    pub catalog_reload_errors_total: AtomicU64,
}

#[derive(Clone)]
pub struct AppState {
    pub catalog: Arc<RwLock<LoadedCatalog>>,
    pub storage: StorageBackend,
    pub verifying_key: VerifyingKey,
    pub pqc_verifying_key: ml_dsa_87::PublicKey,
    pub enforce_catalog_expiry: bool,
    pub max_omaha_body_bytes: usize,
    pub metrics_bearer_token: Option<String>,
    pub metrics: Arc<ServerMetrics>,
}

impl AppState {
    pub fn new(
        loaded: LoadedCatalog,
        storage: StorageBackend,
        verifying_key: VerifyingKey,
        pqc_verifying_key: ml_dsa_87::PublicKey,
        enforce_catalog_expiry: bool,
        max_omaha_body_bytes: usize,
    ) -> Self {
        Self {
            catalog: Arc::new(RwLock::new(loaded)),
            storage,
            verifying_key,
            pqc_verifying_key,
            enforce_catalog_expiry,
            max_omaha_body_bytes,
            metrics_bearer_token: None,
            metrics: Arc::new(ServerMetrics::default()),
        }
    }

    pub fn with_metrics_bearer_token(mut self, token: Option<String>) -> Self {
        self.metrics_bearer_token = token.and_then(|t| {
            let trimmed = t.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        });
        self
    }

    pub async fn reload_catalog(&self, catalog_path: &Path) -> Result<u64> {
        let now = Utc::now();
        match load_and_verify_catalog(
            catalog_path,
            &self.verifying_key,
            &self.pqc_verifying_key,
            now,
            self.enforce_catalog_expiry,
        ) {
            Ok(candidate) => {
                let mut guard = self.catalog.write().await;
                validate_epoch_monotonic(guard.catalog.epoch, candidate.catalog.epoch)?;
                let new_epoch = candidate.catalog.epoch;
                *guard = candidate;
                self.metrics
                    .catalog_reloads_total
                    .fetch_add(1, Ordering::Relaxed);
                Ok(new_epoch)
            }
            Err(err) => {
                self.metrics
                    .catalog_reload_errors_total
                    .fetch_add(1, Ordering::Relaxed);
                Err(err)
            }
        }
    }
}

pub fn load_and_verify_catalog(
    catalog_path: &Path,
    verifying_key: &VerifyingKey,
    pqc_verifying_key: &ml_dsa_87::PublicKey,
    now: DateTime<Utc>,
    enforce_expiry: bool,
) -> Result<LoadedCatalog> {
    let raw = fs::read_to_string(catalog_path)
        .with_context(|| format!("failed to read catalog '{}'", catalog_path.display()))?;
    let envelope: SignedCatalogEnvelope = serde_json::from_str(&raw)
        .with_context(|| format!("failed to parse catalog JSON '{}'", catalog_path.display()))?;
    let catalog = verify_and_decode_with_options(
        &envelope,
        verifying_key,
        pqc_verifying_key,
        now,
        !enforce_expiry,
    )
    .with_context(|| {
        format!(
            "catalog verification failed for '{}'",
            catalog_path.display()
        )
    })?;
    Ok(LoadedCatalog {
        envelope,
        catalog,
        loaded_at: now,
    })
}

pub fn find_payload_in_catalog<'a>(
    catalog: &'a Catalog,
    filename: &str,
) -> Option<&'a PayloadArtifact> {
    for channel in catalog.channels.values() {
        for release in channel.releases.values() {
            if release.full_payload.filename == filename {
                return Some(&release.full_payload);
            }
            for delta in release.delta_payloads.values() {
                if delta.filename == filename {
                    return Some(delta);
                }
            }
        }
    }
    None
}
