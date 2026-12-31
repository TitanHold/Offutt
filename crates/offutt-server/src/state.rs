use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use anyhow::{Context, Result};
use chrono::{DateTime, Utc};
use ed25519_dalek::VerifyingKey;
use fips204::ml_dsa_87;
use offutt_core::catalog::{
    validate_catalog_progression, verify_and_decode_with_profile, Catalog, CatalogVerifyingKeys, PayloadArtifact,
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
    pub verifying_keys: CatalogVerifyingKeys,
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
        Self::new_with_keys(
            loaded,
            storage,
            CatalogVerifyingKeys::hybrid_ed25519(verifying_key, pqc_verifying_key),
            enforce_catalog_expiry,
            max_omaha_body_bytes,
        )
    }

    pub fn new_with_keys(
        loaded: LoadedCatalog,
        storage: StorageBackend,
        verifying_keys: CatalogVerifyingKeys,
        enforce_catalog_expiry: bool,
        max_omaha_body_bytes: usize,
    ) -> Self {
        Self {
            catalog: Arc::new(RwLock::new(loaded)),
            storage,
            verifying_keys,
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
        let path_owned = catalog_path.to_path_buf();
        let keys = self.verifying_keys.clone();
        let enforce_expiry = self.enforce_catalog_expiry;
        let load_res = tokio::task::spawn_blocking(move || {
            load_and_verify_catalog_with_keys(&path_owned, &keys, now, enforce_expiry)
        })
        .await
        .context("catalog reload worker panicked")?;
        match load_res {
            Ok(candidate) => {
                let mut guard = self.catalog.write().await;
                if candidate.catalog.app_id != guard.catalog.app_id || candidate.catalog.board != guard.catalog.board {
                    self.metrics.catalog_reload_errors_total.fetch_add(1, Ordering::Relaxed);
                    anyhow::bail!(
                        "catalog reload identity mismatch (expected {}/{}, got {}/{})",
                        guard.catalog.app_id,
                        guard.catalog.board,
                        candidate.catalog.app_id,
                        candidate.catalog.board
                    );
                }
                if let Err(err) = validate_catalog_progression(
                    &guard.envelope,
                    guard.catalog.epoch,
                    &candidate.envelope,
                    candidate.catalog.epoch,
                ) {
                    self.metrics.catalog_reload_errors_total.fetch_add(1, Ordering::Relaxed);
                    return Err(err.into());
                }
                let new_epoch = candidate.catalog.epoch;
                *guard = candidate;
                self.metrics.catalog_reloads_total.fetch_add(1, Ordering::Relaxed);
                Ok(new_epoch)
            }
            Err(err) => {
                self.metrics.catalog_reload_errors_total.fetch_add(1, Ordering::Relaxed);
                Err(err)
            }
        }
    }
}

pub fn load_and_verify_catalog_with_keys(
    catalog_path: &Path,
    verifying_keys: &CatalogVerifyingKeys,
    now: DateTime<Utc>,
    enforce_expiry: bool,
) -> Result<LoadedCatalog> {
    let raw = fs::read_to_string(catalog_path)
        .with_context(|| format!("failed to read catalog '{}'", catalog_path.display()))?;
    let envelope: SignedCatalogEnvelope = serde_json::from_str(&raw)
        .with_context(|| format!("failed to parse catalog JSON '{}'", catalog_path.display()))?;
    let catalog = verify_and_decode_with_profile(&envelope, verifying_keys, now, !enforce_expiry)
        .with_context(|| format!("catalog verification failed for '{}'", catalog_path.display()))?;
    Ok(LoadedCatalog {
        envelope,
        catalog,
        loaded_at: now,
    })
}

pub fn load_and_verify_catalog(
    catalog_path: &Path,
    verifying_key: &VerifyingKey,
    pqc_verifying_key: &ml_dsa_87::PublicKey,
    now: DateTime<Utc>,
    enforce_expiry: bool,
) -> Result<LoadedCatalog> {
    let keys = CatalogVerifyingKeys::hybrid_ed25519(*verifying_key, pqc_verifying_key.clone());
    load_and_verify_catalog_with_keys(catalog_path, &keys, now, enforce_expiry)
}

pub fn find_payload_in_catalog<'a>(catalog: &'a Catalog, filename: &str) -> Option<&'a PayloadArtifact> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;
    use offutt_core::catalog::{sign_catalog, DEFAULT_APP_ID, DEFAULT_BOARD};
    use offutt_core::crypto::{generate_ed25519_keypair, generate_mldsa87_keypair};
    use std::path::PathBuf;

    struct TempDirGuard(PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn reload_catalog_increments_error_metric_on_epoch_regression() {
        let dir = std::env::temp_dir().join(format!(
            "offutt-state-reload-test-{}-{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        fs::create_dir_all(&dir).unwrap();
        let _guard = TempDirGuard(dir.clone());

        let (ed_sk, ed_vk) = generate_ed25519_keypair();
        let (pqc_pk, pqc_sk) = generate_mldsa87_keypair().unwrap();
        let now = Utc::now();

        let mut active_catalog = Catalog::empty(
            DEFAULT_APP_ID.into(),
            DEFAULT_BOARD.into(),
            "PUBLIC_KEY_PLACEHOLDER".into(),
            now - Duration::hours(1),
            now + Duration::hours(24),
        );
        active_catalog.epoch = 5;
        let active_env = sign_catalog(&active_catalog, &ed_sk, &pqc_sk, &pqc_pk).unwrap();

        let loaded = LoadedCatalog {
            envelope: active_env,
            catalog: active_catalog,
            loaded_at: now,
        };
        let storage = StorageBackend::LocalFs {
            root_dir: dir.clone(),
            public_base_url: "https://offutt.ca".into(),
        };
        let state = AppState::new(loaded, storage, ed_vk, pqc_pk.clone(), true, 64 * 1024);

        let mut regressed_catalog = Catalog::empty(
            DEFAULT_APP_ID.into(),
            DEFAULT_BOARD.into(),
            "PUBLIC_KEY_PLACEHOLDER".into(),
            now,
            now + Duration::hours(24),
        );
        regressed_catalog.epoch = 4;
        let regressed_env = sign_catalog(&regressed_catalog, &ed_sk, &pqc_sk, &pqc_pk).unwrap();
        let candidate_path = dir.join("candidate-catalog.json");
        fs::write(&candidate_path, serde_json::to_string_pretty(&regressed_env).unwrap()).unwrap();

        let err = state.reload_catalog(&candidate_path).await.unwrap_err();
        assert!(err.to_string().contains("epoch regression"), "unexpected error: {err}");
        assert_eq!(state.metrics.catalog_reload_errors_total.load(Ordering::Relaxed), 1);
        assert_eq!(state.metrics.catalog_reloads_total.load(Ordering::Relaxed), 0);
        assert_eq!(state.catalog.read().await.catalog.epoch, 5);

        // Same-epoch reload with modified catalog content must also be rejected
        let mut substituted_catalog = Catalog::empty(
            DEFAULT_APP_ID.into(),
            DEFAULT_BOARD.into(),
            "PUBLIC_KEY_PLACEHOLDER".into(),
            now,
            now + Duration::hours(48),
        );
        substituted_catalog.epoch = 5;
        let substituted_env = sign_catalog(&substituted_catalog, &ed_sk, &pqc_sk, &pqc_pk).unwrap();
        fs::write(&candidate_path, serde_json::to_string_pretty(&substituted_env).unwrap()).unwrap();
        let sub_err = state.reload_catalog(&candidate_path).await.unwrap_err();
        assert!(
            sub_err.to_string().contains("same-epoch substitution"),
            "unexpected error: {sub_err}"
        );
        assert_eq!(state.metrics.catalog_reload_errors_total.load(Ordering::Relaxed), 2);
        assert_eq!(state.metrics.catalog_reloads_total.load(Ordering::Relaxed), 0);

        // Byte-identical reload at same epoch succeeds as an idempotent SIGHUP reload
        let active_env_snapshot = state.catalog.read().await.envelope.clone();
        fs::write(
            &candidate_path,
            serde_json::to_string_pretty(&active_env_snapshot).unwrap(),
        )
        .unwrap();
        assert_eq!(state.reload_catalog(&candidate_path).await.unwrap(), 5);
        assert_eq!(state.metrics.catalog_reloads_total.load(Ordering::Relaxed), 1);
    }
}
