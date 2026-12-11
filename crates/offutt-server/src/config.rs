use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use offutt_core::omaha::MAX_OMAHA_REQUEST_BYTES;
use offutt_core::StorageBackend;
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
pub struct OffuttConfig {
    #[serde(default)]
    pub server: ServerSection,
    pub catalog: CatalogSection,
    pub storage: StorageSection,
    #[serde(default)]
    pub security: SecuritySection,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServerSection {
    #[serde(default = "default_bind_addr")]
    pub bind_addr: String,
    #[serde(default = "default_public_base_url")]
    pub public_base_url: String,
}

impl Default for ServerSection {
    fn default() -> Self {
        Self {
            bind_addr: default_bind_addr(),
            public_base_url: default_public_base_url(),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct CatalogSection {
    pub path: PathBuf,
    pub ed25519_pubkey_path: PathBuf,
    pub ml_dsa_87_pubkey_path: PathBuf,
}

#[derive(Debug, Clone, Deserialize)]
pub struct StorageSection {
    pub backend: String,
    pub local_dir: Option<PathBuf>,
    pub s3_endpoint: Option<String>,
    pub s3_bucket: Option<String>,
    pub s3_region: Option<String>,
    pub s3_public_base_url: Option<String>,
    pub s3_access_key_id: Option<String>,
    pub s3_secret_access_key: Option<String>,
    pub s3_key_prefix: Option<String>,
    pub s3_presign_ttl_secs: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SecuritySection {
    #[serde(default = "default_max_omaha_body_bytes")]
    pub max_omaha_body_bytes: usize,
    #[serde(default = "default_enforce_catalog_expiry")]
    pub enforce_catalog_expiry: bool,
    #[serde(default)]
    pub metrics_bearer_token: Option<String>,
}

impl Default for SecuritySection {
    fn default() -> Self {
        Self {
            max_omaha_body_bytes: default_max_omaha_body_bytes(),
            enforce_catalog_expiry: default_enforce_catalog_expiry(),
            metrics_bearer_token: None,
        }
    }
}

fn default_bind_addr() -> String {
    "0.0.0.0:8080".to_string()
}

fn default_public_base_url() -> String {
    "https://offutt.ca".to_string()
}

fn default_max_omaha_body_bytes() -> usize {
    MAX_OMAHA_REQUEST_BYTES
}

fn default_enforce_catalog_expiry() -> bool {
    true
}

impl OffuttConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed to read config '{}'", path.display()))?;
        let mut cfg: OffuttConfig = toml::from_str(&raw)
            .with_context(|| format!("failed to parse TOML config '{}'", path.display()))?;
        cfg.apply_env_overrides();
        Ok(cfg)
    }

    pub fn apply_env_overrides(&mut self) {
        if let Ok(v) = std::env::var("OFFUTT_BIND_ADDR") {
            if !v.trim().is_empty() {
                self.server.bind_addr = v;
            }
        }
        if let Ok(v) = std::env::var("OFFUTT_PUBLIC_BASE_URL") {
            if !v.trim().is_empty() {
                self.server.public_base_url = v;
            }
        }
        if let Ok(v) = std::env::var("OFFUTT_CATALOG_PATH") {
            if !v.trim().is_empty() {
                self.catalog.path = PathBuf::from(v);
            }
        }
        if let Ok(v) = std::env::var("OFFUTT_ED25519_PUBKEY_PATH") {
            if !v.trim().is_empty() {
                self.catalog.ed25519_pubkey_path = PathBuf::from(v);
            }
        }
        if let Ok(v) = std::env::var("OFFUTT_MLDSA87_PUBKEY_PATH") {
            if !v.trim().is_empty() {
                self.catalog.ml_dsa_87_pubkey_path = PathBuf::from(v);
            }
        }
        if let Ok(v) = std::env::var("OFFUTT_STORAGE_LOCAL_DIR") {
            if !v.trim().is_empty() {
                self.storage.local_dir = Some(PathBuf::from(v));
            }
        }
        if let Ok(v) = std::env::var("OFFUTT_S3_ACCESS_KEY_ID") {
            if !v.trim().is_empty() {
                self.storage.s3_access_key_id = Some(v);
            }
        }
        if let Ok(v) = std::env::var("OFFUTT_S3_SECRET_ACCESS_KEY") {
            if !v.trim().is_empty() {
                self.storage.s3_secret_access_key = Some(v);
            }
        }
        if let Ok(v) = std::env::var("OFFUTT_METRICS_BEARER_TOKEN") {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                self.security.metrics_bearer_token = Some(trimmed.to_string());
            }
        }
    }

    pub fn build_storage_backend(&self) -> Result<StorageBackend> {
        match self.storage.backend.trim().to_ascii_lowercase().as_str() {
            "local" | "localfs" => {
                let root_dir = self
                    .storage
                    .local_dir
                    .clone()
                    .context("storage.local_dir is required when storage.backend = 'local'")?;
                Ok(StorageBackend::LocalFs {
                    root_dir,
                    public_base_url: self.server.public_base_url.clone(),
                })
            }
            "s3" | "r2" | "s3r2" => {
                let endpoint = self
                    .storage
                    .s3_endpoint
                    .clone()
                    .context("storage.s3_endpoint is required for s3/r2 backend")?;
                let bucket = self
                    .storage
                    .s3_bucket
                    .clone()
                    .context("storage.s3_bucket is required for s3/r2 backend")?;
                let region = self
                    .storage
                    .s3_region
                    .clone()
                    .unwrap_or_else(|| "auto".to_string());
                Ok(StorageBackend::S3R2 {
                    endpoint,
                    bucket,
                    region,
                    public_base_url: self.storage.s3_public_base_url.clone(),
                    access_key_id: self.storage.s3_access_key_id.clone(),
                    secret_access_key: self.storage.s3_secret_access_key.clone(),
                    key_prefix: self.storage.s3_key_prefix.clone().unwrap_or_default(),
                    presign_ttl_secs: self.storage.s3_presign_ttl_secs.unwrap_or(900),
                    server_base_url: self.server.public_base_url.clone(),
                })
            }
            other => anyhow::bail!("unsupported storage backend '{other}'"),
        }
    }
}
