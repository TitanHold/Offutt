use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use offutt_core::omaha::MAX_OMAHA_REQUEST_BYTES;
use offutt_core::{SigningProfile, StorageBackend};
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OffuttConfig {
    #[serde(default)]
    pub server: ServerSection,
    pub catalog: CatalogSection,
    pub storage: StorageSection,
    #[serde(default)]
    pub security: SecuritySection,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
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
#[serde(deny_unknown_fields)]
pub struct CatalogSection {
    pub path: PathBuf,
    #[serde(default)]
    pub ed25519_pubkey_path: Option<PathBuf>,
    #[serde(default)]
    pub p384_pubkey_path: Option<PathBuf>,
    pub ml_dsa_87_pubkey_path: PathBuf,
    #[serde(default)]
    pub allowed_profiles: Option<Vec<SigningProfile>>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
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

impl std::fmt::Debug for StorageSection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StorageSection")
            .field("backend", &self.backend)
            .field("local_dir", &self.local_dir)
            .field("s3_endpoint", &self.s3_endpoint)
            .field("s3_bucket", &self.s3_bucket)
            .field("s3_region", &self.s3_region)
            .field("s3_public_base_url", &self.s3_public_base_url)
            .field("s3_access_key_id", &self.s3_access_key_id)
            .field(
                "s3_secret_access_key",
                &self.s3_secret_access_key.as_ref().map(|_| "<redacted>"),
            )
            .field("s3_key_prefix", &self.s3_key_prefix)
            .field("s3_presign_ttl_secs", &self.s3_presign_ttl_secs)
            .finish()
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecuritySection {
    #[serde(default = "default_max_omaha_body_bytes")]
    pub max_omaha_body_bytes: usize,
    #[serde(default = "default_enforce_catalog_expiry")]
    pub enforce_catalog_expiry: bool,
    #[serde(default)]
    pub metrics_bearer_token: Option<String>,
}

impl std::fmt::Debug for SecuritySection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecuritySection")
            .field("max_omaha_body_bytes", &self.max_omaha_body_bytes)
            .field("enforce_catalog_expiry", &self.enforce_catalog_expiry)
            .field(
                "metrics_bearer_token",
                &self.metrics_bearer_token.as_ref().map(|_| "<redacted>"),
            )
            .finish()
    }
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
    "127.0.0.1:8080".to_string()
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

const MAX_CONFIGURED_OMAHA_BODY_BYTES: usize = 1024 * 1024;

impl OffuttConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path).with_context(|| format!("failed to read config '{}'", path.display()))?;
        let mut cfg: OffuttConfig =
            toml::from_str(&raw).with_context(|| format!("failed to parse TOML config '{}'", path.display()))?;
        cfg.apply_env_overrides();
        if cfg.security.max_omaha_body_bytes == 0 || cfg.security.max_omaha_body_bytes > MAX_CONFIGURED_OMAHA_BODY_BYTES
        {
            anyhow::bail!(
                "security.max_omaha_body_bytes ({}) must be within 1..={MAX_CONFIGURED_OMAHA_BODY_BYTES}",
                cfg.security.max_omaha_body_bytes
            );
        }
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
                self.catalog.ed25519_pubkey_path = Some(PathBuf::from(v));
            }
        }
        if let Ok(v) = std::env::var("OFFUTT_P384_PUBKEY_PATH") {
            if !v.trim().is_empty() {
                self.catalog.p384_pubkey_path = Some(PathBuf::from(v));
            }
        }
        if let Ok(v) = std::env::var("OFFUTT_MLDSA87_PUBKEY_PATH") {
            if !v.trim().is_empty() {
                self.catalog.ml_dsa_87_pubkey_path = PathBuf::from(v);
            }
        }
        if let Ok(v) = std::env::var("OFFUTT_ALLOWED_PROFILES") {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                let parsed: Vec<SigningProfile> = trimmed
                    .split(',')
                    .filter(|s| !s.trim().is_empty())
                    .filter_map(|s| s.parse().ok())
                    .collect();
                if !parsed.is_empty() {
                    self.catalog.allowed_profiles = Some(parsed);
                }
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
        let pub_url = self.server.public_base_url.trim();
        if (!pub_url.starts_with("https://") && !pub_url.starts_with("http://"))
            || pub_url.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            anyhow::bail!("server.public_base_url must be an http(s):// URL without whitespace/control chars");
        }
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
                if (!endpoint.starts_with("https://") && !endpoint.starts_with("http://"))
                    || endpoint.contains('?')
                    || endpoint.contains('#')
                    || endpoint.chars().any(|c| c.is_control() || c.is_whitespace())
                {
                    anyhow::bail!("storage.s3_endpoint must be a clean http(s):// URL");
                }
                let bucket = self
                    .storage
                    .s3_bucket
                    .clone()
                    .context("storage.s3_bucket is required for s3/r2 backend")?;
                if bucket.trim().is_empty() || bucket.contains('/') || bucket.chars().any(|c| c.is_whitespace()) {
                    anyhow::bail!("storage.s3_bucket must be non-empty and contain no '/' or whitespace");
                }
                let region = self.storage.s3_region.clone().unwrap_or_else(|| "auto".to_string());
                if region.trim().is_empty() || region.contains('/') || region.chars().any(|c| c.is_whitespace()) {
                    anyhow::bail!("storage.s3_region must be non-empty and contain no '/' or whitespace");
                }
                let presign_ttl_secs = self.storage.s3_presign_ttl_secs.unwrap_or(900);
                if presign_ttl_secs == 0 || presign_ttl_secs > 604_800 {
                    anyhow::bail!("storage.s3_presign_ttl_secs must be within 1..=604800");
                }
                if let Some(ref s3_pub) = self.storage.s3_public_base_url {
                    if (!s3_pub.starts_with("https://") && !s3_pub.starts_with("http://"))
                        || s3_pub.chars().any(|c| c.is_control() || c.is_whitespace())
                    {
                        anyhow::bail!("storage.s3_public_base_url must be a clean http(s):// URL");
                    }
                } else if self
                    .storage
                    .s3_access_key_id
                    .as_deref()
                    .is_none_or(|s| s.trim().is_empty())
                    || self
                        .storage
                        .s3_secret_access_key
                        .as_deref()
                        .is_none_or(|s| s.trim().is_empty())
                {
                    anyhow::bail!(
                        "s3/r2 backend requires either storage.s3_public_base_url or access_key_id + secret_access_key"
                    );
                }
                Ok(StorageBackend::S3R2 {
                    endpoint,
                    bucket,
                    region,
                    public_base_url: self.storage.s3_public_base_url.clone(),
                    access_key_id: self.storage.s3_access_key_id.clone(),
                    secret_access_key: self.storage.s3_secret_access_key.clone(),
                    key_prefix: self.storage.s3_key_prefix.clone().unwrap_or_default(),
                    presign_ttl_secs,
                    server_base_url: self.server.public_base_url.clone(),
                })
            }
            other => anyhow::bail!("unsupported storage backend '{other}'"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_redacts_secrets_in_storage_and_security_sections() {
        let s3_secret = "s3-secret-should-never-appear";
        let metrics_token = "metrics-bearer-should-never-appear";

        let storage = StorageSection {
            backend: "s3".into(),
            local_dir: None,
            s3_endpoint: Some("https://example.r2.cloudflarestorage.com".into()),
            s3_bucket: Some("updates".into()),
            s3_region: Some("auto".into()),
            s3_public_base_url: None,
            s3_access_key_id: Some("AKIAEXAMPLE".into()),
            s3_secret_access_key: Some(s3_secret.into()),
            s3_key_prefix: None,
            s3_presign_ttl_secs: Some(900),
        };
        let storage_dbg = format!("{storage:?}");
        assert!(!storage_dbg.contains(s3_secret), "secret leaked: {storage_dbg}");
        assert!(storage_dbg.contains("<redacted>"), "missing redaction: {storage_dbg}");

        let security = SecuritySection {
            max_omaha_body_bytes: 65536,
            enforce_catalog_expiry: true,
            metrics_bearer_token: Some(metrics_token.into()),
        };
        let security_dbg = format!("{security:?}");
        assert!(!security_dbg.contains(metrics_token), "token leaked: {security_dbg}");
        assert!(security_dbg.contains("<redacted>"), "missing redaction: {security_dbg}");

        let empty_security = SecuritySection::default();
        let empty_dbg = format!("{empty_security:?}");
        assert!(!empty_dbg.contains("<redacted>"));
        assert!(empty_dbg.contains("metrics_bearer_token: None"));
    }

    #[test]
    fn default_bind_addr_is_loopback() {
        let server = ServerSection::default();
        assert_eq!(server.bind_addr, "127.0.0.1:8080");
    }
}
