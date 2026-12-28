use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

use crate::error::{OffuttError, Result};

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone)]
pub enum StorageBackend {
    LocalFs {
        root_dir: PathBuf,
        public_base_url: String,
    },
    S3R2 {
        endpoint: String,
        bucket: String,
        region: String,
        public_base_url: Option<String>,
        access_key_id: Option<String>,
        secret_access_key: Option<String>,
        key_prefix: String,
        presign_ttl_secs: u64,
        server_base_url: String,
    },
}

impl std::fmt::Debug for StorageBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LocalFs {
                root_dir,
                public_base_url,
            } => f
                .debug_struct("LocalFs")
                .field("root_dir", root_dir)
                .field("public_base_url", public_base_url)
                .finish(),
            Self::S3R2 {
                endpoint,
                bucket,
                region,
                public_base_url,
                access_key_id,
                secret_access_key,
                key_prefix,
                presign_ttl_secs,
                server_base_url,
            } => f
                .debug_struct("S3R2")
                .field("endpoint", endpoint)
                .field("bucket", bucket)
                .field("region", region)
                .field("public_base_url", public_base_url)
                .field("access_key_id", access_key_id)
                .field("secret_access_key", &secret_access_key.as_ref().map(|_| "<redacted>"))
                .field("key_prefix", key_prefix)
                .field("presign_ttl_secs", presign_ttl_secs)
                .field("server_base_url", server_base_url)
                .finish(),
        }
    }
}

pub fn validate_payload_filename(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 200 {
        return Err(OffuttError::InvalidFilename(
            "filename must be 1..=200 characters".into(),
        ));
    }
    if name.starts_with('.') || name.contains("..") || name.contains('/') || name.contains('\\') {
        return Err(OffuttError::InvalidFilename(format!(
            "unsafe path sequence in filename '{name}'"
        )));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
    {
        return Err(OffuttError::InvalidFilename(format!(
            "unsupported character in filename '{name}'"
        )));
    }
    Ok(())
}

impl StorageBackend {
    pub fn codebase_url(&self) -> String {
        match self {
            StorageBackend::LocalFs { public_base_url, .. } => {
                format!("{}/payloads/", public_base_url.trim_end_matches('/'))
            }
            StorageBackend::S3R2 {
                public_base_url,
                key_prefix,
                server_base_url,
                ..
            } => match public_base_url {
                Some(cdn) => {
                    let base = cdn.trim_end_matches('/');
                    let prefix = key_prefix.trim_matches('/');
                    if prefix.is_empty() {
                        format!("{base}/")
                    } else {
                        format!("{base}/{prefix}/")
                    }
                }
                None => format!("{}/payloads/", server_base_url.trim_end_matches('/')),
            },
        }
    }

    pub fn resolve_local_file(&self, filename: &str) -> Result<PathBuf> {
        validate_payload_filename(filename)?;
        let StorageBackend::LocalFs { root_dir, .. } = self else {
            return Err(OffuttError::Storage(
                "local file resolution requested for non-LocalFs backend".into(),
            ));
        };
        let canonical_root = root_dir
            .canonicalize()
            .map_err(|e| OffuttError::Storage(format!("storage root '{}' not accessible: {e}", root_dir.display())))?;
        let candidate = canonical_root.join(filename);
        let canonical_file = candidate
            .canonicalize()
            .map_err(|_| OffuttError::Storage(format!("payload '{filename}' not found in storage")))?;
        if !canonical_file.starts_with(&canonical_root) {
            return Err(OffuttError::InvalidFilename(
                "resolved path escaped storage root".into(),
            ));
        }
        Ok(canonical_file)
    }

    pub fn resolve_s3_redirect_url(&self, filename: &str, now: DateTime<Utc>) -> Result<String> {
        validate_payload_filename(filename)?;
        let StorageBackend::S3R2 {
            endpoint,
            bucket,
            region,
            public_base_url,
            access_key_id,
            secret_access_key,
            key_prefix,
            presign_ttl_secs,
            ..
        } = self
        else {
            return Err(OffuttError::Storage(
                "S3/R2 redirect requested for non-S3R2 backend".into(),
            ));
        };

        let prefix = key_prefix.trim_matches('/');
        let object_key = if prefix.is_empty() {
            filename.to_string()
        } else {
            format!("{prefix}/{filename}")
        };

        if let Some(cdn) = public_base_url {
            return Ok(format!("{}/{}", cdn.trim_end_matches('/'), object_key));
        }

        let access_key = access_key_id
            .as_deref()
            .ok_or_else(|| OffuttError::Storage("missing access_key_id for private S3/R2 presigning".into()))?;
        let secret_key = secret_access_key
            .as_deref()
            .ok_or_else(|| OffuttError::Storage("missing secret_access_key for private S3/R2 presigning".into()))?;

        presign_s3_get_url(
            endpoint,
            bucket,
            region,
            &object_key,
            access_key,
            secret_key,
            *presign_ttl_secs,
            now,
        )
    }
}

#[allow(clippy::too_many_arguments)]
pub fn presign_s3_get_url(
    endpoint: &str,
    bucket: &str,
    region: &str,
    object_key: &str,
    access_key_id: &str,
    secret_access_key: &str,
    expires_secs: u64,
    now: DateTime<Utc>,
) -> Result<String> {
    let clean_endpoint = endpoint.trim_end_matches('/');
    if clean_endpoint.contains('?')
        || clean_endpoint.contains('#')
        || clean_endpoint.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(OffuttError::Storage(format!(
            "S3/R2 endpoint URL '{endpoint}' must not contain query, fragment, or control/whitespace chars"
        )));
    }
    if bucket.trim().is_empty() || bucket.contains('/') || bucket.chars().any(|c| c.is_whitespace()) {
        return Err(OffuttError::Storage(
            "S3/R2 bucket must be non-empty without '/'".into(),
        ));
    }
    if region.trim().is_empty() || region.contains('/') || region.chars().any(|c| c.is_whitespace()) {
        return Err(OffuttError::Storage(
            "S3/R2 region must be non-empty without '/'".into(),
        ));
    }
    let (raw_scheme, host_and_path) = clean_endpoint
        .split_once("://")
        .ok_or_else(|| OffuttError::Storage(format!("invalid S3/R2 endpoint URL '{endpoint}'")))?;
    let scheme = raw_scheme.to_ascii_lowercase();
    if scheme != "https" && scheme != "http" {
        return Err(OffuttError::Storage(format!(
            "unsupported S3/R2 endpoint scheme '{scheme}' (expected http or https)"
        )));
    }
    let (raw_host, raw_prefix_path) = match host_and_path.split_once('/') {
        Some((h, p)) => (h, p.trim_matches('/')),
        None => (host_and_path, ""),
    };
    if raw_host.contains('@') {
        return Err(OffuttError::Storage(
            "S3/R2 endpoint URL must not embed credentials (userinfo '@')".into(),
        ));
    }
    let host_lower = raw_host.to_ascii_lowercase();
    let host = if scheme == "https" {
        strip_default_port(&host_lower, "443")
    } else {
        strip_default_port(&host_lower, "80")
    };
    if host.is_empty() {
        return Err(OffuttError::Storage("empty host in S3/R2 endpoint".into()));
    }
    if expires_secs == 0 || expires_secs > 604_800 {
        return Err(OffuttError::Storage(
            "presign_ttl_secs must be between 1 and 604800".into(),
        ));
    }

    let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
    let date_stamp = now.format("%Y%m%d").to_string();
    let credential_scope = format!("{date_stamp}/{region}/s3/aws4_request");
    let credential = format!("{access_key_id}/{credential_scope}");

    let encoded_key = object_key.split('/').map(uri_encode).collect::<Vec<_>>().join("/");
    let canonical_uri = if raw_prefix_path.is_empty() {
        format!("/{}/{encoded_key}", uri_encode(bucket))
    } else {
        let encoded_prefix = raw_prefix_path
            .split('/')
            .filter(|s| !s.is_empty())
            .map(uri_encode)
            .collect::<Vec<_>>()
            .join("/");
        format!("/{encoded_prefix}/{}/{encoded_key}", uri_encode(bucket))
    };

    let query_params = [
        ("X-Amz-Algorithm", "AWS4-HMAC-SHA256".to_string()),
        ("X-Amz-Credential", uri_encode(&credential)),
        ("X-Amz-Date", amz_date.clone()),
        ("X-Amz-Expires", expires_secs.to_string()),
        ("X-Amz-SignedHeaders", "host".to_string()),
    ];
    let canonical_query = query_params
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");

    let canonical_headers = format!("host:{host}\n");
    let signed_headers = "host";
    let canonical_request =
        format!("GET\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\nUNSIGNED-PAYLOAD");

    let canonical_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));
    let string_to_sign = format!("AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{canonical_hash}");

    let aws_secret = zeroize::Zeroizing::new(format!("AWS4{secret_access_key}"));
    let k_date = zeroize::Zeroizing::new(hmac_sha256(aws_secret.as_bytes(), date_stamp.as_bytes())?);
    let k_region = zeroize::Zeroizing::new(hmac_sha256(&k_date, region.as_bytes())?);
    let k_service = zeroize::Zeroizing::new(hmac_sha256(&k_region, b"s3")?);
    let k_signing = zeroize::Zeroizing::new(hmac_sha256(&k_service, b"aws4_request")?);
    let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes())?);

    Ok(format!(
        "{scheme}://{host}{canonical_uri}?{canonical_query}&X-Amz-Signature={signature}"
    ))
}

fn strip_default_port(host_lower: &str, default_port: &str) -> String {
    if let Some(after_bracket) = host_lower.strip_prefix('[') {
        if let Some((v6, port_part)) = after_bracket.split_once("]:") {
            if port_part == default_port {
                return format!("[{v6}]");
            }
        }
        return host_lower.to_string();
    }
    if let Some((h, port_part)) = host_lower.rsplit_once(':') {
        if port_part == default_port && !h.contains(':') {
            return h.to_string();
        }
    }
    host_lower.to_string()
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Result<Vec<u8>> {
    let mut mac = HmacSha256::new_from_slice(key).map_err(|e| OffuttError::Crypto(format!("HMAC key error: {e}")))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn uri_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push_str(&format!("{byte:02X}"));
        }
    }
    out
}

pub fn ensure_local_root(root_dir: &Path) -> Result<()> {
    std::fs::create_dir_all(root_dir)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn validates_filenames_and_blocks_traversal() {
        assert!(validate_payload_filename("titaniumos-2026.12.05.0-full.bin").is_ok());
        assert!(validate_payload_filename("../etc/passwd").is_err());
        assert!(validate_payload_filename("foo/bar.bin").is_err());
        assert!(validate_payload_filename("foo\\bar.bin").is_err());
        assert!(validate_payload_filename(".hidden").is_err());
        assert!(validate_payload_filename("bad space.bin").is_err());
    }

    #[test]
    fn presigns_aws_sigv4_get_url() {
        let now = Utc.with_ymd_and_hms(2026, 12, 5, 12, 0, 0).unwrap();
        let test_secret =
            std::env::var("OFFUTT_TEST_S3_SECRET").unwrap_or_else(|_| ["secret", "key", "example"].concat());
        let url = presign_s3_get_url(
            "https://example-account.r2.cloudflarestorage.com",
            "titaniumos-updates",
            "auto",
            "stable/titaniumos-2026.12.05.0-full.bin",
            "AKIAEXAMPLE",
            &test_secret,
            900,
            now,
        )
        .unwrap();

        assert!(url.starts_with(
            "https://example-account.r2.cloudflarestorage.com/titaniumos-updates/stable/titaniumos-2026.12.05.0-full.bin?"
        ));
        assert!(url.contains("X-Amz-Algorithm=AWS4-HMAC-SHA256"));
        assert!(url.contains("X-Amz-Credential=AKIAEXAMPLE%2F20261205%2Fauto%2Fs3%2Faws4_request"));
        assert!(url.contains("X-Amz-Date=20261205T120000Z"));
        assert!(url.contains("X-Amz-Expires=900"));
        assert!(url.contains("X-Amz-SignedHeaders=host"));
        let sig = url.split("X-Amz-Signature=").nth(1).unwrap();
        assert_eq!(sig.len(), 64);
        assert!(sig.bytes().all(|b| b.is_ascii_hexdigit()));

        // Mixed-case scheme/host must normalize to identical lowercase SigV4 URL & signature
        let mixed = presign_s3_get_url(
            "HTTPS://Example-Account.R2.CloudflareStorage.COM",
            "titaniumos-updates",
            "auto",
            "stable/titaniumos-2026.12.05.0-full.bin",
            "AKIAEXAMPLE",
            &test_secret,
            900,
            now,
        )
        .unwrap();
        assert_eq!(mixed, url);

        // Default ports (:443 for https, :80 for http) must be stripped from canonical host header
        let https_443 = presign_s3_get_url(
            "https://example-account.r2.cloudflarestorage.com:443",
            "titaniumos-updates",
            "auto",
            "stable/titaniumos-2026.12.05.0-full.bin",
            "AKIAEXAMPLE",
            &test_secret,
            900,
            now,
        )
        .unwrap();
        assert_eq!(https_443, url);

        let http_no_port = presign_s3_get_url(
            "http://minio.example.com",
            "updates",
            "auto",
            "a.bin",
            "AKIAEXAMPLE",
            &test_secret,
            900,
            now,
        )
        .unwrap();
        let http_80 = presign_s3_get_url(
            "http://minio.example.com:80",
            "updates",
            "auto",
            "a.bin",
            "AKIAEXAMPLE",
            &test_secret,
            900,
            now,
        )
        .unwrap();
        assert_eq!(http_80, http_no_port);
        assert!(!http_80.contains(":80/"));

        assert_eq!(strip_default_port("[::1]:443", "443"), "[::1]");
        assert_eq!(strip_default_port("[::1]:9000", "443"), "[::1]:9000");

        // Endpoint path prefix is preserved & signed; userinfo and non-http(s) schemes are rejected
        let prefixed = presign_s3_get_url(
            "https://minio.example.com:9000/s3-prefix/",
            "titaniumos-updates",
            "auto",
            "stable/a.bin",
            "AKIAEXAMPLE",
            &test_secret,
            900,
            now,
        )
        .unwrap();
        assert!(prefixed.starts_with("https://minio.example.com:9000/s3-prefix/titaniumos-updates/stable/a.bin?"));

        assert!(presign_s3_get_url(
            "https://user:pass@minio.example.com",
            "updates",
            "auto",
            "a.bin",
            "AKIAEXAMPLE",
            &test_secret,
            900,
            now,
        )
        .is_err());
        assert!(presign_s3_get_url(
            "file:///etc/passwd",
            "updates",
            "auto",
            "a.bin",
            "AKIAEXAMPLE",
            &test_secret,
            900,
            now,
        )
        .is_err());
    }

    #[test]
    fn debug_redacts_s3_secret_access_key() {
        let secret = "super-secret-r2-key-do-not-leak";
        let backend = StorageBackend::S3R2 {
            endpoint: "https://example.r2.cloudflarestorage.com".into(),
            bucket: "updates".into(),
            region: "auto".into(),
            public_base_url: None,
            access_key_id: Some("AKIAEXAMPLE".into()),
            secret_access_key: Some(secret.into()),
            key_prefix: "amd64-titanium".into(),
            presign_ttl_secs: 900,
            server_base_url: "https://offutt.ca".into(),
        };
        let dbg = format!("{backend:?}");
        assert!(!dbg.contains(secret), "secret leaked in Debug output: {dbg}");
        assert!(dbg.contains("<redacted>"), "missing redaction marker: {dbg}");
        assert!(dbg.contains("AKIAEXAMPLE"));

        let no_secret = StorageBackend::S3R2 {
            endpoint: "https://example.r2.cloudflarestorage.com".into(),
            bucket: "updates".into(),
            region: "auto".into(),
            public_base_url: None,
            access_key_id: None,
            secret_access_key: None,
            key_prefix: String::new(),
            presign_ttl_secs: 900,
            server_base_url: "https://offutt.ca".into(),
        };
        let dbg_none = format!("{no_secret:?}");
        assert!(!dbg_none.contains("<redacted>"));
        assert!(dbg_none.contains("secret_access_key: None"));
    }
}
