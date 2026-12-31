use std::collections::{BTreeMap, BTreeSet};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use chrono::{DateTime, Utc};
use ed25519_dalek::{SigningKey, VerifyingKey};
use fips204::ml_dsa_87;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

use crate::crypto::{
    ed25519_key_id, freshness_message, mldsa87_key_id, sign_ed25519_b64, sign_mldsa87_b64, verify_ed25519_b64,
    verify_mldsa87_b64, verify_mldsa87_keypair, CATALOG_MLDSA_CONTEXT, FRESHNESS_MLDSA_CONTEXT,
};
use crate::error::{OffuttError, Result};
use crate::storage::validate_payload_filename;
use crate::version::ReleaseVersion;

/// Schema 3: payload signatures are v2 (bound to app ID, board, channel and
/// version) and the envelope carries an offline-signed freshness statement.
pub const CATALOG_SCHEMA_VERSION: u32 = 3;
pub const DEFAULT_APP_ID: &str = "{717A4105-A3D6-46E2-9E41-717A41050001}";
pub const DEFAULT_BOARD: &str = "amd64-titanium";
pub const CANONICAL_CHANNELS: [&str; 4] = ["stable", "beta", "alpha", "canary"];
/// Maximum allowed TTL for signed Omaha catalogs (30 days), matching enterprise policy bundles.
pub const MAX_CATALOG_TTL_HOURS: i64 = 30 * 24;
pub const MAX_CATALOG_TTL_SECS: i64 = MAX_CATALOG_TTL_HOURS * 3600;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Catalog {
    pub schema_version: u32,
    pub epoch: u64,
    pub generated_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub app_id: String,
    pub board: String,
    pub rsa_public_key_pem: String,
    pub channels: BTreeMap<String, ChannelState>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChannelState {
    pub name: String,
    pub latest_version: Option<String>,
    pub min_allowed_version: Option<String>,
    pub releases: BTreeMap<String, ReleaseEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReleaseEntry {
    pub version: String,
    pub published_at: DateTime<Utc>,
    pub rollout_percentage: u8,
    pub max_days_to_scatter: u32,
    pub deadline: Option<String>,
    pub full_payload: PayloadArtifact,
    pub delta_payloads: BTreeMap<String, PayloadArtifact>,
    pub release_notes_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PayloadArtifact {
    pub filename: String,
    pub size: u64,
    pub sha256_b64: String,
    pub sha256_hex: String,
    pub sha512_b64: String,
    pub sha512_hex: String,
    pub metadata_size: u64,
    pub metadata_signature_rsa: String,
    pub payload_signature_ed25519: String,
    pub payload_signature_ml_dsa_87: String,
    pub is_delta: bool,
    pub source_version: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedCatalogEnvelope {
    pub catalog_json: String,
    pub signature_ed25519: String,
    pub key_id: String,
    pub signature_ml_dsa_87: String,
    pub pqc_key_id: String,
    /// Ed25519 over `crypto::freshness_message(app_id, board, epoch, expires_at)`.
    pub freshness_signature_ed25519: String,
    /// ML-DSA-87 (context `offutt-freshness-v1`) over the same message.
    pub freshness_signature_ml_dsa_87: String,
}

impl Catalog {
    /// The exact bytes covered by the envelope's freshness signatures.
    pub fn freshness_message(&self) -> Result<Vec<u8>> {
        freshness_message(&self.app_id, &self.board, self.epoch, self.expires_at.timestamp())
    }
}

pub fn normalize_channel_name(track: &str) -> String {
    let lower = track.trim().to_ascii_lowercase();
    lower.strip_suffix("-channel").unwrap_or(&lower).to_string()
}

impl Catalog {
    pub fn empty(
        app_id: String,
        board: String,
        rsa_public_key_pem: String,
        now: DateTime<Utc>,
        expires_at: DateTime<Utc>,
    ) -> Self {
        let mut channels = BTreeMap::new();
        for name in CANONICAL_CHANNELS {
            channels.insert(
                name.to_string(),
                ChannelState {
                    name: name.to_string(),
                    latest_version: None,
                    min_allowed_version: None,
                    releases: BTreeMap::new(),
                },
            );
        }
        Self {
            schema_version: CATALOG_SCHEMA_VERSION,
            epoch: 1,
            generated_at: now,
            expires_at,
            app_id,
            board,
            rsa_public_key_pem,
            channels,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema_version != CATALOG_SCHEMA_VERSION {
            return Err(OffuttError::InvalidCatalog(format!(
                "unsupported catalog schema_version {} (expected {})",
                self.schema_version, CATALOG_SCHEMA_VERSION
            )));
        }
        if self.epoch == 0 {
            return Err(OffuttError::InvalidCatalog("catalog epoch must be >= 1".into()));
        }
        if self.app_id.trim().is_empty() {
            return Err(OffuttError::InvalidCatalog("app_id cannot be empty".into()));
        }
        if self.board.trim().is_empty() {
            return Err(OffuttError::InvalidCatalog("board cannot be empty".into()));
        }
        if self.expires_at <= self.generated_at {
            return Err(OffuttError::InvalidCatalog(
                "expires_at must be strictly after generated_at".into(),
            ));
        }
        let ttl = self.expires_at.signed_duration_since(self.generated_at);
        if ttl.num_seconds() > MAX_CATALOG_TTL_SECS
            || (ttl.num_seconds() == MAX_CATALOG_TTL_SECS && ttl.subsec_nanos() > 0)
        {
            return Err(OffuttError::InvalidCatalog(format!(
                "catalog TTL exceeds maximum allowed {MAX_CATALOG_TTL_HOURS} hours"
            )));
        }

        for (channel_key, channel) in &self.channels {
            if channel_key != &normalize_channel_name(channel_key) || channel_key != &channel.name {
                return Err(OffuttError::InvalidCatalog(format!(
                    "channel key '{channel_key}' must be normalized and match channel.name '{}'",
                    channel.name
                )));
            }
            if let Some(ref latest) = channel.latest_version {
                ReleaseVersion::parse(latest)?;
                if !channel.releases.contains_key(latest) {
                    return Err(OffuttError::InvalidCatalog(format!(
                        "channel '{channel_key}' latest_version '{latest}' missing from releases"
                    )));
                }
            }
            if let Some(ref min_ver) = channel.min_allowed_version {
                let min_parsed = ReleaseVersion::parse(min_ver)?;
                if let Some(ref latest) = channel.latest_version {
                    let latest_parsed = ReleaseVersion::parse(latest)?;
                    if latest_parsed < min_parsed {
                        return Err(OffuttError::InvalidCatalog(format!(
                            "channel '{channel_key}' latest_version '{latest}' is below min_allowed_version '{min_ver}'"
                        )));
                    }
                }
            }
            let mut seen_release_keys: BTreeSet<Vec<u64>> = BTreeSet::new();
            for (ver_key, entry) in &channel.releases {
                let target_ver = ReleaseVersion::parse(ver_key)?;
                if !seen_release_keys.insert(target_ver.canonical_key()) {
                    return Err(OffuttError::InvalidCatalog(format!(
                        "channel '{channel_key}' contains duplicate equivalent release version '{ver_key}'"
                    )));
                }
                if ver_key != &entry.version {
                    return Err(OffuttError::InvalidCatalog(format!(
                        "release key '{ver_key}' mismatches entry.version '{}'",
                        entry.version
                    )));
                }
                if entry.rollout_percentage > 100 {
                    return Err(OffuttError::InvalidCatalog(format!(
                        "rollout_percentage {} out of range 0..=100",
                        entry.rollout_percentage
                    )));
                }
                validate_payload_artifact(&entry.full_payload, false, None)?;
                let mut seen_delta_keys: BTreeSet<Vec<u64>> = BTreeSet::new();
                for (src_ver_key, delta) in &entry.delta_payloads {
                    let src_ver = ReleaseVersion::parse(src_ver_key)?;
                    if !seen_delta_keys.insert(src_ver.canonical_key()) {
                        return Err(OffuttError::InvalidCatalog(format!(
                            "release '{ver_key}' contains duplicate equivalent delta source version '{src_ver_key}'"
                        )));
                    }
                    if src_ver >= target_ver {
                        return Err(OffuttError::InvalidCatalog(format!(
                            "delta source version '{src_ver_key}' must be strictly less than target version '{ver_key}'"
                        )));
                    }
                    validate_payload_artifact(delta, true, Some(src_ver_key.as_str()))?;
                }
            }
        }
        Ok(())
    }
}

fn validate_payload_artifact(
    artifact: &PayloadArtifact,
    expected_is_delta: bool,
    expected_source: Option<&str>,
) -> Result<()> {
    validate_payload_filename(&artifact.filename)?;
    if artifact.size == 0 {
        return Err(OffuttError::InvalidCatalog(format!(
            "payload '{}' must have non-zero size",
            artifact.filename
        )));
    }
    if artifact.is_delta != expected_is_delta {
        return Err(OffuttError::InvalidCatalog(format!(
            "payload '{}' has is_delta={} (expected {expected_is_delta})",
            artifact.filename, artifact.is_delta
        )));
    }
    if artifact.source_version.as_deref() != expected_source {
        return Err(OffuttError::InvalidCatalog(format!(
            "payload '{}' source_version {:?} mismatches expected {:?}",
            artifact.filename, artifact.source_version, expected_source
        )));
    }
    if artifact.sha256_hex.len() != 64 || !artifact.sha256_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(OffuttError::InvalidCatalog(format!(
            "payload '{}' has invalid sha256_hex (expected 64 hex chars)",
            artifact.filename
        )));
    }
    let sha256_from_hex = hex::decode(&artifact.sha256_hex).map_err(|e| {
        OffuttError::InvalidCatalog(format!(
            "payload '{}' has undecodable sha256_hex: {e}",
            artifact.filename
        ))
    })?;
    let sha256_from_b64 = BASE64.decode(artifact.sha256_b64.trim()).map_err(|e| {
        OffuttError::InvalidCatalog(format!("payload '{}' has invalid sha256_b64: {e}", artifact.filename))
    })?;
    if sha256_from_b64.len() != 32 || sha256_from_b64 != sha256_from_hex {
        return Err(OffuttError::InvalidCatalog(format!(
            "payload '{}' sha256_b64 does not match sha256_hex",
            artifact.filename
        )));
    }
    if artifact.sha512_hex.len() != 128 || !artifact.sha512_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(OffuttError::InvalidCatalog(format!(
            "payload '{}' has invalid sha512_hex (expected 128 hex chars)",
            artifact.filename
        )));
    }
    let sha512_from_hex = hex::decode(&artifact.sha512_hex).map_err(|e| {
        OffuttError::InvalidCatalog(format!(
            "payload '{}' has undecodable sha512_hex: {e}",
            artifact.filename
        ))
    })?;
    let sha512_from_b64 = BASE64.decode(artifact.sha512_b64.trim()).map_err(|e| {
        OffuttError::InvalidCatalog(format!("payload '{}' has invalid sha512_b64: {e}", artifact.filename))
    })?;
    if sha512_from_b64.len() != 64 || sha512_from_b64 != sha512_from_hex {
        return Err(OffuttError::InvalidCatalog(format!(
            "payload '{}' sha512_b64 does not match sha512_hex",
            artifact.filename
        )));
    }
    if artifact.metadata_size == 0 || artifact.metadata_size > artifact.size {
        return Err(OffuttError::InvalidCatalog(format!(
            "payload '{}' metadata_size {} must be within 1..={}",
            artifact.filename, artifact.metadata_size, artifact.size
        )));
    }
    let rsa_sig = BASE64.decode(artifact.metadata_signature_rsa.trim()).map_err(|e| {
        OffuttError::InvalidCatalog(format!(
            "payload '{}' has invalid metadata_signature_rsa Base64: {e}",
            artifact.filename
        ))
    })?;
    if rsa_sig.len() < 512 {
        return Err(OffuttError::InvalidCatalog(format!(
            "payload '{}' metadata_signature_rsa decoded length {} is below 512 bytes (RSA-4096 minimum)",
            artifact.filename,
            rsa_sig.len()
        )));
    }
    let ed_sig = BASE64.decode(artifact.payload_signature_ed25519.trim()).map_err(|e| {
        OffuttError::InvalidCatalog(format!(
            "payload '{}' has invalid payload_signature_ed25519 Base64: {e}",
            artifact.filename
        ))
    })?;
    if ed_sig.len() != 64 {
        return Err(OffuttError::InvalidCatalog(format!(
            "payload '{}' payload_signature_ed25519 decoded length {} != 64 bytes",
            artifact.filename,
            ed_sig.len()
        )));
    }
    let pqc_sig = BASE64
        .decode(artifact.payload_signature_ml_dsa_87.trim())
        .map_err(|e| {
            OffuttError::InvalidCatalog(format!(
                "payload '{}' has invalid payload_signature_ml_dsa_87 Base64: {e}",
                artifact.filename
            ))
        })?;
    if pqc_sig.len() != ml_dsa_87::SIG_LEN {
        return Err(OffuttError::InvalidCatalog(format!(
            "payload '{}' payload_signature_ml_dsa_87 decoded length {} != {} bytes",
            artifact.filename,
            pqc_sig.len(),
            ml_dsa_87::SIG_LEN
        )));
    }
    Ok(())
}

pub fn sign_catalog(
    catalog: &Catalog,
    ed_signing_key: &SigningKey,
    mldsa_signing_key: &ml_dsa_87::PrivateKey,
    mldsa_verifying_key: &ml_dsa_87::PublicKey,
) -> Result<SignedCatalogEnvelope> {
    catalog.validate()?;
    verify_mldsa87_keypair(mldsa_signing_key, mldsa_verifying_key)?;
    let catalog_json = serde_json::to_string_pretty(catalog)?;
    let signature_ed25519 = sign_ed25519_b64(ed_signing_key, catalog_json.as_bytes());
    let key_id = ed25519_key_id(&ed_signing_key.verifying_key());
    let signature_ml_dsa_87 = sign_mldsa87_b64(mldsa_signing_key, catalog_json.as_bytes(), CATALOG_MLDSA_CONTEXT)?;
    let pqc_key_id = mldsa87_key_id(mldsa_verifying_key);
    let fresh_msg = catalog.freshness_message()?;
    let freshness_signature_ed25519 = sign_ed25519_b64(ed_signing_key, &fresh_msg);
    let freshness_signature_ml_dsa_87 = sign_mldsa87_b64(mldsa_signing_key, &fresh_msg, FRESHNESS_MLDSA_CONTEXT)?;
    Ok(SignedCatalogEnvelope {
        catalog_json,
        signature_ed25519,
        key_id,
        signature_ml_dsa_87,
        pqc_key_id,
        freshness_signature_ed25519,
        freshness_signature_ml_dsa_87,
    })
}

pub fn verify_and_decode(
    envelope: &SignedCatalogEnvelope,
    ed_verifying_key: &VerifyingKey,
    mldsa_verifying_key: &ml_dsa_87::PublicKey,
    now: DateTime<Utc>,
) -> Result<Catalog> {
    verify_and_decode_with_options(envelope, ed_verifying_key, mldsa_verifying_key, now, false)
}

pub fn verify_and_decode_with_options(
    envelope: &SignedCatalogEnvelope,
    ed_verifying_key: &VerifyingKey,
    mldsa_verifying_key: &ml_dsa_87::PublicKey,
    now: DateTime<Utc>,
    allow_expired: bool,
) -> Result<Catalog> {
    let expected_key_id = ed25519_key_id(ed_verifying_key);
    let key_matches: bool = envelope.key_id.as_bytes().ct_eq(expected_key_id.as_bytes()).into();
    if !key_matches {
        return Err(OffuttError::InvalidSignature(format!(
            "catalog key_id '{}' does not match Ed25519 verifying key '{}'",
            envelope.key_id, expected_key_id
        )));
    }

    let expected_pqc_key_id = mldsa87_key_id(mldsa_verifying_key);
    let pqc_key_matches: bool = envelope
        .pqc_key_id
        .as_bytes()
        .ct_eq(expected_pqc_key_id.as_bytes())
        .into();
    if !pqc_key_matches {
        return Err(OffuttError::InvalidSignature(format!(
            "catalog pqc_key_id '{}' does not match ML-DSA-87 verifying key '{}'",
            envelope.pqc_key_id, expected_pqc_key_id
        )));
    }

    // Dual-verification invariant: BOTH Ed25519 and ML-DSA-87 must verify cleanly.
    verify_ed25519_b64(
        ed_verifying_key,
        envelope.catalog_json.as_bytes(),
        &envelope.signature_ed25519,
    )?;
    verify_mldsa87_b64(
        mldsa_verifying_key,
        envelope.catalog_json.as_bytes(),
        CATALOG_MLDSA_CONTEXT,
        &envelope.signature_ml_dsa_87,
    )?;

    let catalog: Catalog = serde_json::from_str(&envelope.catalog_json)?;
    catalog.validate()?;

    // The freshness statement is what devices check; it must match this catalog.
    let fresh_msg = catalog.freshness_message()?;
    verify_ed25519_b64(ed_verifying_key, &fresh_msg, &envelope.freshness_signature_ed25519)?;
    verify_mldsa87_b64(
        mldsa_verifying_key,
        &fresh_msg,
        FRESHNESS_MLDSA_CONTEXT,
        &envelope.freshness_signature_ml_dsa_87,
    )?;

    if !allow_expired && now >= catalog.expires_at {
        return Err(OffuttError::CatalogExpired {
            expires_at: catalog.expires_at.to_rfc3339(),
            now: now.to_rfc3339(),
        });
    }

    Ok(catalog)
}

pub fn validate_epoch_monotonic(current_epoch: u64, candidate_epoch: u64) -> Result<()> {
    if candidate_epoch < current_epoch {
        return Err(OffuttError::EpochRegression {
            current: current_epoch,
            candidate: candidate_epoch,
        });
    }
    Ok(())
}

/// Enforces monotonic epoch progression while also rejecting same-epoch catalog
/// substitution: an unchanged epoch is only accepted when the signed catalog
/// JSON payload is byte-for-byte identical to the active envelope.
pub fn validate_catalog_progression(
    current: &SignedCatalogEnvelope,
    current_epoch: u64,
    candidate: &SignedCatalogEnvelope,
    candidate_epoch: u64,
) -> Result<()> {
    validate_epoch_monotonic(current_epoch, candidate_epoch)?;
    if candidate_epoch == current_epoch && candidate.catalog_json != current.catalog_json {
        return Err(OffuttError::InvalidCatalog(format!(
            "catalog content changed without advancing epoch {current_epoch} (same-epoch substitution rejected)"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{generate_ed25519_keypair, generate_mldsa87_keypair};
    use chrono::Duration;

    #[test]
    fn normalizes_channel_tracks() {
        assert_eq!(normalize_channel_name("stable-channel"), "stable");
        assert_eq!(normalize_channel_name("BETA-CHANNEL"), "beta");
        assert_eq!(normalize_channel_name("canary"), "canary");
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn signs_verifies_hybrid_pqc_and_enforces_expiry_and_tampering() {
        let (ed_sk, ed_vk) = generate_ed25519_keypair();
        let (pqc_pk, pqc_sk) = generate_mldsa87_keypair().unwrap();
        let now = Utc::now();
        let cat = Catalog::empty(
            DEFAULT_APP_ID.to_string(),
            DEFAULT_BOARD.to_string(),
            "PUBLIC_KEY_PLACEHOLDER".to_string(),
            now,
            now + Duration::hours(24),
        );

        let env = sign_catalog(&cat, &ed_sk, &pqc_sk, &pqc_pk).unwrap();
        let decoded = verify_and_decode(&env, &ed_vk, &pqc_pk, now + Duration::hours(1)).unwrap();
        assert_eq!(decoded.epoch, 1);
        assert_eq!(decoded.schema_version, 3);

        // Tamper detection on JSON
        let mut tampered_json = env.clone();
        tampered_json.catalog_json = tampered_json.catalog_json.replace("\"epoch\": 1", "\"epoch\": 99");
        assert!(verify_and_decode(&tampered_json, &ed_vk, &pqc_pk, now).is_err());

        // Tamper detection if ONLY ML-DSA-87 signature is corrupted (even if Ed25519 is valid!)
        let mut tampered_pqc = env.clone();
        tampered_pqc.signature_ml_dsa_87 = "AAAA".into();
        assert!(verify_and_decode(&tampered_pqc, &ed_vk, &pqc_pk, now).is_err());

        // Tamper detection if ONLY Ed25519 signature is corrupted (even if ML-DSA-87 is valid!)
        let mut tampered_ed = env.clone();
        tampered_ed.signature_ed25519 = "AAAA".into();
        assert!(verify_and_decode(&tampered_ed, &ed_vk, &pqc_pk, now).is_err());

        // Freshness statement: both signatures must verify, and a statement
        // signed for another epoch/expiry (e.g. replayed from an older catalog) fails.
        let mut tampered_fresh_ed = env.clone();
        tampered_fresh_ed.freshness_signature_ed25519 = env.signature_ed25519.clone();
        assert!(verify_and_decode(&tampered_fresh_ed, &ed_vk, &pqc_pk, now).is_err());
        let mut tampered_fresh_pqc = env.clone();
        tampered_fresh_pqc.freshness_signature_ml_dsa_87 = env.signature_ml_dsa_87.clone();
        assert!(verify_and_decode(&tampered_fresh_pqc, &ed_vk, &pqc_pk, now).is_err());
        let mut later = cat.clone();
        later.epoch = 2;
        let later_env = sign_catalog(&later, &ed_sk, &pqc_sk, &pqc_pk).unwrap();
        let mut replayed = later_env.clone();
        replayed.freshness_signature_ed25519 = env.freshness_signature_ed25519.clone();
        replayed.freshness_signature_ml_dsa_87 = env.freshness_signature_ml_dsa_87.clone();
        assert!(verify_and_decode(&replayed, &ed_vk, &pqc_pk, now).is_err());

        // Anti-freeze expiration enforcement
        let after_expiry = now + Duration::hours(25);
        assert!(matches!(
            verify_and_decode(&env, &ed_vk, &pqc_pk, after_expiry),
            Err(OffuttError::CatalogExpired { .. })
        ));
        assert!(verify_and_decode_with_options(&env, &ed_vk, &pqc_pk, after_expiry, true).is_ok());

        // Monotonic epoch check
        assert!(validate_epoch_monotonic(5, 5).is_ok());
        assert!(validate_epoch_monotonic(5, 6).is_ok());
        assert!(matches!(
            validate_epoch_monotonic(5, 4),
            Err(OffuttError::EpochRegression { .. })
        ));
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn catalog_validate_enforces_payload_filenames_and_strict_delta_ordering() {
        let now = Utc::now();
        let sha256_bytes = [0xAAu8; 32];
        let sha512_bytes = [0xBBu8; 64];
        let make_artifact = |filename: &str, is_delta: bool, src: Option<&str>| PayloadArtifact {
            filename: filename.into(),
            size: 1024,
            sha256_b64: BASE64.encode(sha256_bytes),
            sha256_hex: hex::encode(sha256_bytes),
            sha512_b64: BASE64.encode(sha512_bytes),
            sha512_hex: hex::encode(sha512_bytes),
            metadata_size: 16,
            metadata_signature_rsa: BASE64.encode([0x11u8; 512]),
            payload_signature_ed25519: BASE64.encode([0x22u8; 64]),
            payload_signature_ml_dsa_87: BASE64.encode([0x33u8; ml_dsa_87::SIG_LEN]),
            is_delta,
            source_version: src.map(str::to_string),
        };
        let mut cat = Catalog::empty(
            DEFAULT_APP_ID.to_string(),
            DEFAULT_BOARD.to_string(),
            "PEM".to_string(),
            now,
            now + Duration::hours(24),
        );
        let mut deltas = BTreeMap::new();
        deltas.insert(
            "2026.12.05.0".into(),
            make_artifact("delta-same.bin", true, Some("2026.12.05.0")),
        );
        let release = ReleaseEntry {
            version: "2026.12.05.0".into(),
            published_at: now,
            rollout_percentage: 100,
            max_days_to_scatter: 1,
            deadline: None,
            full_payload: make_artifact("full.bin", false, None),
            delta_payloads: deltas,
            release_notes_url: None,
        };
        cat.channels
            .get_mut("stable")
            .unwrap()
            .releases
            .insert("2026.12.05.0".into(), release);
        assert!(
            cat.validate().is_err(),
            "delta with source >= target version must be rejected"
        );

        // Fix delta source to strictly older version -> valid
        {
            let rel = cat
                .channels
                .get_mut("stable")
                .unwrap()
                .releases
                .get_mut("2026.12.05.0")
                .unwrap();
            rel.delta_payloads.clear();
            rel.delta_payloads.insert(
                "2026.12.04.0".into(),
                make_artifact("delta-valid.bin", true, Some("2026.12.04.0")),
            );
        }
        assert!(cat.validate().is_ok());

        // Mismatched sha256_b64 vs sha256_hex must be rejected
        let mut bad = cat.clone();
        bad.channels
            .get_mut("stable")
            .unwrap()
            .releases
            .get_mut("2026.12.05.0")
            .unwrap()
            .full_payload
            .sha256_b64 = BASE64.encode([0xCCu8; 32]);
        assert!(bad.validate().is_err());

        // Mismatched sha512_b64 vs sha512_hex must be rejected
        let mut bad = cat.clone();
        bad.channels
            .get_mut("stable")
            .unwrap()
            .releases
            .get_mut("2026.12.05.0")
            .unwrap()
            .full_payload
            .sha512_b64 = BASE64.encode([0xDDu8; 64]);
        assert!(bad.validate().is_err());

        // metadata_size == 0 or > size must be rejected
        let mut bad = cat.clone();
        bad.channels
            .get_mut("stable")
            .unwrap()
            .releases
            .get_mut("2026.12.05.0")
            .unwrap()
            .full_payload
            .metadata_size = 0;
        assert!(bad.validate().is_err());

        let mut bad = cat.clone();
        bad.channels
            .get_mut("stable")
            .unwrap()
            .releases
            .get_mut("2026.12.05.0")
            .unwrap()
            .full_payload
            .metadata_size = 2048;
        assert!(bad.validate().is_err());

        // Short / malformed RSA, Ed25519, or ML-DSA-87 signatures must be rejected
        let mut bad = cat.clone();
        bad.channels
            .get_mut("stable")
            .unwrap()
            .releases
            .get_mut("2026.12.05.0")
            .unwrap()
            .full_payload
            .metadata_signature_rsa = BASE64.encode([0x11u8; 256]);
        assert!(bad.validate().is_err());

        let mut bad = cat.clone();
        bad.channels
            .get_mut("stable")
            .unwrap()
            .releases
            .get_mut("2026.12.05.0")
            .unwrap()
            .full_payload
            .payload_signature_ed25519 = BASE64.encode([0x22u8; 32]);
        assert!(bad.validate().is_err());

        let mut bad = cat.clone();
        bad.channels
            .get_mut("stable")
            .unwrap()
            .releases
            .get_mut("2026.12.05.0")
            .unwrap()
            .full_payload
            .payload_signature_ml_dsa_87 = BASE64.encode([0x33u8; 100]);
        assert!(bad.validate().is_err());

        // Path traversal filename in full_payload must be rejected
        cat.channels
            .get_mut("stable")
            .unwrap()
            .releases
            .get_mut("2026.12.05.0")
            .unwrap()
            .full_payload
            .filename = "../escape.bin".into();
        assert!(cat.validate().is_err());
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn validate_catalog_progression_rejects_same_epoch_substitution() {
        let (ed_sk, _ed_vk) = generate_ed25519_keypair();
        let (pqc_pk, pqc_sk) = generate_mldsa87_keypair().unwrap();
        let now = Utc::now();
        let mut cat_a = Catalog::empty(
            DEFAULT_APP_ID.to_string(),
            DEFAULT_BOARD.to_string(),
            "PUBLIC_KEY_PLACEHOLDER".to_string(),
            now,
            now + Duration::hours(24),
        );
        cat_a.epoch = 5;
        let env_a = sign_catalog(&cat_a, &ed_sk, &pqc_sk, &pqc_pk).unwrap();

        // Byte-identical reload at same epoch is permitted
        assert!(validate_catalog_progression(&env_a, 5, &env_a, 5).is_ok());

        // Different catalog content at the same epoch is rejected
        let mut cat_b = cat_a.clone();
        cat_b.expires_at = now + Duration::hours(48);
        let env_b = sign_catalog(&cat_b, &ed_sk, &pqc_sk, &pqc_pk).unwrap();
        assert!(validate_catalog_progression(&env_a, 5, &env_b, 5).is_err());

        // Advancing epoch accepts the new catalog
        let mut cat_c = cat_b;
        cat_c.epoch = 6;
        let env_c = sign_catalog(&cat_c, &ed_sk, &pqc_sk, &pqc_pk).unwrap();
        assert!(validate_catalog_progression(&env_a, 5, &env_c, 6).is_ok());
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn sign_catalog_rejects_mismatched_mldsa87_keypair() {
        let (ed_sk, _ed_vk) = generate_ed25519_keypair();
        let (_pqc_pk_a, pqc_sk_a) = generate_mldsa87_keypair().unwrap();
        let (pqc_pk_b, _pqc_sk_b) = generate_mldsa87_keypair().unwrap();
        let now = Utc::now();
        let cat = Catalog::empty(
            DEFAULT_APP_ID.to_string(),
            DEFAULT_BOARD.to_string(),
            "PUBLIC_KEY_PLACEHOLDER".to_string(),
            now,
            now + Duration::hours(24),
        );

        let err = sign_catalog(&cat, &ed_sk, &pqc_sk_a, &pqc_pk_b).unwrap_err();
        assert!(
            matches!(err, OffuttError::Crypto(_)),
            "expected OffuttError::Crypto for mismatched ML-DSA-87 keypair, got {err:?}"
        );
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn catalog_validate_enforces_ttl_cap_and_rejects_duplicate_normalized_versions() {
        let now = Utc::now();
        let sha256_bytes = [0xAAu8; 32];
        let sha512_bytes = [0xBBu8; 64];
        let make_artifact = |filename: &str, is_delta: bool, src: Option<&str>| PayloadArtifact {
            filename: filename.into(),
            size: 1024,
            sha256_b64: BASE64.encode(sha256_bytes),
            sha256_hex: hex::encode(sha256_bytes),
            sha512_b64: BASE64.encode(sha512_bytes),
            sha512_hex: hex::encode(sha512_bytes),
            metadata_size: 16,
            metadata_signature_rsa: BASE64.encode([0x11u8; 512]),
            payload_signature_ed25519: BASE64.encode([0x22u8; 64]),
            payload_signature_ml_dsa_87: BASE64.encode([0x33u8; ml_dsa_87::SIG_LEN]),
            is_delta,
            source_version: src.map(str::to_string),
        };

        let too_long = Catalog::empty(
            DEFAULT_APP_ID.to_string(),
            DEFAULT_BOARD.to_string(),
            "PEM".to_string(),
            now,
            now + Duration::hours(MAX_CATALOG_TTL_HOURS + 1),
        );
        assert!(too_long.validate().is_err(), "TTL exceeding max cap must be rejected");

        let at_cap = Catalog::empty(
            DEFAULT_APP_ID.to_string(),
            DEFAULT_BOARD.to_string(),
            "PEM".to_string(),
            now,
            now + Duration::hours(MAX_CATALOG_TTL_HOURS),
        );
        assert!(at_cap.validate().is_ok());

        let mut dup_rel = at_cap.clone();
        let ch = dup_rel.channels.get_mut("stable").unwrap();
        ch.releases.insert(
            "2026.12.05".into(),
            ReleaseEntry {
                version: "2026.12.05".into(),
                published_at: now,
                rollout_percentage: 100,
                max_days_to_scatter: 1,
                deadline: None,
                full_payload: make_artifact("a.bin", false, None),
                delta_payloads: BTreeMap::new(),
                release_notes_url: None,
            },
        );
        ch.releases.insert(
            "2026.12.05.0".into(),
            ReleaseEntry {
                version: "2026.12.05.0".into(),
                published_at: now,
                rollout_percentage: 100,
                max_days_to_scatter: 1,
                deadline: None,
                full_payload: make_artifact("b.bin", false, None),
                delta_payloads: BTreeMap::new(),
                release_notes_url: None,
            },
        );
        assert!(
            dup_rel.validate().is_err(),
            "duplicate equivalent release keys must be rejected"
        );

        let mut dup_delta = at_cap;
        let mut deltas = BTreeMap::new();
        deltas.insert("2026.12.04".into(), make_artifact("d1.bin", true, Some("2026.12.04")));
        deltas.insert(
            "2026.12.04.0".into(),
            make_artifact("d2.bin", true, Some("2026.12.04.0")),
        );
        dup_delta.channels.get_mut("stable").unwrap().releases.insert(
            "2026.12.05.0".into(),
            ReleaseEntry {
                version: "2026.12.05.0".into(),
                published_at: now,
                rollout_percentage: 100,
                max_days_to_scatter: 1,
                deadline: None,
                full_payload: make_artifact("full.bin", false, None),
                delta_payloads: deltas,
                release_notes_url: None,
            },
        );
        assert!(
            dup_delta.validate().is_err(),
            "duplicate equivalent delta source keys must be rejected"
        );
    }
}
