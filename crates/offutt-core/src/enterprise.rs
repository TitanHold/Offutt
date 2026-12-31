//! Offline hybrid PQC (`Ed25519 + NIST FIPS 204 ML-DSA-87`) enterprise envelopes
//! for TitaniumOS fleet management (`titanium-enroll-v1`, `titanium-policy-v1`,
//! and `titanium-action-v1`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use chrono::{DateTime, Utc};
use ed25519_dalek::{SigningKey, VerifyingKey};
use fips204::ml_dsa_87;
use fips204::traits::SerDes;
use serde::de::{self, DeserializeOwned, MapAccess, SeqAccess, Visitor};
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use subtle::ConstantTimeEq;

use crate::catalog::CANONICAL_CHANNELS;
pub use crate::crypto::p384_pubkey_to_b64;
use crate::crypto::{
    decode_p384_verifying_key_b64, ed25519_key_id, mldsa87_key_id, p384_key_id, sign_ed25519_b64, sign_mldsa87_b64,
    sign_p384_b64, verify_ed25519_b64, verify_mldsa87_b64, verify_mldsa87_keypair, verify_p384_b64, P384SigningKey,
    P384VerifyingKey, SigningProfile,
};
use crate::error::{OffuttError, Result};

pub const ENROLL_SCHEMA: &str = "titanium-enroll-v1";
pub const ENROLL_DOMAIN_PREFIX: &[u8] = b"titanium-enroll-v1:";
pub const ENROLL_MLDSA_CONTEXT: &[u8] = b"titanium-enroll-v1";
/// Maximum allowed TTL for enrollment bundles (90 days).
pub const MAX_ENROLL_TTL_SECS: i64 = 90 * 86_400;

pub const POLICY_SCHEMA: &str = "titanium-policy-v1";
pub const POLICY_DOMAIN_PREFIX: &[u8] = b"titanium-policy-v1:";
pub const POLICY_MLDSA_CONTEXT: &[u8] = b"titanium-policy-v1";
/// Maximum allowed TTL for policy bundles (30 days).
pub const MAX_POLICY_TTL_SECS: i64 = 30 * 86_400;

pub const ACTION_SCHEMA: &str = "titanium-action-v1";
pub const ACTION_DOMAIN_PREFIX: &[u8] = b"titanium-action-v1:";
pub const ACTION_MLDSA_CONTEXT: &[u8] = b"titanium-action-v1";
/// Maximum allowed TTL for bounded lifecycle actions (7 days).
pub const MAX_ACTION_TTL_SECS: i64 = 7 * 86_400;

pub const RECEIPT_SCHEMA: &str = "titanium-receipt-v1";
pub const RECEIPT_DOMAIN_PREFIX: &[u8] = b"titanium-receipt-v1:";

/// Maximum permitted future skew for `issued_at` relative to `now` (5 minutes).
pub const MAX_CLOCK_SKEW_SECS: i64 = 300;
/// Maximum permitted `grace_seconds` for `REBOOT_SCHEDULED` (24 hours).
pub const MAX_REBOOT_GRACE_SECONDS: u32 = 86_400;

const RESERVED_SIG_FIELDS: [&str; 7] = [
    "signing_profile",
    "key_id",
    "p384_key_id",
    "pqc_key_id",
    "signature_ed25519_b64",
    "signature_p384_b64",
    "signature_ml_dsa_87_b64",
];

/// Strict RFC 3339 UTC whole-second timestamp serialization (`YYYY-MM-DDTHH:MM:SSZ`).
///
/// Rejects subsecond precision and non-`Z` offsets on parse so canonical JSON
/// roundtrips losslessly with zero timestamp malleability.
pub mod rfc3339_utc_secs {
    use chrono::{DateTime, SecondsFormat, Utc};
    use serde::{self, Deserialize, Deserializer, Serializer};

    pub fn serialize<S>(dt: &DateTime<Utc>, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let formatted = dt.to_rfc3339_opts(SecondsFormat::Secs, true);
        serializer.serialize_str(&formatted)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> std::result::Result<DateTime<Utc>, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        if !raw.ends_with('Z') {
            return Err(serde::de::Error::custom(
                "timestamp must be canonical RFC 3339 UTC ending in 'Z'",
            ));
        }
        let parsed = DateTime::parse_from_rfc3339(&raw)
            .map_err(|e| serde::de::Error::custom(format!("invalid RFC 3339 timestamp '{raw}': {e}")))?;
        if parsed.timestamp_subsec_nanos() != 0 {
            return Err(serde::de::Error::custom(
                "timestamp must have whole-second precision (no fractional seconds)",
            ));
        }
        let utc = parsed.with_timezone(&Utc);
        let canonical = utc.to_rfc3339_opts(SecondsFormat::Secs, true);
        if raw != canonical {
            return Err(serde::de::Error::custom(format!(
                "timestamp '{raw}' is not in canonical RFC 3339 UTC form '{canonical}'"
            )));
        }
        Ok(utc)
    }
}

/// Control-plane backend mode selected during enterprise enrollment.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BackendMode {
    CloudflareZt,
    SynologyTierA,
    SynologyTierB,
    WindowsAdTierA,
    WindowsAdTierB,
}

/// Directory schema profile for direct pure-Rust LDAPS (`TCP/636`) queries.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LdapsSchema {
    AdMemberof,
    Rfc2307Posix,
}

/// Allowed enterprise session and cryptohome vault modes.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SessionMode {
    Persistent,
    Ephemeral,
    ManagedGuest,
    KioskPwa,
}

/// Privacy-bounded enterprise telemetry tiers.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TelemetryTier {
    None,
    HealthOnly,
    SecurityAudit,
    FullFleet,
}

/// DNS-over-HTTPS mode for managed devices.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DohMode {
    Secure,
    Automatic,
}

/// Managed VPN / Zero Trust tunnel mode.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TunnelMode {
    None,
    Warp,
    Wireguard,
    Ikev2,
}

/// Strict 5-action allowlist for offline-signed lifecycle actions (`ADR-ENT-006`).
///
/// Arbitrary commands or script payloads are rejected at schema parse time.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum LifecycleAction {
    ForceOtaCheck,
    LockSession,
    RevokeAuthLease,
    RebootScheduled,
    RemoteWipe,
}

impl LifecycleAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ForceOtaCheck => "FORCE_OTA_CHECK",
            Self::LockSession => "LOCK_SESSION",
            Self::RevokeAuthLease => "REVOKE_AUTH_LEASE",
            Self::RebootScheduled => "REBOOT_SCHEDULED",
            Self::RemoteWipe => "REMOTE_WIPE",
        }
    }
}

/// Unsigned payload of a `titanium-enroll-v1` enrollment bundle.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EnrollPayload {
    pub schema: String,
    pub org_id: String,
    pub org_display_name: String,
    pub backend_mode: BackendMode,
    #[serde(with = "rfc3339_utc_secs")]
    pub issued_at: DateTime<Utc>,
    #[serde(with = "rfc3339_utc_secs")]
    pub expires_at: DateTime<Utc>,
    pub epoch: u64,
    pub endpoints: EnrollEndpoints,
    pub trust_anchors: EnrollTrustAnchors,
    pub device_pin: DevicePinPolicy,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EnrollEndpoints {
    pub policy_url: String,
    #[serde(default)]
    pub actions_url: Option<String>,
    #[serde(default)]
    pub offutt_mirror_url: Option<String>,
    #[serde(default)]
    pub oidc_issuer: Option<String>,
    #[serde(default)]
    pub oidc_client_id: Option<String>,
    #[serde(default)]
    pub ldaps_urls: Vec<String>,
    #[serde(default)]
    pub ldaps_schema: Option<LdapsSchema>,
    #[serde(default)]
    pub ldaps_base_dn: Option<String>,
    #[serde(default)]
    pub ad_nested_groups: bool,
    #[serde(default)]
    pub syslog_tls_host: Option<String>,
    #[serde(default)]
    pub telemetry_api_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EnrollTrustAnchors {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_ed25519_pubkey_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_p384_pubkey_b64: Option<String>,
    pub org_mldsa87_pubkey_b64: String,
    pub org_tls_ca_pem_sha256: String,
    #[serde(default)]
    pub offutt_ed25519_pubkey_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offutt_p384_pubkey_b64: Option<String>,
    #[serde(default)]
    pub offutt_mldsa87_pubkey_b64: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DevicePinPolicy {
    pub allow_re_enroll_same_org: bool,
    pub require_tpm_ek_attestation: bool,
    pub require_chaps_mtls: bool,
}

/// Unsigned payload of a `titanium-policy-v1` policy bundle.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PolicyPayload {
    pub schema: String,
    pub org_id: String,
    pub scope: String,
    pub policy_epoch: u64,
    #[serde(with = "rfc3339_utc_secs")]
    pub issued_at: DateTime<Utc>,
    #[serde(with = "rfc3339_utc_secs")]
    pub expires_at: DateTime<Utc>,
    pub auth: AuthPolicy,
    pub network_onc: NetworkOncPolicy,
    pub browser_policy: BTreeMap<String, serde_json::Value>,
    #[serde(default)]
    pub usbguard_allowlist_rules: Vec<String>,
    pub offutt: OffuttPolicy,
    pub telemetry: TelemetryPolicy,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct KioskPwaConfig {
    pub kiosk_app_url: String,
    #[serde(default)]
    pub watchdog_timeout_seconds: Option<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AuthPolicy {
    pub session_modes_allowed: Vec<SessionMode>,
    pub offline_lease_ttl_hours: u32,
    pub min_password_length: u8,
    pub allow_pin_unlock: bool,
    pub pin_min_length: u8,
    pub idle_lock_seconds: u32,
    #[serde(default)]
    pub kiosk_pwa: Option<KioskPwaConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Wifi8021xPolicy {
    pub ssid: String,
    pub eap: String,
    pub use_chaps_system_cert: bool,
    pub server_ca_sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TunnelPolicy {
    pub mode: TunnelMode,
    #[serde(default)]
    pub warp_org: Option<String>,
    #[serde(default)]
    pub wireguard_endpoint: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct NetworkOncPolicy {
    #[serde(default)]
    pub org_ca_pem_b64: Option<String>,
    pub doh_mode: DohMode,
    #[serde(default)]
    pub doh_templates: Option<String>,
    #[serde(default)]
    pub wifi_8021x: Option<Wifi8021xPolicy>,
    pub tunnel: TunnelPolicy,
    #[serde(default)]
    pub allowed_enterprise_cidrs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OffuttPolicy {
    #[serde(default)]
    pub mirror_url: Option<String>,
    pub channel: String,
    #[serde(default)]
    pub target_version_prefix: Option<String>,
    #[serde(default)]
    pub min_allowed_version: Option<String>,
    pub scatter_max_days: u32,
    #[serde(default)]
    pub maintenance_window_utc: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TelemetryPolicy {
    pub tier: TelemetryTier,
    pub heartbeat_interval_seconds: u32,
    pub syslog_tls_enabled: bool,
}

/// Strictly bounded parameters for `titanium-action-v1`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(deny_unknown_fields)]
pub struct ActionParams {
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub grace_seconds: Option<u32>,
}

/// Unsigned payload of a `titanium-action-v1` bounded lifecycle action.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ActionPayload {
    pub schema: String,
    pub org_id: String,
    pub action_id: String,
    pub target_device_id: String,
    pub tpm_ek_sha256: String,
    pub action_seq: u64,
    pub action: LifecycleAction,
    #[serde(default)]
    pub params: ActionParams,
    #[serde(with = "rfc3339_utc_secs")]
    pub issued_at: DateTime<Utc>,
    #[serde(with = "rfc3339_utc_secs")]
    pub expires_at: DateTime<Utc>,
}

/// Trait implemented by enterprise envelope payload types to bind domain
/// separation, schema validation, and anti-freeze bounds.
pub trait EnterprisePayload: Serialize + DeserializeOwned {
    const SCHEMA: &'static str;
    const DOMAIN_PREFIX: &'static [u8];
    const MLDSA_CONTEXT: &'static [u8];
    const MAX_TTL_SECS: i64;

    fn schema(&self) -> &str;
    fn org_id(&self) -> &str;
    fn issued_at(&self) -> DateTime<Utc>;
    fn expires_at(&self) -> DateTime<Utc>;
    fn validate_payload(&self) -> Result<()>;
    fn validate_for_profile(&self, _profile: SigningProfile) -> Result<()> {
        Ok(())
    }
}

impl EnterprisePayload for EnrollPayload {
    const SCHEMA: &'static str = ENROLL_SCHEMA;
    const DOMAIN_PREFIX: &'static [u8] = ENROLL_DOMAIN_PREFIX;
    const MLDSA_CONTEXT: &'static [u8] = ENROLL_MLDSA_CONTEXT;
    const MAX_TTL_SECS: i64 = MAX_ENROLL_TTL_SECS;

    fn schema(&self) -> &str {
        &self.schema
    }

    fn org_id(&self) -> &str {
        &self.org_id
    }

    fn issued_at(&self) -> DateTime<Utc> {
        self.issued_at
    }

    fn expires_at(&self) -> DateTime<Utc> {
        self.expires_at
    }

    fn validate_payload(&self) -> Result<()> {
        if self.schema != Self::SCHEMA {
            return Err(OffuttError::InvalidEnvelope(format!(
                "unexpected enrollment schema '{}' (expected '{}')",
                self.schema,
                Self::SCHEMA
            )));
        }
        validate_org_id(&self.org_id)?;
        validate_no_control_chars("org_display_name", &self.org_display_name, 256, true)?;
        if self.epoch == 0 {
            return Err(OffuttError::InvalidEnvelope("enrollment epoch must be >= 1".into()));
        }
        validate_https_url("endpoints.policy_url", &self.endpoints.policy_url)?;
        if let Some(ref url) = self.endpoints.actions_url {
            validate_https_url("endpoints.actions_url", url)?;
        }
        if let Some(ref url) = self.endpoints.offutt_mirror_url {
            validate_https_url("endpoints.offutt_mirror_url", url)?;
        }
        if let Some(ref url) = self.endpoints.oidc_issuer {
            validate_https_url("endpoints.oidc_issuer", url)?;
        }
        if let Some(ref cid) = self.endpoints.oidc_client_id {
            validate_no_control_chars("endpoints.oidc_client_id", cid, 256, true)?;
        }
        for url in &self.endpoints.ldaps_urls {
            validate_ldaps_url("endpoints.ldaps_urls", url)?;
        }
        if let Some(ref dn) = self.endpoints.ldaps_base_dn {
            validate_no_control_chars("endpoints.ldaps_base_dn", dn, 512, true)?;
        }
        if let Some(ref host) = self.endpoints.syslog_tls_host {
            validate_host_port("endpoints.syslog_tls_host", host)?;
        }
        if let Some(ref url) = self.endpoints.telemetry_api_url {
            validate_https_url("endpoints.telemetry_api_url", url)?;
        }
        if let Some(ref pk) = self.trust_anchors.org_ed25519_pubkey_b64 {
            validate_ed25519_pubkey_b64("trust_anchors.org_ed25519_pubkey_b64", pk)?;
        }
        if let Some(ref pk) = self.trust_anchors.org_p384_pubkey_b64 {
            decode_p384_verifying_key_b64(pk)?;
        }
        validate_mldsa87_pubkey_b64(
            "trust_anchors.org_mldsa87_pubkey_b64",
            &self.trust_anchors.org_mldsa87_pubkey_b64,
        )?;
        validate_hex_exact(
            "trust_anchors.org_tls_ca_pem_sha256",
            &self.trust_anchors.org_tls_ca_pem_sha256,
            64,
        )?;
        if (self.trust_anchors.offutt_ed25519_pubkey_b64.is_some()
            || self.trust_anchors.offutt_p384_pubkey_b64.is_some())
            && self.trust_anchors.offutt_mldsa87_pubkey_b64.is_none()
        {
            return Err(OffuttError::InvalidEnvelope(
                "trust_anchors classical Offutt anchor requires trust_anchors.offutt_mldsa87_pubkey_b64".into(),
            ));
        }
        if let Some(ref pk) = self.trust_anchors.offutt_ed25519_pubkey_b64 {
            validate_ed25519_pubkey_b64("trust_anchors.offutt_ed25519_pubkey_b64", pk)?;
        }
        if let Some(ref pk) = self.trust_anchors.offutt_p384_pubkey_b64 {
            decode_p384_verifying_key_b64(pk)?;
        }
        if let Some(ref pk) = self.trust_anchors.offutt_mldsa87_pubkey_b64 {
            validate_mldsa87_pubkey_b64("trust_anchors.offutt_mldsa87_pubkey_b64", pk)?;
        }
        Ok(())
    }

    fn validate_for_profile(&self, profile: SigningProfile) -> Result<()> {
        match profile {
            SigningProfile::HybridEd25519MlDsa87 => {
                if self.trust_anchors.org_ed25519_pubkey_b64.is_none() {
                    return Err(OffuttError::InvalidEnvelope(
                        "trust_anchors.org_ed25519_pubkey_b64 is required for hybrid_ed25519_mldsa87".into(),
                    ));
                }
                if self.trust_anchors.offutt_mldsa87_pubkey_b64.is_some()
                    && self.trust_anchors.offutt_ed25519_pubkey_b64.is_none()
                {
                    return Err(OffuttError::InvalidEnvelope(
                        "trust_anchors.offutt_ed25519_pubkey_b64 and trust_anchors.offutt_mldsa87_pubkey_b64 must either both be present or both be null".into(),
                    ));
                }
            }
            SigningProfile::HybridP384MlDsa87 => {
                if self.trust_anchors.org_p384_pubkey_b64.is_none() {
                    return Err(OffuttError::InvalidEnvelope(
                        "trust_anchors.org_p384_pubkey_b64 is required for hybrid_p384_mldsa87".into(),
                    ));
                }
                if self.trust_anchors.org_ed25519_pubkey_b64.is_some()
                    || self.trust_anchors.offutt_ed25519_pubkey_b64.is_some()
                {
                    return Err(OffuttError::InvalidEnvelope(
                        "forbidden <384-bit Ed25519 trust anchor present in hybrid_p384_mldsa87".into(),
                    ));
                }
                if self.trust_anchors.offutt_mldsa87_pubkey_b64.is_some()
                    && self.trust_anchors.offutt_p384_pubkey_b64.is_none()
                {
                    return Err(OffuttError::InvalidEnvelope(
                        "trust_anchors.offutt_p384_pubkey_b64 is required when offutt_mldsa87_pubkey_b64 is set under hybrid_p384_mldsa87".into(),
                    ));
                }
            }
            SigningProfile::PureMlDsa87 => {
                if self.trust_anchors.org_ed25519_pubkey_b64.is_some()
                    || self.trust_anchors.offutt_ed25519_pubkey_b64.is_some()
                    || self.trust_anchors.org_p384_pubkey_b64.is_some()
                    || self.trust_anchors.offutt_p384_pubkey_b64.is_some()
                {
                    return Err(OffuttError::InvalidEnvelope(
                        "classical trust anchors are forbidden in pure_mldsa87 profile".into(),
                    ));
                }
            }
        }
        Ok(())
    }
}

impl EnterprisePayload for PolicyPayload {
    const SCHEMA: &'static str = POLICY_SCHEMA;
    const DOMAIN_PREFIX: &'static [u8] = POLICY_DOMAIN_PREFIX;
    const MLDSA_CONTEXT: &'static [u8] = POLICY_MLDSA_CONTEXT;
    const MAX_TTL_SECS: i64 = MAX_POLICY_TTL_SECS;

    fn schema(&self) -> &str {
        &self.schema
    }

    fn org_id(&self) -> &str {
        &self.org_id
    }

    fn issued_at(&self) -> DateTime<Utc> {
        self.issued_at
    }

    fn expires_at(&self) -> DateTime<Utc> {
        self.expires_at
    }

    fn validate_payload(&self) -> Result<()> {
        if self.schema != Self::SCHEMA {
            return Err(OffuttError::InvalidEnvelope(format!(
                "unexpected policy schema '{}' (expected '{}')",
                self.schema,
                Self::SCHEMA
            )));
        }
        validate_org_id(&self.org_id)?;
        validate_no_control_chars("scope", &self.scope, 256, true)?;
        if self.policy_epoch == 0 {
            return Err(OffuttError::InvalidEnvelope("policy_epoch must be >= 1".into()));
        }
        if self.auth.session_modes_allowed.is_empty() {
            return Err(OffuttError::InvalidEnvelope(
                "auth.session_modes_allowed cannot be empty".into(),
            ));
        }
        if let Some(ref kiosk) = self.auth.kiosk_pwa {
            validate_https_url("auth.kiosk_pwa.kiosk_app_url", &kiosk.kiosk_app_url)?;
        }
        if let Some(ref ca_b64) = self.network_onc.org_ca_pem_b64 {
            if ca_b64.is_empty() || BASE64.decode(ca_b64).is_err() {
                return Err(OffuttError::InvalidEnvelope(
                    "network_onc.org_ca_pem_b64 must be valid non-empty base64".into(),
                ));
            }
        }
        if let Some(ref doh) = self.network_onc.doh_templates {
            validate_https_url("network_onc.doh_templates", doh)?;
        }
        if let Some(ref wifi) = self.network_onc.wifi_8021x {
            validate_no_control_chars("network_onc.wifi_8021x.ssid", &wifi.ssid, 64, true)?;
            validate_no_control_chars("network_onc.wifi_8021x.eap", &wifi.eap, 32, true)?;
            validate_hex_exact("network_onc.wifi_8021x.server_ca_sha256", &wifi.server_ca_sha256, 64)?;
        }
        if let Some(ref url) = self.offutt.mirror_url {
            validate_https_url("offutt.mirror_url", url)?;
        }
        if !CANONICAL_CHANNELS.contains(&self.offutt.channel.as_str()) {
            return Err(OffuttError::InvalidEnvelope(format!(
                "offutt.channel '{}' is not a canonical channel ({:?})",
                self.offutt.channel, CANONICAL_CHANNELS
            )));
        }
        if let Some(ref min_ver) = self.offutt.min_allowed_version {
            validate_strict_release_version(min_ver)?;
        }
        for rule in &self.usbguard_allowlist_rules {
            validate_no_control_chars("usbguard_allowlist_rules", rule, 512, true)?;
        }
        Ok(())
    }
}

impl EnterprisePayload for ActionPayload {
    const SCHEMA: &'static str = ACTION_SCHEMA;
    const DOMAIN_PREFIX: &'static [u8] = ACTION_DOMAIN_PREFIX;
    const MLDSA_CONTEXT: &'static [u8] = ACTION_MLDSA_CONTEXT;
    const MAX_TTL_SECS: i64 = MAX_ACTION_TTL_SECS;

    fn schema(&self) -> &str {
        &self.schema
    }

    fn org_id(&self) -> &str {
        &self.org_id
    }

    fn issued_at(&self) -> DateTime<Utc> {
        self.issued_at
    }

    fn expires_at(&self) -> DateTime<Utc> {
        self.expires_at
    }

    fn validate_payload(&self) -> Result<()> {
        if self.schema != Self::SCHEMA {
            return Err(OffuttError::InvalidEnvelope(format!(
                "unexpected action schema '{}' (expected '{}')",
                self.schema,
                Self::SCHEMA
            )));
        }
        validate_org_id(&self.org_id)?;
        validate_safe_id("action_id", &self.action_id)?;
        validate_safe_id("target_device_id", &self.target_device_id)?;
        validate_hex_exact("tpm_ek_sha256", &self.tpm_ek_sha256, 64)?;
        if self.action_seq == 0 {
            return Err(OffuttError::InvalidEnvelope("action_seq must be >= 1".into()));
        }
        if let Some(ref reason) = self.params.reason {
            validate_no_control_chars("params.reason", reason, 256, false)?;
        }
        if let Some(grace) = self.params.grace_seconds {
            if grace > MAX_REBOOT_GRACE_SECONDS {
                return Err(OffuttError::InvalidEnvelope(format!(
                    "params.grace_seconds {grace} exceeds maximum {MAX_REBOOT_GRACE_SECONDS}"
                )));
            }
        }
        Ok(())
    }
}

/// Flat signed enterprise envelope supporting all three `SigningProfile` modes:
/// `hybrid_ed25519_mldsa87`, `hybrid_p384_mldsa87`, and `pure_mldsa87`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedEnvelope<T> {
    pub payload: T,
    pub signing_profile: Option<SigningProfile>,
    pub key_id: Option<String>,
    pub p384_key_id: Option<String>,
    pub pqc_key_id: String,
    pub signature_ed25519_b64: Option<String>,
    pub signature_p384_b64: Option<String>,
    pub signature_ml_dsa_87_b64: String,
}

impl<T> SignedEnvelope<T> {
    pub fn effective_profile(&self) -> SigningProfile {
        self.signing_profile.unwrap_or(SigningProfile::HybridEd25519MlDsa87)
    }
}

pub type SignedEnrollEnvelope = SignedEnvelope<EnrollPayload>;
pub type SignedPolicyEnvelope = SignedEnvelope<PolicyPayload>;
pub type SignedActionEnvelope = SignedEnvelope<ActionPayload>;

impl<T: Serialize> Serialize for SignedEnvelope<T> {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let payload_val = serde_json::to_value(&self.payload).map_err(serde::ser::Error::custom)?;
        let payload_obj = payload_val
            .as_object()
            .ok_or_else(|| serde::ser::Error::custom("enterprise envelope payload must be a JSON object"))?;

        for reserved in RESERVED_SIG_FIELDS {
            if payload_obj.contains_key(reserved) {
                return Err(serde::ser::Error::custom(format!(
                    "enterprise payload contains reserved signature field '{reserved}'"
                )));
            }
        }

        let extra_fields = 2
            + usize::from(self.signing_profile.is_some())
            + usize::from(self.key_id.is_some())
            + usize::from(self.p384_key_id.is_some())
            + usize::from(self.signature_ed25519_b64.is_some())
            + usize::from(self.signature_p384_b64.is_some());
        let mut map = serializer.serialize_map(Some(payload_obj.len() + extra_fields))?;
        for (k, v) in payload_obj {
            map.serialize_entry(k, v)?;
        }
        if let Some(profile) = self.signing_profile {
            map.serialize_entry("signing_profile", &profile)?;
        }
        if let Some(ref key_id) = self.key_id {
            map.serialize_entry("key_id", key_id)?;
        }
        if let Some(ref p384_key_id) = self.p384_key_id {
            map.serialize_entry("p384_key_id", p384_key_id)?;
        }
        map.serialize_entry("pqc_key_id", &self.pqc_key_id)?;
        if let Some(ref sig_ed) = self.signature_ed25519_b64 {
            map.serialize_entry("signature_ed25519_b64", sig_ed)?;
        }
        if let Some(ref sig_p384) = self.signature_p384_b64 {
            map.serialize_entry("signature_p384_b64", sig_p384)?;
        }
        map.serialize_entry("signature_ml_dsa_87_b64", &self.signature_ml_dsa_87_b64)?;
        map.end()
    }
}

/// Maximum permitted raw JSON byte length for an enterprise envelope (1 MiB).
pub const MAX_ENVELOPE_JSON_BYTES: usize = 1024 * 1024;
/// Maximum permitted JSON nesting depth when parsing enterprise envelopes.
pub const MAX_JSON_DEPTH: usize = 32;

/// JSON value deserializer that strictly rejects duplicate object keys at any nesting depth
/// and enforces `MAX_JSON_DEPTH`.
struct NoDupJsonValue(serde_json::Value);

fn parse_no_dup_value<'de, D>(deserializer: D, depth: usize) -> std::result::Result<serde_json::Value, D::Error>
where
    D: Deserializer<'de>,
{
    if depth > MAX_JSON_DEPTH {
        return Err(de::Error::custom(format!(
            "JSON nesting depth exceeds maximum {MAX_JSON_DEPTH}"
        )));
    }

    struct DepthVisitor(usize);

    impl<'de> Visitor<'de> for DepthVisitor {
        type Value = serde_json::Value;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("any valid JSON value without duplicate object keys")
        }

        fn visit_bool<E>(self, v: bool) -> std::result::Result<Self::Value, E> {
            Ok(serde_json::Value::Bool(v))
        }
        fn visit_i64<E>(self, v: i64) -> std::result::Result<Self::Value, E> {
            Ok(serde_json::Value::Number(v.into()))
        }
        fn visit_u64<E>(self, v: u64) -> std::result::Result<Self::Value, E> {
            Ok(serde_json::Value::Number(v.into()))
        }
        fn visit_f64<E: de::Error>(self, v: f64) -> std::result::Result<Self::Value, E> {
            serde_json::Number::from_f64(v)
                .map(serde_json::Value::Number)
                .ok_or_else(|| de::Error::custom("non-finite JSON number"))
        }
        fn visit_str<E>(self, v: &str) -> std::result::Result<Self::Value, E> {
            Ok(serde_json::Value::String(v.to_owned()))
        }
        fn visit_string<E>(self, v: String) -> std::result::Result<Self::Value, E> {
            Ok(serde_json::Value::String(v))
        }
        fn visit_none<E>(self) -> std::result::Result<Self::Value, E> {
            Ok(serde_json::Value::Null)
        }
        fn visit_unit<E>(self) -> std::result::Result<Self::Value, E> {
            Ok(serde_json::Value::Null)
        }
        fn visit_seq<A>(self, mut seq: A) -> std::result::Result<Self::Value, A::Error>
        where
            A: SeqAccess<'de>,
        {
            let next_depth = self.0 + 1;
            if next_depth > MAX_JSON_DEPTH {
                return Err(de::Error::custom(format!(
                    "JSON nesting depth exceeds maximum {MAX_JSON_DEPTH}"
                )));
            }
            let mut vec = Vec::new();
            while let Some(elem) = seq.next_element_seed(DepthSeed(next_depth))? {
                vec.push(elem);
            }
            Ok(serde_json::Value::Array(vec))
        }
        fn visit_map<A>(self, mut map: A) -> std::result::Result<Self::Value, A::Error>
        where
            A: MapAccess<'de>,
        {
            let next_depth = self.0 + 1;
            if next_depth > MAX_JSON_DEPTH {
                return Err(de::Error::custom(format!(
                    "JSON nesting depth exceeds maximum {MAX_JSON_DEPTH}"
                )));
            }
            let mut out = serde_json::Map::new();
            while let Some((k, v)) = map.next_entry_seed(std::marker::PhantomData::<String>, DepthSeed(next_depth))? {
                if out.contains_key(&k) {
                    return Err(de::Error::custom(format!("duplicate JSON object key '{k}'")));
                }
                out.insert(k, v);
            }
            Ok(serde_json::Value::Object(out))
        }
    }

    deserializer.deserialize_any(DepthVisitor(depth))
}

struct DepthSeed(usize);

impl<'de> de::DeserializeSeed<'de> for DepthSeed {
    type Value = serde_json::Value;

    fn deserialize<D>(self, deserializer: D) -> std::result::Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        parse_no_dup_value(deserializer, self.0)
    }
}

impl<'de> Deserialize<'de> for NoDupJsonValue {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        parse_no_dup_value(deserializer, 1).map(NoDupJsonValue)
    }
}

impl<'de, T: DeserializeOwned> Deserialize<'de> for SignedEnvelope<T> {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct EnvelopeVisitor<T>(std::marker::PhantomData<T>);

        impl<'de, T: DeserializeOwned> Visitor<'de> for EnvelopeVisitor<T> {
            type Value = SignedEnvelope<T>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a flat signed enterprise envelope JSON object")
            }

            fn visit_map<A>(self, mut map: A) -> std::result::Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut seen = BTreeSet::new();
                let mut signing_profile: Option<SigningProfile> = None;
                let mut key_id: Option<String> = None;
                let mut p384_key_id: Option<String> = None;
                let mut pqc_key_id: Option<String> = None;
                let mut signature_ed25519_b64: Option<String> = None;
                let mut signature_p384_b64: Option<String> = None;
                let mut signature_ml_dsa_87_b64: Option<String> = None;
                let mut payload_map = serde_json::Map::new();

                while let Some(key) = map.next_key::<String>()? {
                    if !seen.insert(key.clone()) {
                        return Err(de::Error::custom(format!("duplicate JSON field '{key}'")));
                    }
                    match key.as_str() {
                        "signing_profile" => {
                            signing_profile = map.next_value::<Option<SigningProfile>>()?;
                        }
                        "key_id" => {
                            key_id = map.next_value::<Option<String>>()?;
                        }
                        "p384_key_id" => {
                            p384_key_id = map.next_value::<Option<String>>()?;
                        }
                        "pqc_key_id" => {
                            pqc_key_id = Some(map.next_value::<String>()?);
                        }
                        "signature_ed25519_b64" => {
                            signature_ed25519_b64 = map.next_value::<Option<String>>()?;
                        }
                        "signature_p384_b64" => {
                            signature_p384_b64 = map.next_value::<Option<String>>()?;
                        }
                        "signature_ml_dsa_87_b64" => {
                            signature_ml_dsa_87_b64 = Some(map.next_value::<String>()?);
                        }
                        _ => {
                            let val = map.next_value::<NoDupJsonValue>()?;
                            payload_map.insert(key, val.0);
                        }
                    }
                }

                let pqc_key_id = pqc_key_id.ok_or_else(|| de::Error::missing_field("pqc_key_id"))?;
                let signature_ml_dsa_87_b64 =
                    signature_ml_dsa_87_b64.ok_or_else(|| de::Error::missing_field("signature_ml_dsa_87_b64"))?;

                let payload: T =
                    serde_json::from_value(serde_json::Value::Object(payload_map)).map_err(de::Error::custom)?;

                Ok(SignedEnvelope {
                    payload,
                    signing_profile,
                    key_id,
                    p384_key_id,
                    pqc_key_id,
                    signature_ed25519_b64,
                    signature_p384_b64,
                    signature_ml_dsa_87_b64,
                })
            }
        }

        deserializer.deserialize_map(EnvelopeVisitor(std::marker::PhantomData))
    }
}

/// Union over all three supported signed enterprise envelope types.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnySignedEnvelope {
    Enroll(SignedEnrollEnvelope),
    Policy(SignedPolicyEnvelope),
    Action(SignedActionEnvelope),
}

impl AnySignedEnvelope {
    pub fn schema(&self) -> &'static str {
        match self {
            Self::Enroll(_) => ENROLL_SCHEMA,
            Self::Policy(_) => POLICY_SCHEMA,
            Self::Action(_) => ACTION_SCHEMA,
        }
    }

    pub fn org_id(&self) -> &str {
        match self {
            Self::Enroll(e) => &e.payload.org_id,
            Self::Policy(p) => &p.payload.org_id,
            Self::Action(a) => &a.payload.org_id,
        }
    }

    pub fn signing_profile(&self) -> SigningProfile {
        match self {
            Self::Enroll(e) => e.effective_profile(),
            Self::Policy(p) => p.effective_profile(),
            Self::Action(a) => a.effective_profile(),
        }
    }

    pub fn key_id(&self) -> Option<&str> {
        match self {
            Self::Enroll(e) => e.key_id.as_deref(),
            Self::Policy(p) => p.key_id.as_deref(),
            Self::Action(a) => a.key_id.as_deref(),
        }
    }

    pub fn p384_key_id(&self) -> Option<&str> {
        match self {
            Self::Enroll(e) => e.p384_key_id.as_deref(),
            Self::Policy(p) => p.p384_key_id.as_deref(),
            Self::Action(a) => a.p384_key_id.as_deref(),
        }
    }

    pub fn pqc_key_id(&self) -> &str {
        match self {
            Self::Enroll(e) => &e.pqc_key_id,
            Self::Policy(p) => &p.pqc_key_id,
            Self::Action(a) => &a.pqc_key_id,
        }
    }

    pub fn issued_at(&self) -> DateTime<Utc> {
        match self {
            Self::Enroll(e) => e.payload.issued_at,
            Self::Policy(p) => p.payload.issued_at,
            Self::Action(a) => a.payload.issued_at,
        }
    }

    pub fn expires_at(&self) -> DateTime<Utc> {
        match self {
            Self::Enroll(e) => e.payload.expires_at,
            Self::Policy(p) => p.payload.expires_at,
            Self::Action(a) => a.payload.expires_at,
        }
    }
}

/// Options controlling anti-freeze, anti-rollback, and target-binding checks
/// during enterprise envelope verification.
#[derive(Debug, Clone)]
pub struct VerifyOptions {
    pub now: DateTime<Utc>,
    pub allow_expired: bool,
    pub expected_org_id: Option<String>,
    /// Minimum accepted `epoch` (enrollment) or `policy_epoch` (policy).
    /// Candidates strictly less than `min_epoch` are rejected.
    pub min_epoch: Option<u64>,
    /// Last executed `action_seq` (actions). Candidates `<= last_action_seq`
    /// are rejected as replays.
    pub last_action_seq: Option<u64>,
    /// Expected `target_device_id` (actions).
    pub expected_device_id: Option<String>,
    /// Expected lowercase 64-hex `tpm_ek_sha256` (actions).
    pub expected_tpm_ek_sha256: Option<String>,
}

impl VerifyOptions {
    pub fn at(now: DateTime<Utc>) -> Self {
        Self {
            now,
            allow_expired: false,
            expected_org_id: None,
            min_epoch: None,
            last_action_seq: None,
            expected_device_id: None,
            expected_tpm_ek_sha256: None,
        }
    }
}

/// Serializes any enterprise payload into deterministic compact canonical JSON
/// bytes with object keys recursively sorted in UTF-8 byte order.
///
/// Rejects non-integer floating-point numbers to eliminate float-formatting
/// ambiguity across implementations.
pub fn canonical_json_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let val = serde_json::to_value(value)?;
    let mut out = Vec::with_capacity(512);
    write_canonical_value(&mut out, &val)?;
    Ok(out)
}

fn write_canonical_value(out: &mut Vec<u8>, value: &serde_json::Value) -> Result<()> {
    match value {
        serde_json::Value::Null => out.extend_from_slice(b"null"),
        serde_json::Value::Bool(true) => out.extend_from_slice(b"true"),
        serde_json::Value::Bool(false) => out.extend_from_slice(b"false"),
        serde_json::Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                out.extend_from_slice(u.to_string().as_bytes());
            } else if let Some(i) = n.as_i64() {
                out.extend_from_slice(i.to_string().as_bytes());
            } else {
                return Err(OffuttError::InvalidEnvelope(
                    "floating-point numbers are not permitted in canonical enterprise envelopes".into(),
                ));
            }
        }
        serde_json::Value::String(s) => {
            serde_json::to_writer(&mut *out, s)?;
        }
        serde_json::Value::Array(items) => {
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_canonical_value(out, item)?;
            }
            out.push(b']');
        }
        serde_json::Value::Object(map) => {
            let mut entries: Vec<(&String, &serde_json::Value)> = map.iter().collect();
            entries.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
            out.push(b'{');
            for (idx, (k, v)) in entries.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                serde_json::to_writer(&mut *out, k)?;
                out.push(b':');
                write_canonical_value(out, v)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

/// Computes the exact domain-separated signing message:
/// `T::DOMAIN_PREFIX || canonical_json_bytes(payload)`.
pub fn envelope_signing_message<T: EnterprisePayload>(payload: &T) -> Result<Vec<u8>> {
    let canonical = canonical_json_bytes(payload)?;
    let mut msg = Vec::with_capacity(T::DOMAIN_PREFIX.len() + canonical.len());
    msg.extend_from_slice(T::DOMAIN_PREFIX);
    msg.extend_from_slice(&canonical);
    Ok(msg)
}

/// Signing key bundle selecting one of the three `SigningProfile` modes.
pub enum EnterpriseSigningKeys<'a> {
    HybridEd25519MlDsa87 {
        ed25519: &'a SigningKey,
        mldsa87_priv: &'a ml_dsa_87::PrivateKey,
        mldsa87_pub: &'a ml_dsa_87::PublicKey,
    },
    HybridP384MlDsa87 {
        p384: &'a P384SigningKey,
        mldsa87_priv: &'a ml_dsa_87::PrivateKey,
        mldsa87_pub: &'a ml_dsa_87::PublicKey,
    },
    PureMlDsa87 {
        mldsa87_priv: &'a ml_dsa_87::PrivateKey,
        mldsa87_pub: &'a ml_dsa_87::PublicKey,
    },
}

impl<'a> EnterpriseSigningKeys<'a> {
    pub fn profile(&self) -> SigningProfile {
        match self {
            Self::HybridEd25519MlDsa87 { .. } => SigningProfile::HybridEd25519MlDsa87,
            Self::HybridP384MlDsa87 { .. } => SigningProfile::HybridP384MlDsa87,
            Self::PureMlDsa87 { .. } => SigningProfile::PureMlDsa87,
        }
    }
}

/// Verifying key bundle and profile policy for enterprise envelopes.
#[derive(Clone)]
pub struct EnterpriseVerifyingKeys {
    pub ed25519: Option<VerifyingKey>,
    pub p384: Option<P384VerifyingKey>,
    pub mldsa87: ml_dsa_87::PublicKey,
    pub allowed_profiles: Option<Vec<SigningProfile>>,
}

impl EnterpriseVerifyingKeys {
    pub fn hybrid_ed25519(ed25519: VerifyingKey, mldsa87: ml_dsa_87::PublicKey) -> Self {
        Self {
            ed25519: Some(ed25519),
            p384: None,
            mldsa87,
            allowed_profiles: Some(vec![SigningProfile::HybridEd25519MlDsa87]),
        }
    }

    pub fn hybrid_p384(p384: P384VerifyingKey, mldsa87: ml_dsa_87::PublicKey) -> Self {
        Self {
            ed25519: None,
            p384: Some(p384),
            mldsa87,
            allowed_profiles: Some(vec![SigningProfile::HybridP384MlDsa87]),
        }
    }

    pub fn pure_mldsa87(mldsa87: ml_dsa_87::PublicKey) -> Self {
        Self {
            ed25519: None,
            p384: None,
            mldsa87,
            allowed_profiles: Some(vec![SigningProfile::PureMlDsa87]),
        }
    }
}

/// Signs an enterprise payload under the selected `SigningProfile`.
pub fn sign_envelope_with_profile<T: EnterprisePayload>(
    payload: &T,
    keys: EnterpriseSigningKeys<'_>,
) -> Result<SignedEnvelope<T>> {
    let profile = keys.profile();
    let (mldsa_signing_key, mldsa_verifying_key) = match keys {
        EnterpriseSigningKeys::HybridEd25519MlDsa87 {
            mldsa87_priv,
            mldsa87_pub,
            ..
        }
        | EnterpriseSigningKeys::HybridP384MlDsa87 {
            mldsa87_priv,
            mldsa87_pub,
            ..
        }
        | EnterpriseSigningKeys::PureMlDsa87 {
            mldsa87_priv,
            mldsa87_pub,
        } => (mldsa87_priv, mldsa87_pub),
    };
    verify_mldsa87_keypair(mldsa_signing_key, mldsa_verifying_key)?;
    // Canonicalize through serde first so whole-second RFC 3339 timestamp
    // truncation is applied before TTL and payload invariant checks.
    let normalized: T = serde_json::from_value(serde_json::to_value(payload)?)?;
    normalized.validate_payload()?;
    normalized.validate_for_profile(profile)?;
    validate_time_bounds(
        normalized.issued_at(),
        normalized.expires_at(),
        T::MAX_TTL_SECS,
        None,
        false,
    )?;

    let signing_msg = envelope_signing_message(&normalized)?;
    let pqc_key_id = mldsa87_key_id(mldsa_verifying_key);
    let signature_ml_dsa_87_b64 = sign_mldsa87_b64(mldsa_signing_key, &signing_msg, T::MLDSA_CONTEXT)?;

    match keys {
        EnterpriseSigningKeys::HybridEd25519MlDsa87 { ed25519, .. } => Ok(SignedEnvelope {
            payload: normalized,
            signing_profile: None,
            key_id: Some(ed25519_key_id(&ed25519.verifying_key())),
            p384_key_id: None,
            pqc_key_id,
            signature_ed25519_b64: Some(sign_ed25519_b64(ed25519, &signing_msg)),
            signature_p384_b64: None,
            signature_ml_dsa_87_b64,
        }),
        EnterpriseSigningKeys::HybridP384MlDsa87 { p384, .. } => Ok(SignedEnvelope {
            payload: normalized,
            signing_profile: Some(SigningProfile::HybridP384MlDsa87),
            key_id: None,
            p384_key_id: Some(p384_key_id(p384.verifying_key())),
            pqc_key_id,
            signature_ed25519_b64: None,
            signature_p384_b64: Some(sign_p384_b64(p384, &signing_msg)),
            signature_ml_dsa_87_b64,
        }),
        EnterpriseSigningKeys::PureMlDsa87 { .. } => Ok(SignedEnvelope {
            payload: normalized,
            signing_profile: Some(SigningProfile::PureMlDsa87),
            key_id: None,
            p384_key_id: None,
            pqc_key_id,
            signature_ed25519_b64: None,
            signature_p384_b64: None,
            signature_ml_dsa_87_b64,
        }),
    }
}

/// Signs an enterprise payload with both Ed25519 and FIPS 204 ML-DSA-87 under
/// the payload's domain separation prefix and ML-DSA-87 context.
pub fn sign_envelope<T: EnterprisePayload>(
    payload: &T,
    ed_signing_key: &SigningKey,
    mldsa_signing_key: &ml_dsa_87::PrivateKey,
    mldsa_verifying_key: &ml_dsa_87::PublicKey,
) -> Result<SignedEnvelope<T>> {
    sign_envelope_with_profile(
        payload,
        EnterpriseSigningKeys::HybridEd25519MlDsa87 {
            ed25519: ed_signing_key,
            mldsa87_priv: mldsa_signing_key,
            mldsa87_pub: mldsa_verifying_key,
        },
    )
}

/// Verifies profile policy, key IDs, required signature(s), schema invariants,
/// and anti-freeze timestamp bounds on a signed enterprise envelope.
pub fn verify_envelope_with_keys<'a, T: EnterprisePayload>(
    envelope: &'a SignedEnvelope<T>,
    keys: &EnterpriseVerifyingKeys,
    opts: &VerifyOptions,
) -> Result<&'a T> {
    let profile = envelope.effective_profile();
    if let Some(ref allowed) = keys.allowed_profiles {
        if !allowed.contains(&profile) {
            return Err(OffuttError::InvalidSignature(format!(
                "envelope signing profile '{profile}' is not permitted by verifier policy"
            )));
        }
    }

    validate_hex_exact("pqc_key_id", &envelope.pqc_key_id, 16)?;
    let expected_pqc_key_id = mldsa87_key_id(&keys.mldsa87);
    let pqc_key_matches: bool = envelope
        .pqc_key_id
        .as_bytes()
        .ct_eq(expected_pqc_key_id.as_bytes())
        .into();
    if !pqc_key_matches {
        return Err(OffuttError::InvalidSignature(format!(
            "envelope pqc_key_id '{}' does not match ML-DSA-87 verifying key '{}'",
            envelope.pqc_key_id, expected_pqc_key_id
        )));
    }
    if envelope.signature_ml_dsa_87_b64.is_empty()
        || envelope.signature_ml_dsa_87_b64.trim() != envelope.signature_ml_dsa_87_b64
    {
        return Err(OffuttError::InvalidSignature(
            "missing or non-canonical ML-DSA-87 signature".into(),
        ));
    }

    envelope.payload.validate_payload()?;
    envelope.payload.validate_for_profile(profile)?;
    let signing_msg = envelope_signing_message(&envelope.payload)?;

    match profile {
        SigningProfile::HybridEd25519MlDsa87 => {
            if envelope.p384_key_id.is_some() || envelope.signature_p384_b64.is_some() {
                return Err(OffuttError::InvalidSignature(
                    "unexpected P-384 field(s) on hybrid_ed25519_mldsa87 envelope".into(),
                ));
            }
            let ed_vk = keys.ed25519.as_ref().ok_or_else(|| {
                OffuttError::InvalidSignature("no Ed25519 verifying key configured for hybrid_ed25519_mldsa87".into())
            })?;
            let key_id = envelope
                .key_id
                .as_deref()
                .ok_or_else(|| OffuttError::InvalidSignature("missing key_id on Ed25519 envelope".into()))?;
            let sig_ed = envelope.signature_ed25519_b64.as_deref().ok_or_else(|| {
                OffuttError::InvalidSignature("missing signature_ed25519_b64 on Ed25519 envelope".into())
            })?;
            validate_hex_exact("key_id", key_id, 16)?;
            let expected_key_id = ed25519_key_id(ed_vk);
            let key_matches: bool = key_id.as_bytes().ct_eq(expected_key_id.as_bytes()).into();
            if !key_matches {
                return Err(OffuttError::InvalidSignature(format!(
                    "envelope key_id '{}' does not match Ed25519 verifying key '{}'",
                    key_id, expected_key_id
                )));
            }
            if sig_ed.is_empty() || sig_ed.trim() != sig_ed {
                return Err(OffuttError::InvalidSignature(
                    "missing or non-canonical Ed25519 signature".into(),
                ));
            }
            verify_ed25519_b64(ed_vk, &signing_msg, sig_ed)?;
        }
        SigningProfile::HybridP384MlDsa87 => {
            if envelope.key_id.is_some() || envelope.signature_ed25519_b64.is_some() {
                return Err(OffuttError::InvalidSignature(
                    "forbidden <384-bit Ed25519 field(s) present on hybrid_p384_mldsa87 envelope".into(),
                ));
            }
            let p384_vk = keys.p384.as_ref().ok_or_else(|| {
                OffuttError::InvalidSignature("no P-384 verifying key configured for hybrid_p384_mldsa87".into())
            })?;
            let p384_kid = envelope
                .p384_key_id
                .as_deref()
                .ok_or_else(|| OffuttError::InvalidSignature("missing p384_key_id on P-384 envelope".into()))?;
            let sig_p384 = envelope
                .signature_p384_b64
                .as_deref()
                .ok_or_else(|| OffuttError::InvalidSignature("missing signature_p384_b64 on P-384 envelope".into()))?;
            validate_hex_exact("p384_key_id", p384_kid, 16)?;
            let expected_p384_kid = p384_key_id(p384_vk);
            let key_matches: bool = p384_kid.as_bytes().ct_eq(expected_p384_kid.as_bytes()).into();
            if !key_matches {
                return Err(OffuttError::InvalidSignature(format!(
                    "envelope p384_key_id '{}' does not match P-384 verifying key '{}'",
                    p384_kid, expected_p384_kid
                )));
            }
            if sig_p384.is_empty() || sig_p384.trim() != sig_p384 {
                return Err(OffuttError::InvalidSignature(
                    "missing or non-canonical P-384 signature".into(),
                ));
            }
            verify_p384_b64(p384_vk, &signing_msg, sig_p384)?;
        }
        SigningProfile::PureMlDsa87 => {
            if envelope.key_id.is_some()
                || envelope.signature_ed25519_b64.is_some()
                || envelope.p384_key_id.is_some()
                || envelope.signature_p384_b64.is_some()
            {
                return Err(OffuttError::InvalidSignature(
                    "classical signature field(s) forbidden on pure_mldsa87 envelope".into(),
                ));
            }
        }
    }

    verify_mldsa87_b64(
        &keys.mldsa87,
        &signing_msg,
        T::MLDSA_CONTEXT,
        &envelope.signature_ml_dsa_87_b64,
    )?;

    validate_time_bounds(
        envelope.payload.issued_at(),
        envelope.payload.expires_at(),
        T::MAX_TTL_SECS,
        Some(opts.now),
        opts.allow_expired,
    )?;

    if let Some(ref expected_org) = opts.expected_org_id {
        if envelope.payload.org_id() != expected_org {
            return Err(OffuttError::InvalidEnvelope(format!(
                "envelope org_id '{}' does not match expected '{expected_org}'",
                envelope.payload.org_id()
            )));
        }
    }

    Ok(&envelope.payload)
}

/// Verifies key IDs, BOTH Ed25519 and FIPS 204 ML-DSA-87 signatures, schema
/// invariants, and anti-freeze timestamp bounds on a signed enterprise envelope.
pub fn verify_envelope<'a, T: EnterprisePayload>(
    envelope: &'a SignedEnvelope<T>,
    ed_verifying_key: &VerifyingKey,
    mldsa_verifying_key: &ml_dsa_87::PublicKey,
    opts: &VerifyOptions,
) -> Result<&'a T> {
    let keys = EnterpriseVerifyingKeys::hybrid_ed25519(*ed_verifying_key, mldsa_verifying_key.clone());
    verify_envelope_with_keys(envelope, &keys, opts)
}

pub fn verify_enroll_envelope_with_keys<'a>(
    envelope: &'a SignedEnrollEnvelope,
    keys: &EnterpriseVerifyingKeys,
    opts: &VerifyOptions,
) -> Result<&'a EnrollPayload> {
    let payload = verify_envelope_with_keys(envelope, keys, opts)?;
    if let Some(min_epoch) = opts.min_epoch {
        if payload.epoch < min_epoch {
            return Err(OffuttError::EnvelopeEpochRegression {
                current: min_epoch,
                candidate: payload.epoch,
            });
        }
    }
    Ok(payload)
}

/// Verifies a `titanium-enroll-v1` envelope including optional monotonic `epoch` check.
pub fn verify_enroll_envelope<'a>(
    envelope: &'a SignedEnrollEnvelope,
    ed_verifying_key: &VerifyingKey,
    mldsa_verifying_key: &ml_dsa_87::PublicKey,
    opts: &VerifyOptions,
) -> Result<&'a EnrollPayload> {
    let keys = EnterpriseVerifyingKeys::hybrid_ed25519(*ed_verifying_key, mldsa_verifying_key.clone());
    verify_enroll_envelope_with_keys(envelope, &keys, opts)
}

pub fn verify_policy_envelope_with_keys<'a>(
    envelope: &'a SignedPolicyEnvelope,
    keys: &EnterpriseVerifyingKeys,
    opts: &VerifyOptions,
) -> Result<&'a PolicyPayload> {
    let payload = verify_envelope_with_keys(envelope, keys, opts)?;
    if let Some(min_epoch) = opts.min_epoch {
        if payload.policy_epoch < min_epoch {
            return Err(OffuttError::EnvelopeEpochRegression {
                current: min_epoch,
                candidate: payload.policy_epoch,
            });
        }
    }
    Ok(payload)
}

/// Verifies a `titanium-policy-v1` envelope including optional monotonic `policy_epoch` check.
pub fn verify_policy_envelope<'a>(
    envelope: &'a SignedPolicyEnvelope,
    ed_verifying_key: &VerifyingKey,
    mldsa_verifying_key: &ml_dsa_87::PublicKey,
    opts: &VerifyOptions,
) -> Result<&'a PolicyPayload> {
    let keys = EnterpriseVerifyingKeys::hybrid_ed25519(*ed_verifying_key, mldsa_verifying_key.clone());
    verify_policy_envelope_with_keys(envelope, &keys, opts)
}

pub fn verify_action_envelope_with_keys<'a>(
    envelope: &'a SignedActionEnvelope,
    keys: &EnterpriseVerifyingKeys,
    opts: &VerifyOptions,
) -> Result<&'a ActionPayload> {
    let payload = verify_envelope_with_keys(envelope, keys, opts)?;
    if let Some(last_seq) = opts.last_action_seq {
        if payload.action_seq <= last_seq {
            return Err(OffuttError::ActionReplay {
                last_seq,
                candidate_seq: payload.action_seq,
            });
        }
    }
    if let Some(ref expected_dev) = opts.expected_device_id {
        if payload.target_device_id != *expected_dev {
            return Err(OffuttError::InvalidEnvelope(format!(
                "action target_device_id '{}' does not match expected '{expected_dev}'",
                payload.target_device_id
            )));
        }
    }
    if let Some(ref expected_ek) = opts.expected_tpm_ek_sha256 {
        let matches: bool = payload.tpm_ek_sha256.as_bytes().ct_eq(expected_ek.as_bytes()).into();
        if !matches {
            return Err(OffuttError::InvalidEnvelope(
                "action tpm_ek_sha256 does not match target device EK".into(),
            ));
        }
    }
    Ok(payload)
}

/// Verifies a `titanium-action-v1` envelope including strictly monotonic
/// `action_seq > last_action_seq`, `target_device_id`, and `tpm_ek_sha256` checks.
pub fn verify_action_envelope<'a>(
    envelope: &'a SignedActionEnvelope,
    ed_verifying_key: &VerifyingKey,
    mldsa_verifying_key: &ml_dsa_87::PublicKey,
    opts: &VerifyOptions,
) -> Result<&'a ActionPayload> {
    let keys = EnterpriseVerifyingKeys::hybrid_ed25519(*ed_verifying_key, mldsa_verifying_key.clone());
    verify_action_envelope_with_keys(envelope, &keys, opts)
}

/// Status reported in a device-signed `titanium-receipt-v1` completion receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionStatus {
    Executed,
    Deferred,
    Failed,
}

/// Canonical receipt payload signed by the device Ed25519 key for `/v1/actions/{id}/ack`.
///
/// Matches `TitaniumOS/crates/titanium-entd/src/actions.rs::ActionReceipt` byte-for-byte.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionReceipt {
    pub schema: String,
    pub org_id: String,
    pub device_id: String,
    pub action_id: String,
    pub action_seq: u64,
    pub action: LifecycleAction,
    pub status: ActionStatus,
    #[serde(with = "rfc3339_utc_secs")]
    pub completed_at: DateTime<Utc>,
}

/// Wire envelope emitted by `titanium-entd` to `/v1/actions/{action_id}/ack`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedActionReceiptWire {
    pub receipt: ActionReceipt,
    pub ack_path: String,
    pub device_key_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_signature_ed25519_b64: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_signature_p384_b64: Option<String>,
    #[serde(default)]
    pub syslog_event: Option<String>,
}

/// Device public key accepted when verifying a `titanium-receipt-v1` completion receipt.
#[derive(Debug, Clone)]
pub enum DeviceVerifyingKey {
    Ed25519(VerifyingKey),
    P384(P384VerifyingKey),
}

/// Optional binding expectations when verifying a device-signed completion receipt.
#[derive(Debug, Clone, Default)]
pub struct ReceiptVerifyOptions {
    pub expected_org_id: Option<String>,
    pub expected_device_id: Option<String>,
    pub expected_action_id: Option<String>,
    pub expected_action_seq: Option<u64>,
}

/// Computes `RECEIPT_DOMAIN_PREFIX || canonical_json_bytes(receipt)`.
pub fn receipt_signing_message(receipt: &ActionReceipt) -> Result<Vec<u8>> {
    let canon = canonical_json_bytes(receipt)?;
    let mut msg = Vec::with_capacity(RECEIPT_DOMAIN_PREFIX.len() + canon.len());
    msg.extend_from_slice(RECEIPT_DOMAIN_PREFIX);
    msg.extend_from_slice(&canon);
    Ok(msg)
}

fn validate_receipt_fields(receipt: &ActionReceipt) -> Result<()> {
    if receipt.schema != RECEIPT_SCHEMA {
        return Err(OffuttError::InvalidEnvelope(format!(
            "unexpected receipt schema '{}' (expected '{RECEIPT_SCHEMA}')",
            receipt.schema
        )));
    }
    validate_org_id(&receipt.org_id)?;
    validate_safe_id("device_id", &receipt.device_id)?;
    validate_safe_id("action_id", &receipt.action_id)?;
    if receipt.action_seq == 0 {
        return Err(OffuttError::InvalidEnvelope("receipt action_seq must be >= 1".into()));
    }
    Ok(())
}

/// Signs an `ActionReceipt` with the device Ed25519 key (matching `titanium-entd`).
pub fn sign_action_receipt(
    receipt: &ActionReceipt,
    device_signing_key: &SigningKey,
) -> Result<SignedActionReceiptWire> {
    validate_receipt_fields(receipt)?;
    let msg = receipt_signing_message(receipt)?;
    let device_key_id = ed25519_key_id(&device_signing_key.verifying_key());
    let device_signature_ed25519_b64 = sign_ed25519_b64(device_signing_key, &msg);
    Ok(SignedActionReceiptWire {
        ack_path: format!("/v1/actions/{}/ack", receipt.action_id),
        receipt: receipt.clone(),
        device_key_id,
        device_signature_ed25519_b64: Some(device_signature_ed25519_b64),
        device_signature_p384_b64: None,
        syslog_event: None,
    })
}

/// Signs an `ActionReceipt` with a device ECDSA P-384 key (matching `titanium-entd`).
pub fn sign_action_receipt_p384(
    receipt: &ActionReceipt,
    device_signing_key: &P384SigningKey,
) -> Result<SignedActionReceiptWire> {
    validate_receipt_fields(receipt)?;
    let msg = receipt_signing_message(receipt)?;
    let device_key_id = p384_key_id(device_signing_key.verifying_key());
    let device_signature_p384_b64 = sign_p384_b64(device_signing_key, &msg);
    Ok(SignedActionReceiptWire {
        ack_path: format!("/v1/actions/{}/ack", receipt.action_id),
        receipt: receipt.clone(),
        device_key_id,
        device_signature_ed25519_b64: None,
        device_signature_p384_b64: Some(device_signature_p384_b64),
        syslog_event: None,
    })
}

/// Verifies a device-signed `titanium-receipt-v1` envelope against either Ed25519 or P-384.
pub fn verify_action_receipt_with_key<'a>(
    wire: &'a SignedActionReceiptWire,
    device_verifying_key: &DeviceVerifyingKey,
    opts: &ReceiptVerifyOptions,
) -> Result<&'a ActionReceipt> {
    validate_receipt_fields(&wire.receipt)?;
    let expected_ack_path = format!("/v1/actions/{}/ack", wire.receipt.action_id);
    if wire.ack_path != expected_ack_path {
        return Err(OffuttError::InvalidEnvelope(format!(
            "receipt ack_path '{}' does not match '{expected_ack_path}'",
            wire.ack_path
        )));
    }
    let msg = receipt_signing_message(&wire.receipt)?;
    match device_verifying_key {
        DeviceVerifyingKey::Ed25519(ed_vk) => {
            if wire.device_signature_p384_b64.is_some() {
                return Err(OffuttError::InvalidSignature(
                    "unexpected P-384 signature on Ed25519 receipt".into(),
                ));
            }
            let expected_key_id = ed25519_key_id(ed_vk);
            let key_match: bool = wire.device_key_id.as_bytes().ct_eq(expected_key_id.as_bytes()).into();
            if !key_match {
                return Err(OffuttError::InvalidSignature(format!(
                    "receipt device_key_id '{}' does not match '{expected_key_id}'",
                    wire.device_key_id
                )));
            }
            let sig_b64 = wire
                .device_signature_ed25519_b64
                .as_deref()
                .ok_or_else(|| OffuttError::InvalidSignature("missing device Ed25519 signature".into()))?;
            if sig_b64.is_empty() || sig_b64.trim() != sig_b64 {
                return Err(OffuttError::InvalidSignature(
                    "missing or non-canonical device Ed25519 signature".into(),
                ));
            }
            verify_ed25519_b64(ed_vk, &msg, sig_b64)?;
        }
        DeviceVerifyingKey::P384(p384_vk) => {
            if wire.device_signature_ed25519_b64.is_some() {
                return Err(OffuttError::InvalidSignature(
                    "forbidden <384-bit Ed25519 signature on P-384 receipt".into(),
                ));
            }
            let expected_key_id = p384_key_id(p384_vk);
            let key_match: bool = wire.device_key_id.as_bytes().ct_eq(expected_key_id.as_bytes()).into();
            if !key_match {
                return Err(OffuttError::InvalidSignature(format!(
                    "receipt device_key_id '{}' does not match '{expected_key_id}'",
                    wire.device_key_id
                )));
            }
            let sig_b64 = wire
                .device_signature_p384_b64
                .as_deref()
                .ok_or_else(|| OffuttError::InvalidSignature("missing device P-384 signature".into()))?;
            if sig_b64.is_empty() || sig_b64.trim() != sig_b64 {
                return Err(OffuttError::InvalidSignature(
                    "missing or non-canonical device P-384 signature".into(),
                ));
            }
            verify_p384_b64(p384_vk, &msg, sig_b64)?;
        }
    }

    if let Some(ref exp_org) = opts.expected_org_id {
        if wire.receipt.org_id != *exp_org {
            return Err(OffuttError::InvalidEnvelope(format!(
                "receipt org_id '{}' does not match '{exp_org}'",
                wire.receipt.org_id
            )));
        }
    }
    if let Some(ref exp_dev) = opts.expected_device_id {
        if wire.receipt.device_id != *exp_dev {
            return Err(OffuttError::InvalidEnvelope(format!(
                "receipt device_id '{}' does not match '{exp_dev}'",
                wire.receipt.device_id
            )));
        }
    }
    if let Some(ref exp_act) = opts.expected_action_id {
        if wire.receipt.action_id != *exp_act {
            return Err(OffuttError::InvalidEnvelope(format!(
                "receipt action_id '{}' does not match '{exp_act}'",
                wire.receipt.action_id
            )));
        }
    }
    if let Some(exp_seq) = opts.expected_action_seq {
        if wire.receipt.action_seq != exp_seq {
            return Err(OffuttError::InvalidEnvelope(format!(
                "receipt action_seq {} does not match {exp_seq}",
                wire.receipt.action_seq
            )));
        }
    }
    Ok(&wire.receipt)
}

/// Verifies a device-signed `titanium-receipt-v1` envelope with an Ed25519 key.
pub fn verify_action_receipt<'a>(
    wire: &'a SignedActionReceiptWire,
    device_verifying_key: &VerifyingKey,
    opts: &ReceiptVerifyOptions,
) -> Result<&'a ActionReceipt> {
    verify_action_receipt_with_key(wire, &DeviceVerifyingKey::Ed25519(*device_verifying_key), opts)
}

/// Verifies a device-signed `titanium-receipt-v1` envelope with a P-384 key.
pub fn verify_action_receipt_p384<'a>(
    wire: &'a SignedActionReceiptWire,
    device_verifying_key: &P384VerifyingKey,
    opts: &ReceiptVerifyOptions,
) -> Result<&'a ActionReceipt> {
    verify_action_receipt_with_key(wire, &DeviceVerifyingKey::P384(*device_verifying_key), opts)
}

/// Decodes a raw 32-byte Ed25519 verifying key from standard Base64.
pub fn decode_ed25519_verifying_key_b64(b64: &str) -> Result<VerifyingKey> {
    let raw = BASE64
        .decode(b64.trim())
        .map_err(|e| OffuttError::InvalidEnvelope(format!("invalid Ed25519 pubkey b64: {e}")))?;
    let arr: [u8; 32] = raw
        .try_into()
        .map_err(|_| OffuttError::InvalidEnvelope("Ed25519 pubkey must decode to 32 bytes".into()))?;
    VerifyingKey::from_bytes(&arr)
        .map_err(|e| OffuttError::InvalidEnvelope(format!("invalid Ed25519 verifying key bytes: {e}")))
}

/// Parses an unsigned enterprise payload JSON string while strictly rejecting
/// duplicate object keys at any nesting depth, oversized inputs, and deep nesting.
pub fn parse_unsigned_payload<T: EnterprisePayload>(raw_json: &str) -> Result<T> {
    if raw_json.len() > MAX_ENVELOPE_JSON_BYTES {
        return Err(OffuttError::InvalidEnvelope(format!(
            "envelope JSON length {} exceeds maximum {MAX_ENVELOPE_JSON_BYTES} bytes",
            raw_json.len()
        )));
    }
    let parsed: NoDupJsonValue = serde_json::from_str(raw_json)?;
    if !parsed.0.is_object() {
        return Err(OffuttError::InvalidEnvelope(
            "enterprise payload JSON root must be an object".into(),
        ));
    }
    Ok(serde_json::from_value(parsed.0)?)
}

/// Parses a `titanium-receipt-v1` wire JSON string while rejecting duplicate keys & deep nesting.
pub fn parse_action_receipt_wire(raw_json: &str) -> Result<SignedActionReceiptWire> {
    if raw_json.len() > MAX_ENVELOPE_JSON_BYTES {
        return Err(OffuttError::InvalidEnvelope(format!(
            "receipt JSON length {} exceeds maximum {MAX_ENVELOPE_JSON_BYTES} bytes",
            raw_json.len()
        )));
    }
    let parsed: NoDupJsonValue = serde_json::from_str(raw_json)?;
    if !parsed.0.is_object() {
        return Err(OffuttError::InvalidEnvelope(
            "receipt JSON root must be an object".into(),
        ));
    }
    Ok(serde_json::from_value(parsed.0)?)
}

/// Parses a JSON string into one of the three supported signed enterprise envelope types.
pub fn parse_any_envelope(raw_json: &str) -> Result<AnySignedEnvelope> {
    if raw_json.len() > MAX_ENVELOPE_JSON_BYTES {
        return Err(OffuttError::InvalidEnvelope(format!(
            "envelope JSON length {} exceeds maximum {MAX_ENVELOPE_JSON_BYTES} bytes",
            raw_json.len()
        )));
    }
    let parsed: NoDupJsonValue = serde_json::from_str(raw_json)?;
    let obj = parsed
        .0
        .as_object()
        .ok_or_else(|| OffuttError::InvalidEnvelope("envelope JSON root must be an object".into()))?;
    let schema = obj
        .get("schema")
        .and_then(|v| v.as_str())
        .ok_or_else(|| OffuttError::InvalidEnvelope("envelope missing string 'schema' field".into()))?;

    match schema {
        ENROLL_SCHEMA => Ok(AnySignedEnvelope::Enroll(serde_json::from_value(parsed.0)?)),
        POLICY_SCHEMA => Ok(AnySignedEnvelope::Policy(serde_json::from_value(parsed.0)?)),
        ACTION_SCHEMA => Ok(AnySignedEnvelope::Action(serde_json::from_value(parsed.0)?)),
        other => Err(OffuttError::InvalidEnvelope(format!(
            "unsupported enterprise envelope schema '{other}'"
        ))),
    }
}

/// Parses and verifies any signed enterprise envelope JSON string against a profile-aware key bundle.
pub fn verify_any_envelope_with_keys(
    raw_json: &str,
    keys: &EnterpriseVerifyingKeys,
    opts: &VerifyOptions,
) -> Result<AnySignedEnvelope> {
    let env = parse_any_envelope(raw_json)?;
    match &env {
        AnySignedEnvelope::Enroll(e) => {
            verify_enroll_envelope_with_keys(e, keys, opts)?;
        }
        AnySignedEnvelope::Policy(p) => {
            verify_policy_envelope_with_keys(p, keys, opts)?;
        }
        AnySignedEnvelope::Action(a) => {
            verify_action_envelope_with_keys(a, keys, opts)?;
        }
    }
    Ok(env)
}

/// Parses and verifies any signed enterprise envelope JSON string (hybrid Ed25519 + ML-DSA-87).
pub fn verify_any_envelope(
    raw_json: &str,
    ed_verifying_key: &VerifyingKey,
    mldsa_verifying_key: &ml_dsa_87::PublicKey,
    opts: &VerifyOptions,
) -> Result<AnySignedEnvelope> {
    let keys = EnterpriseVerifyingKeys::hybrid_ed25519(*ed_verifying_key, mldsa_verifying_key.clone());
    verify_any_envelope_with_keys(raw_json, &keys, opts)
}

/// Encodes a raw 32-byte Ed25519 public key as standard padded Base64.
pub fn ed25519_pubkey_to_b64(verifying_key: &VerifyingKey) -> String {
    BASE64.encode(verifying_key.as_bytes())
}

/// Encodes a raw 2592-byte FIPS 204 ML-DSA-87 public key as standard padded Base64.
pub fn mldsa87_pubkey_to_b64(public_key: &ml_dsa_87::PublicKey) -> String {
    BASE64.encode(public_key.clone().into_bytes())
}

fn validate_time_bounds(
    issued_at: DateTime<Utc>,
    expires_at: DateTime<Utc>,
    max_ttl_secs: i64,
    now: Option<DateTime<Utc>>,
    allow_expired: bool,
) -> Result<()> {
    if expires_at <= issued_at {
        return Err(OffuttError::InvalidEnvelope(
            "expires_at must be strictly after issued_at".into(),
        ));
    }
    let ttl_secs = expires_at.signed_duration_since(issued_at).num_seconds();
    if ttl_secs <= 0 || ttl_secs > max_ttl_secs {
        return Err(OffuttError::InvalidEnvelope(format!(
            "envelope TTL {ttl_secs}s exceeds maximum allowed {max_ttl_secs}s"
        )));
    }
    if let Some(now) = now {
        if !allow_expired {
            if now >= expires_at {
                return Err(OffuttError::EnvelopeExpired {
                    expires_at: expires_at.to_rfc3339(),
                    now: now.to_rfc3339(),
                });
            }
            let skew_secs = issued_at.signed_duration_since(now).num_seconds();
            if skew_secs > MAX_CLOCK_SKEW_SECS {
                return Err(OffuttError::InvalidEnvelope(format!(
                    "issued_at is {skew_secs}s in the future (max skew {MAX_CLOCK_SKEW_SECS}s)"
                )));
            }
            let remaining_secs = expires_at.signed_duration_since(now).num_seconds();
            if remaining_secs > max_ttl_secs {
                return Err(OffuttError::InvalidEnvelope(format!(
                    "expires_at is {remaining_secs}s in the future (max bound {max_ttl_secs}s)"
                )));
            }
        }
    }
    Ok(())
}

fn validate_org_id(org_id: &str) -> Result<()> {
    if org_id.is_empty() || org_id.len() > 128 {
        return Err(OffuttError::InvalidEnvelope(
            "org_id must be 1..=128 ASCII characters".into(),
        ));
    }
    if org_id.starts_with('.') || org_id.ends_with('.') || org_id.contains("..") {
        return Err(OffuttError::InvalidEnvelope(format!(
            "org_id '{org_id}' contains invalid dot placement"
        )));
    }
    if !org_id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(OffuttError::InvalidEnvelope(format!(
            "org_id '{org_id}' contains disallowed characters"
        )));
    }
    Ok(())
}

fn validate_safe_id(field: &str, val: &str) -> Result<()> {
    if val.is_empty()
        || val.len() > 128
        || val == "."
        || val == ".."
        || val.starts_with('.')
        || val.ends_with('.')
        || val.contains("..")
    {
        return Err(OffuttError::InvalidEnvelope(format!(
            "{field} must be 1..=128 ASCII characters without '.'/'..' traversal"
        )));
    }
    if !val
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(OffuttError::InvalidEnvelope(format!(
            "{field} '{val}' contains disallowed characters"
        )));
    }
    Ok(())
}

fn validate_hex_exact(field: &str, val: &str, expected_len: usize) -> Result<()> {
    if val.len() != expected_len || !val.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(OffuttError::InvalidEnvelope(format!(
            "{field} must be exactly {expected_len} lowercase hex characters"
        )));
    }
    Ok(())
}

fn validate_https_url(field: &str, val: &str) -> Result<()> {
    if !val.starts_with("https://")
        || val.len() <= "https://".len()
        || val.len() > 2048
        || !val.is_ascii()
        || val
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '@' | '#' | '\\'))
    {
        return Err(OffuttError::InvalidEnvelope(format!(
            "{field} must be a valid ASCII https:// URL without userinfo, fragment, or control chars"
        )));
    }
    Ok(())
}

fn validate_ldaps_url(field: &str, val: &str) -> Result<()> {
    if !val.starts_with("ldaps://")
        || val.len() <= "ldaps://".len()
        || val.len() > 2048
        || !val.is_ascii()
        || val
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '@' | '#' | '\\'))
    {
        return Err(OffuttError::InvalidEnvelope(format!(
            "{field} must be a valid ldaps:// URL (cleartext ldap:// is prohibited)"
        )));
    }
    Ok(())
}

fn validate_host_port(field: &str, val: &str) -> Result<()> {
    if val.is_empty() || val.len() > 260 || !val.is_ascii() || val.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(OffuttError::InvalidEnvelope(format!(
            "{field} must be a valid ASCII host:port without whitespace or control characters"
        )));
    }
    let (host, port_str) = if let Some(after_bracket) = val.strip_prefix('[') {
        let Some((v6, tail)) = after_bracket.split_once(']') else {
            return Err(OffuttError::InvalidEnvelope(format!(
                "{field} has unclosed IPv6 bracket '{val}'"
            )));
        };
        let Some(port_s) = tail.strip_prefix(':') else {
            return Err(OffuttError::InvalidEnvelope(format!("{field} must include ':port'")));
        };
        if v6.is_empty() || v6.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(OffuttError::InvalidEnvelope(format!(
                "{field} has invalid IPv6 host '{val}'"
            )));
        }
        (v6, port_s)
    } else {
        let Some((h, p)) = val.split_once(':') else {
            return Err(OffuttError::InvalidEnvelope(format!("{field} must include ':port'")));
        };
        if p.contains(':') {
            return Err(OffuttError::InvalidEnvelope(format!(
                "{field} has invalid multiple colons '{val}'"
            )));
        }
        (h, p)
    };
    if host.is_empty() || port_str.parse::<u16>().ok().filter(|p| *p > 0).is_none() {
        return Err(OffuttError::InvalidEnvelope(format!(
            "{field} has invalid host or port '{val}'"
        )));
    }
    Ok(())
}

fn validate_no_control_chars(field: &str, val: &str, max_len: usize, require_non_empty: bool) -> Result<()> {
    if require_non_empty && val.trim().is_empty() {
        return Err(OffuttError::InvalidEnvelope(format!("{field} cannot be empty")));
    }
    if val.len() > max_len || val.chars().any(|c| c.is_control()) {
        return Err(OffuttError::InvalidEnvelope(format!(
            "{field} exceeds max length {max_len} or contains control characters"
        )));
    }
    Ok(())
}

fn validate_strict_release_version(val: &str) -> Result<()> {
    if val.is_empty() || val != val.trim() {
        return Err(OffuttError::InvalidEnvelope(format!(
            "offutt.min_allowed_version '{val}' must be non-empty with no leading or trailing whitespace"
        )));
    }
    let parts: Vec<&str> = val.split('.').collect();
    if parts.is_empty() || parts.len() > 8 {
        return Err(OffuttError::InvalidEnvelope(format!(
            "offutt.min_allowed_version '{val}' must have 1..=8 dot-separated segments"
        )));
    }
    for part in parts {
        if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) || part.parse::<u64>().is_err() {
            return Err(OffuttError::InvalidEnvelope(format!(
                "offutt.min_allowed_version '{val}' has invalid numeric segment '{part}'"
            )));
        }
    }
    Ok(())
}

fn validate_ed25519_pubkey_b64(field: &str, b64: &str) -> Result<()> {
    let raw = BASE64
        .decode(b64)
        .map_err(|e| OffuttError::InvalidEnvelope(format!("{field} invalid base64: {e}")))?;
    let arr: [u8; 32] = raw
        .try_into()
        .map_err(|_| OffuttError::InvalidEnvelope(format!("{field} must decode to exactly 32 raw Ed25519 bytes")))?;
    VerifyingKey::from_bytes(&arr)
        .map_err(|e| OffuttError::InvalidEnvelope(format!("{field} invalid Ed25519 public key: {e}")))?;
    Ok(())
}

fn validate_mldsa87_pubkey_b64(field: &str, b64: &str) -> Result<()> {
    let raw = BASE64
        .decode(b64)
        .map_err(|e| OffuttError::InvalidEnvelope(format!("{field} invalid base64: {e}")))?;
    let arr: [u8; ml_dsa_87::PK_LEN] = raw.try_into().map_err(|_| {
        OffuttError::InvalidEnvelope(format!(
            "{field} must decode to exactly {} raw ML-DSA-87 bytes",
            ml_dsa_87::PK_LEN
        ))
    })?;
    ml_dsa_87::PublicKey::try_from_bytes(arr)
        .map_err(|e| OffuttError::InvalidEnvelope(format!("{field} invalid ML-DSA-87 public key: {e}")))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;
    use fips204::traits::{KeyGen, Signer as MlDsaSigner};
    use sha2::{Digest, Sha256};

    const VECTOR_ED25519_SEED: [u8; 32] = [0x11u8; 32];
    const VECTOR_MLDSA87_SEED: [u8; 32] = [0x22u8; 32];
    const VECTOR_MLDSA87_SIGN_SEED: [u8; 32] = [0x00u8; 32];
    const VECTOR_CA_SHA256: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const VECTOR_EK_SHA256: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    /// Run a test closure on an 8 MiB stack thread (Windows MSVC debug builds
    /// have a 1 MiB default thread stack, which ML-DSA-87 keygen/signing exceeds).
    fn with_large_stack<F, R>(f: F) -> R
    where
        F: FnOnce() -> R + Send + 'static,
        R: Send + 'static,
    {
        std::thread::Builder::new()
            .stack_size(8 * 1024 * 1024)
            .spawn(f)
            .expect("spawn test thread")
            .join()
            .expect("join test thread")
    }

    fn deterministic_keys() -> (SigningKey, VerifyingKey, ml_dsa_87::PublicKey, ml_dsa_87::PrivateKey) {
        let ed_sk = SigningKey::from_bytes(&VECTOR_ED25519_SEED);
        let ed_vk = ed_sk.verifying_key();
        let (pqc_pk, pqc_sk) = ml_dsa_87::KG::keygen_from_seed(&VECTOR_MLDSA87_SEED);
        (ed_sk, ed_vk, pqc_pk, pqc_sk)
    }

    fn sign_deterministic<T: EnterprisePayload>(
        payload: &T,
        ed_sk: &SigningKey,
        pqc_sk: &ml_dsa_87::PrivateKey,
        pqc_pk: &ml_dsa_87::PublicKey,
    ) -> SignedEnvelope<T> {
        payload.validate_payload().unwrap();
        validate_time_bounds(payload.issued_at(), payload.expires_at(), T::MAX_TTL_SECS, None, false).unwrap();
        let msg = envelope_signing_message(payload).unwrap();
        let sig_ed = sign_ed25519_b64(ed_sk, &msg);
        let sig_pqc_bytes = pqc_sk
            .try_sign_with_seed(&VECTOR_MLDSA87_SIGN_SEED, &msg, T::MLDSA_CONTEXT)
            .unwrap();
        SignedEnvelope {
            payload: serde_json::from_value(serde_json::to_value(payload).unwrap()).unwrap(),
            signing_profile: None,
            key_id: Some(ed25519_key_id(&ed_sk.verifying_key())),
            p384_key_id: None,
            pqc_key_id: mldsa87_key_id(pqc_pk),
            signature_ed25519_b64: Some(sig_ed),
            signature_p384_b64: None,
            signature_ml_dsa_87_b64: BASE64.encode(sig_pqc_bytes),
        }
    }

    fn sample_ts(s: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
    }

    fn sample_enroll_payload(ed_vk: &VerifyingKey, pqc_pk: &ml_dsa_87::PublicKey) -> EnrollPayload {
        EnrollPayload {
            schema: ENROLL_SCHEMA.to_string(),
            org_id: "corp.example".to_string(),
            org_display_name: "Example Organization".to_string(),
            backend_mode: BackendMode::SynologyTierA,
            issued_at: sample_ts("2026-12-20T08:00:00Z"),
            expires_at: sample_ts("2027-01-20T08:00:00Z"),
            epoch: 1,
            endpoints: EnrollEndpoints {
                policy_url: "https://fleet.nas.corp.internal/titaniumos/policies/".to_string(),
                actions_url: Some("https://fleet.nas.corp.internal/titaniumos/actions/".to_string()),
                offutt_mirror_url: Some("https://offutt.nas.corp.internal/".to_string()),
                oidc_issuer: Some("https://sso.nas.corp.internal/webman/sso".to_string()),
                oidc_client_id: Some("titaniumos-workstation".to_string()),
                ldaps_urls: vec!["ldaps://dir.nas.corp.internal:636".to_string()],
                ldaps_schema: Some(LdapsSchema::AdMemberof),
                ldaps_base_dn: Some("DC=corp,DC=internal".to_string()),
                ad_nested_groups: true,
                syslog_tls_host: Some("log.nas.corp.internal:6514".to_string()),
                telemetry_api_url: None,
            },
            trust_anchors: EnrollTrustAnchors {
                org_ed25519_pubkey_b64: Some(ed25519_pubkey_to_b64(ed_vk)),
                org_p384_pubkey_b64: None,
                org_mldsa87_pubkey_b64: mldsa87_pubkey_to_b64(pqc_pk),
                org_tls_ca_pem_sha256: VECTOR_CA_SHA256.to_string(),
                offutt_ed25519_pubkey_b64: None,
                offutt_p384_pubkey_b64: None,
                offutt_mldsa87_pubkey_b64: None,
            },
            device_pin: DevicePinPolicy {
                allow_re_enroll_same_org: true,
                require_tpm_ek_attestation: true,
                require_chaps_mtls: true,
            },
        }
    }

    fn sample_policy_payload() -> PolicyPayload {
        let mut browser_policy = BTreeMap::new();
        browser_policy.insert("AudioCaptureAllowed".to_string(), serde_json::json!(false));
        browser_policy.insert("BookmarkBarEnabled".to_string(), serde_json::json!(true));
        browser_policy.insert("ExtensionInstallAllowlist".to_string(), serde_json::json!([]));
        browser_policy.insert("PrintingEnabled".to_string(), serde_json::json!(false));
        browser_policy.insert("VideoCaptureAllowed".to_string(), serde_json::json!(false));

        PolicyPayload {
            schema: POLICY_SCHEMA.to_string(),
            org_id: "corp.example".to_string(),
            scope: "device_group:workstations".to_string(),
            policy_epoch: 42,
            issued_at: sample_ts("2026-12-20T08:00:00Z"),
            expires_at: sample_ts("2026-12-27T08:00:00Z"),
            auth: AuthPolicy {
                session_modes_allowed: vec![
                    SessionMode::Persistent,
                    SessionMode::Ephemeral,
                    SessionMode::ManagedGuest,
                ],
                offline_lease_ttl_hours: 168,
                min_password_length: 14,
                allow_pin_unlock: true,
                pin_min_length: 6,
                idle_lock_seconds: 300,
                kiosk_pwa: None,
            },
            network_onc: NetworkOncPolicy {
                org_ca_pem_b64: None,
                doh_mode: DohMode::Secure,
                doh_templates: Some("https://dns.quad9.net/dns-query".to_string()),
                wifi_8021x: Some(Wifi8021xPolicy {
                    ssid: "Corp-Enterprise".to_string(),
                    eap: "EAP-TLS".to_string(),
                    use_chaps_system_cert: true,
                    server_ca_sha256: VECTOR_CA_SHA256.to_string(),
                }),
                tunnel: TunnelPolicy {
                    mode: TunnelMode::None,
                    warp_org: None,
                    wireguard_endpoint: None,
                },
                allowed_enterprise_cidrs: vec!["10.20.0.10/32".to_string()],
            },
            browser_policy,
            usbguard_allowlist_rules: vec![
                "allow id 1050:0407 serial \"*\" name \"YubiKey\" with-interface 03:00:*".to_string(),
            ],
            offutt: OffuttPolicy {
                mirror_url: Some("https://offutt.nas.corp.internal/".to_string()),
                channel: "stable".to_string(),
                target_version_prefix: Some("2027.01.".to_string()),
                min_allowed_version: Some("2026.12.15.4".to_string()),
                scatter_max_days: 3,
                maintenance_window_utc: Some("02:00-06:00".to_string()),
            },
            telemetry: TelemetryPolicy {
                tier: TelemetryTier::SecurityAudit,
                heartbeat_interval_seconds: 900,
                syslog_tls_enabled: true,
            },
        }
    }

    fn sample_action_payload() -> ActionPayload {
        ActionPayload {
            schema: ACTION_SCHEMA.to_string(),
            org_id: "corp.example".to_string(),
            action_id: "act-20261220-00019".to_string(),
            target_device_id: "d-7f3a91c0".to_string(),
            tpm_ek_sha256: VECTOR_EK_SHA256.to_string(),
            action_seq: 19,
            action: LifecycleAction::RevokeAuthLease,
            params: ActionParams {
                reason: Some("offboarding_ticket_418".to_string()),
                grace_seconds: Some(0),
            },
            issued_at: sample_ts("2026-12-20T12:05:00Z"),
            expires_at: sample_ts("2026-12-20T13:05:00Z"),
        }
    }

    #[test]
    fn canonical_json_is_sorted_compact_and_rejects_floats() {
        let val = serde_json::json!({
            "z": 1,
            "a": { "d": true, "b": null, "c": [3, 2, 1] },
            "m": "hello"
        });
        let bytes = canonical_json_bytes(&val).unwrap();
        assert_eq!(
            String::from_utf8(bytes).unwrap(),
            r#"{"a":{"b":null,"c":[3,2,1],"d":true},"m":"hello","z":1}"#
        );

        let with_float = serde_json::json!({ "ratio": 1.5 });
        assert!(canonical_json_bytes(&with_float).is_err());
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow PQC lattice crypto under Miri; verified natively")]
    fn enroll_policy_action_roundtrip_and_key_reordering() {
        with_large_stack(|| {
            let (ed_sk, ed_vk, pqc_pk, pqc_sk) = deterministic_keys();
            let now = sample_ts("2026-12-20T12:30:00Z");

            // 1. Enrollment
            let enroll = sample_enroll_payload(&ed_vk, &pqc_pk);
            let signed_enroll = sign_envelope(&enroll, &ed_sk, &pqc_sk, &pqc_pk).unwrap();
            let enroll_json = serde_json::to_string_pretty(&signed_enroll).unwrap();
            let parsed_enroll = verify_any_envelope(&enroll_json, &ed_vk, &pqc_pk, &VerifyOptions::at(now)).unwrap();
            assert_eq!(parsed_enroll.schema(), ENROLL_SCHEMA);

            // 2. Policy
            let policy = sample_policy_payload();
            let signed_policy = sign_envelope(&policy, &ed_sk, &pqc_sk, &pqc_pk).unwrap();
            let policy_json = serde_json::to_string_pretty(&signed_policy).unwrap();
            let mut opts = VerifyOptions::at(now);
            opts.expected_org_id = Some("corp.example".into());
            opts.min_epoch = Some(42);
            let parsed_policy = verify_any_envelope(&policy_json, &ed_vk, &pqc_pk, &opts).unwrap();
            assert_eq!(parsed_policy.schema(), POLICY_SCHEMA);

            // 3. Action (all 5 allowed actions)
            for action in [
                LifecycleAction::ForceOtaCheck,
                LifecycleAction::LockSession,
                LifecycleAction::RevokeAuthLease,
                LifecycleAction::RebootScheduled,
                LifecycleAction::RemoteWipe,
            ] {
                let mut act = sample_action_payload();
                act.action = action;
                let signed = sign_envelope(&act, &ed_sk, &pqc_sk, &pqc_pk).unwrap();
                let json = serde_json::to_string(&signed).unwrap();
                let mut act_opts = VerifyOptions::at(now);
                act_opts.expected_org_id = Some("corp.example".into());
                act_opts.expected_device_id = Some("d-7f3a91c0".into());
                act_opts.expected_tpm_ek_sha256 = Some(VECTOR_EK_SHA256.into());
                act_opts.last_action_seq = Some(18);
                let parsed = verify_any_envelope(&json, &ed_vk, &pqc_pk, &act_opts).unwrap();
                assert_eq!(parsed.schema(), ACTION_SCHEMA);
            }
        });
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow PQC lattice crypto under Miri; verified natively")]
    fn negative_security_checks_cover_all_downgrade_and_replay_vectors() {
        with_large_stack(|| {
            let (ed_sk, ed_vk, pqc_pk, pqc_sk) = deterministic_keys();
            let now = sample_ts("2026-12-20T12:30:00Z");

            let policy = sample_policy_payload();
            let signed_policy = sign_deterministic(&policy, &ed_sk, &pqc_sk, &pqc_pk);
            let action = sample_action_payload();
            let signed_action = sign_deterministic(&action, &ed_sk, &pqc_sk, &pqc_pk);
            let enroll = sample_enroll_payload(&ed_vk, &pqc_pk);
            let signed_enroll = sign_deterministic(&enroll, &ed_sk, &pqc_sk, &pqc_pk);

            // 1. Tampered JSON field
            let mut tampered = signed_policy.clone();
            tampered.payload.policy_epoch = 43;
            assert!(verify_policy_envelope(&tampered, &ed_vk, &pqc_pk, &VerifyOptions::at(now)).is_err());

            // 2. Swapped domain context: sign policy canonical bytes using ENROLL domain/context
            let wrong_domain_msg = {
                let c = canonical_json_bytes(&policy).unwrap();
                let mut m = ENROLL_DOMAIN_PREFIX.to_vec();
                m.extend_from_slice(&c);
                m
            };
            let mut swapped = signed_policy.clone();
            swapped.signature_ed25519_b64 = Some(sign_ed25519_b64(&ed_sk, &wrong_domain_msg));
            swapped.signature_ml_dsa_87_b64 =
                sign_mldsa87_b64(&pqc_sk, &wrong_domain_msg, ENROLL_MLDSA_CONTEXT).unwrap();
            assert!(verify_policy_envelope(&swapped, &ed_vk, &pqc_pk, &VerifyOptions::at(now)).is_err());

            // 3. Single-signature downgrade: empty/corrupted Ed25519 or ML-DSA-87
            let mut no_ed = signed_policy.clone();
            no_ed.signature_ed25519_b64 = Some(String::new());
            assert!(verify_policy_envelope(&no_ed, &ed_vk, &pqc_pk, &VerifyOptions::at(now)).is_err());

            let mut bad_ed = signed_policy.clone();
            bad_ed.signature_ed25519_b64 = Some(BASE64.encode([0u8; 64]));
            assert!(verify_policy_envelope(&bad_ed, &ed_vk, &pqc_pk, &VerifyOptions::at(now)).is_err());

            let mut no_pqc = signed_policy.clone();
            no_pqc.signature_ml_dsa_87_b64 = String::new();
            assert!(verify_policy_envelope(&no_pqc, &ed_vk, &pqc_pk, &VerifyOptions::at(now)).is_err());

            let mut bad_pqc = signed_policy.clone();
            bad_pqc.signature_ml_dsa_87_b64 = BASE64.encode([0u8; ml_dsa_87::SIG_LEN]);
            assert!(verify_policy_envelope(&bad_pqc, &ed_vk, &pqc_pk, &VerifyOptions::at(now)).is_err());

            // Missing signature field on the wire must fail parse
            let mut val: serde_json::Map<String, serde_json::Value> =
                serde_json::from_str(&serde_json::to_string(&signed_policy).unwrap()).unwrap();
            val.remove("signature_ml_dsa_87_b64");
            let missing_pqc_json = serde_json::to_string(&val).unwrap();
            assert!(parse_any_envelope(&missing_pqc_json).is_err());

            // 4. Mismatched key_id / pqc_key_id
            let mut bad_kid = signed_policy.clone();
            bad_kid.key_id = Some("0000000000000000".into());
            assert!(verify_policy_envelope(&bad_kid, &ed_vk, &pqc_pk, &VerifyOptions::at(now)).is_err());

            let mut bad_pkid = signed_policy.clone();
            bad_pkid.pqc_key_id = "0000000000000000".into();
            assert!(verify_policy_envelope(&bad_pkid, &ed_vk, &pqc_pk, &VerifyOptions::at(now)).is_err());

            // 5. Expired envelope (at exact boundary and past boundary)
            assert!(matches!(
                verify_policy_envelope(&signed_policy, &ed_vk, &pqc_pk, &VerifyOptions::at(policy.expires_at)),
                Err(OffuttError::EnvelopeExpired { .. })
            ));
            let past = policy.expires_at + Duration::seconds(1);
            assert!(matches!(
                verify_policy_envelope(&signed_policy, &ed_vk, &pqc_pk, &VerifyOptions::at(past)),
                Err(OffuttError::EnvelopeExpired { .. })
            ));

            // 6. Non-positive TTL and unbounded far-future expires_at
            let mut non_pos = policy.clone();
            non_pos.expires_at = non_pos.issued_at;
            assert!(sign_envelope(&non_pos, &ed_sk, &pqc_sk, &pqc_pk).is_err());

            let mut far_future = policy.clone();
            far_future.expires_at = far_future.issued_at + Duration::seconds(MAX_POLICY_TTL_SECS + 1);
            assert!(sign_envelope(&far_future, &ed_sk, &pqc_sk, &pqc_pk).is_err());
            // Even if manually signed with an unbounded TTL, verification rejects it!
            let forged_msg = envelope_signing_message(&far_future).unwrap();
            let forged_env = SignedEnvelope {
                payload: far_future,
                signing_profile: None,
                key_id: Some(ed25519_key_id(&ed_vk)),
                p384_key_id: None,
                pqc_key_id: mldsa87_key_id(&pqc_pk),
                signature_ed25519_b64: Some(sign_ed25519_b64(&ed_sk, &forged_msg)),
                signature_p384_b64: None,
                signature_ml_dsa_87_b64: sign_mldsa87_b64(&pqc_sk, &forged_msg, POLICY_MLDSA_CONTEXT).unwrap(),
            };
            assert!(verify_policy_envelope(&forged_env, &ed_vk, &pqc_pk, &VerifyOptions::at(now)).is_err());

            // 7. Monotonic epoch / policy_epoch / action_seq regression
            let mut enroll_opts = VerifyOptions::at(now);
            enroll_opts.min_epoch = Some(2);
            assert!(matches!(
                verify_enroll_envelope(&signed_enroll, &ed_vk, &pqc_pk, &enroll_opts),
                Err(OffuttError::EnvelopeEpochRegression {
                    current: 2,
                    candidate: 1
                })
            ));

            let mut policy_opts = VerifyOptions::at(now);
            policy_opts.min_epoch = Some(43);
            assert!(matches!(
                verify_policy_envelope(&signed_policy, &ed_vk, &pqc_pk, &policy_opts),
                Err(OffuttError::EnvelopeEpochRegression {
                    current: 43,
                    candidate: 42
                })
            ));

            // Action seq MUST be strictly greater (same seq = replay!)
            let mut act_opts = VerifyOptions::at(now);
            act_opts.last_action_seq = Some(19);
            assert!(matches!(
                verify_action_envelope(&signed_action, &ed_vk, &pqc_pk, &act_opts),
                Err(OffuttError::ActionReplay {
                    last_seq: 19,
                    candidate_seq: 19
                })
            ));

            // 8. Forbidden/unknown action and arbitrary shell payload params rejected at parse time
            let bad_action_json = serde_json::to_string(&signed_action)
                .unwrap()
                .replace("REVOKE_AUTH_LEASE", "EXEC_SHELL");
            assert!(parse_any_envelope(&bad_action_json).is_err());

            let shell_param_json = serde_json::to_string(&signed_action)
                .unwrap()
                .replace(r#""grace_seconds":0"#, r#""grace_seconds":0,"shell":"id""#);
            assert!(parse_any_envelope(&shell_param_json).is_err());

            // 9. Duplicate JSON key smuggling rejected at parse time
            let dup_json = r#"{"schema":"titanium-action-v1","org_id":"good","org_id":"evil"}"#;
            assert!(parse_any_envelope(dup_json).is_err());

            // 10. Cleartext ldap:// rejected in enrollment
            let mut bad_ldap = enroll.clone();
            bad_ldap.endpoints.ldaps_urls = vec!["ldap://dir.corp.internal:389".into()];
            assert!(sign_envelope(&bad_ldap, &ed_sk, &pqc_sk, &pqc_pk).is_err());

            // 11. Wrong device_id / wrong TPM EK rejected on action verify
            let mut wrong_dev = VerifyOptions::at(now);
            wrong_dev.expected_device_id = Some("d-other".into());
            assert!(verify_action_envelope(&signed_action, &ed_vk, &pqc_pk, &wrong_dev).is_err());

            let mut wrong_ek = VerifyOptions::at(now);
            wrong_ek.expected_tpm_ek_sha256 =
                Some("cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc".into());
            assert!(verify_action_envelope(&signed_action, &ed_vk, &pqc_pk, &wrong_ek).is_err());

            // 12. Hybrid Offutt trust-anchor pairing: one-sided override rejected, paired accepted
            let mut ed_only_override = enroll.clone();
            ed_only_override.trust_anchors.offutt_ed25519_pubkey_b64 = Some(ed25519_pubkey_to_b64(&ed_vk));
            ed_only_override.trust_anchors.offutt_mldsa87_pubkey_b64 = None;
            assert!(sign_envelope(&ed_only_override, &ed_sk, &pqc_sk, &pqc_pk).is_err());

            let mut pqc_only_override = enroll.clone();
            pqc_only_override.trust_anchors.offutt_ed25519_pubkey_b64 = None;
            pqc_only_override.trust_anchors.offutt_mldsa87_pubkey_b64 = Some(mldsa87_pubkey_to_b64(&pqc_pk));
            assert!(sign_envelope(&pqc_only_override, &ed_sk, &pqc_sk, &pqc_pk).is_err());

            let mut paired_override = enroll.clone();
            paired_override.trust_anchors.offutt_ed25519_pubkey_b64 = Some(ed25519_pubkey_to_b64(&ed_vk));
            paired_override.trust_anchors.offutt_mldsa87_pubkey_b64 = Some(mldsa87_pubkey_to_b64(&pqc_pk));
            assert!(sign_envelope(&paired_override, &ed_sk, &pqc_sk, &pqc_pk).is_ok());

            // 13. Strict offutt.min_allowed_version rejects whitespace, leading '+', empty, >8 segments
            for bad_ver in [
                "",
                " 2026.12.15.4",
                "2026.12.15.4 ",
                "+2026.12.15.4",
                "2026.+12.15.4",
                "2026..15.4",
                "1.2.3.4.5.6.7.8.9",
                "2026.12.15-alpha",
                "999999999999999999999999999.1.0",
            ] {
                let mut bad_pol = policy.clone();
                bad_pol.offutt.min_allowed_version = Some(bad_ver.into());
                assert!(
                    bad_pol.validate_payload().is_err(),
                    "expected min_allowed_version '{bad_ver}' to be rejected"
                );
            }
            for good_ver in ["1", "16093.44.0", "2026.12.15.4", "1.2.3.4.5.6.7.8"] {
                let mut ok_pol = policy.clone();
                ok_pol.offutt.min_allowed_version = Some(good_ver.into());
                assert!(
                    ok_pol.validate_payload().is_ok(),
                    "expected min_allowed_version '{good_ver}' to be accepted"
                );
            }

            // 14. parse_unsigned_payload rejects duplicate keys at top level and nested objects
            let raw_policy = serde_json::to_string(&policy).unwrap();
            assert!(parse_unsigned_payload::<PolicyPayload>(&raw_policy).is_ok());
            let dup_nested = raw_policy.replace(
                r#""PrintingEnabled":false"#,
                r#""PrintingEnabled":false,"PrintingEnabled":true"#,
            );
            assert!(parse_unsigned_payload::<PolicyPayload>(&dup_nested).is_err());
            let raw_enroll = serde_json::to_string(&enroll).unwrap();
            assert!(parse_unsigned_payload::<EnrollPayload>(&raw_enroll).is_ok());
            let dup_top = raw_enroll.replace(
                r#""org_id":"corp.example""#,
                r#""org_id":"corp.example","org_id":"evil.example""#,
            );
            assert!(parse_unsigned_payload::<EnrollPayload>(&dup_top).is_err());
        });
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow PQC lattice crypto under Miri; verified natively")]
    fn cross_crate_deterministic_vectors_pin() {
        with_large_stack(|| {
            let (ed_sk, ed_vk, pqc_pk, pqc_sk) = deterministic_keys();
            let now = sample_ts("2026-12-20T12:30:00Z");

            let enroll = sample_enroll_payload(&ed_vk, &pqc_pk);
            let policy = sample_policy_payload();
            let action = sample_action_payload();

            let signed_enroll = sign_deterministic(&enroll, &ed_sk, &pqc_sk, &pqc_pk);
            let signed_policy = sign_deterministic(&policy, &ed_sk, &pqc_sk, &pqc_pk);
            let signed_action = sign_deterministic(&action, &ed_sk, &pqc_sk, &pqc_pk);

            // Re-parse from wire JSON and verify all 3 cleanly
            let enroll_json = serde_json::to_string(&signed_enroll).unwrap();
            let policy_json = serde_json::to_string(&signed_policy).unwrap();
            let action_json = serde_json::to_string(&signed_action).unwrap();

            assert!(verify_any_envelope(&enroll_json, &ed_vk, &pqc_pk, &VerifyOptions::at(now)).is_ok());
            assert!(verify_any_envelope(&policy_json, &ed_vk, &pqc_pk, &VerifyOptions::at(now)).is_ok());
            assert!(verify_any_envelope(&action_json, &ed_vk, &pqc_pk, &VerifyOptions::at(now)).is_ok());

            let enroll_canon = canonical_json_bytes(&enroll).unwrap();
            let policy_canon = canonical_json_bytes(&policy).unwrap();
            let action_canon = canonical_json_bytes(&action).unwrap();
            let enroll_msg = envelope_signing_message(&enroll).unwrap();
            let policy_msg = envelope_signing_message(&policy).unwrap();
            let action_msg = envelope_signing_message(&action).unwrap();

            assert_eq!(
                hex::encode(ed_vk.as_bytes()),
                "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737"
            );
            assert_eq!(ed25519_key_id(&ed_vk), "10ba682c8ad13513");
            assert_eq!(
                hex::encode(Sha256::digest(pqc_pk.clone().into_bytes())),
                "80d5337fba46deb2112b8e3b3ea453e446bfcd311f4bf2bb79fdeb2aff45165d"
            );
            assert_eq!(mldsa87_key_id(&pqc_pk), "80d5337fba46deb2");

            assert_eq!(
                hex::encode(Sha256::digest(&enroll_canon)),
                "c9978ad40a422246b7a372807fc1a0abd18fa2fcd90882c2aeb3e0e4520bf5ec"
            );
            assert_eq!(
                hex::encode(Sha256::digest(&enroll_msg)),
                "c41dbf14535de0e713db53bd4cf625465352fa384ae5b014cd5cd9f8c7adcd4f"
            );
            assert_eq!(
                signed_enroll.signature_ed25519_b64.as_deref(),
                Some("4H4GeAuS+BVhBJtY0Z0eAZwd1fTYQIuGcpc6553daJOIkOkfnyFYwLTk2+Fyvf+n6dAwplCZvLNZQ9/BMdyEDw==")
            );
            assert_eq!(
                hex::encode(Sha256::digest(
                    BASE64.decode(&signed_enroll.signature_ml_dsa_87_b64).unwrap()
                )),
                "fb77c5a34a24b10f40ce1c6043e1585f76223cdb92b5d3bfe6a0058e178b4184"
            );

            assert_eq!(
                hex::encode(Sha256::digest(&policy_canon)),
                "514870b01f665f34a6c4d314a7bbb855317ff66212d98af74be3cf0002f6f804"
            );
            assert_eq!(
                hex::encode(Sha256::digest(&policy_msg)),
                "92d8f5413f4f1071b75a68fac0e194d9d1de4a1de94c47e3bba3a14fbf5553df"
            );
            assert_eq!(
                signed_policy.signature_ed25519_b64.as_deref(),
                Some("BcuAzF/3fgruq30suK224smIOu7jgafZg/MIdmw0CQk6oCwrUcXP5O7KkygECk75BGFo9eQCURX0q2CONq01BQ==")
            );
            assert_eq!(
                hex::encode(Sha256::digest(
                    BASE64.decode(&signed_policy.signature_ml_dsa_87_b64).unwrap()
                )),
                "d5c1bbea8d2eed1e00f8c2b3bb6cfbc46deeee17cffd089e381894f1f5276e9f"
            );

            assert_eq!(
                hex::encode(Sha256::digest(&action_canon)),
                "66c693ac80b8fa15cfab25f3259106c0d355b6e59dbaab1552c26f8b455a2294"
            );
            assert_eq!(
                hex::encode(Sha256::digest(&action_msg)),
                "5207d6072500713556d0e0c182b6d5af6215e9e6c4c3ff964a2d6ece3ef7ecdf"
            );
            assert_eq!(
                signed_action.signature_ed25519_b64.as_deref(),
                Some("0V04cdqIJ7l/j2ypwbcd4LoBJu0KDbuYEkLigsoyAyrJfwyOuMQa5fJIfvwZiL9hItWhJYpFOLwa9N/TfI/uCw==")
            );
            assert_eq!(
                hex::encode(Sha256::digest(
                    BASE64.decode(&signed_action.signature_ml_dsa_87_b64).unwrap()
                )),
                "128a9d2c355666eecc58c4c57933805f50808526c67ea95b5e07265971760577"
            );
        });
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow PQC lattice crypto under Miri; verified natively")]
    fn sign_envelope_rejects_mismatched_mldsa87_keypair() {
        with_large_stack(|| {
            let (ed_sk, _ed_vk, _pqc_pk, pqc_sk) = deterministic_keys();
            let (other_pqc_pk, _other_pqc_sk) = ml_dsa_87::KG::keygen_from_seed(&[0x33u8; 32]);
            let action = sample_action_payload();

            let err = sign_envelope(&action, &ed_sk, &pqc_sk, &other_pqc_pk).unwrap_err();
            assert!(
                matches!(err, OffuttError::Crypto(_)),
                "expected OffuttError::Crypto for mismatched ML-DSA-87 keypair, got {err:?}"
            );
        });
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow PQC lattice crypto under Miri; verified natively")]
    fn sign_envelope_validates_ttl_after_whole_second_truncation() {
        with_large_stack(|| {
            let (ed_sk, ed_vk, pqc_pk, pqc_sk) = deterministic_keys();

            // Subsecond input whose raw difference is 604800.1s (num_seconds == MAX_ACTION_TTL_SECS)
            // but whose truncated RFC 3339 whole-second TTL is 604801s (> MAX_ACTION_TTL_SECS)
            // must be rejected at signing time rather than emitting an unverifiable envelope.
            let mut boundary = sample_action_payload();
            boundary.issued_at = sample_ts("2026-12-20T08:00:00Z") + Duration::milliseconds(900);
            boundary.expires_at = sample_ts("2026-12-20T08:00:00Z") + Duration::seconds(MAX_ACTION_TTL_SECS + 1);
            assert!(
                sign_envelope(&boundary, &ed_sk, &pqc_sk, &pqc_pk).is_err(),
                "expected sign_envelope to reject post-truncation TTL overflow"
            );

            // Subsecond input whose truncated whole-second TTL is 1s must sign and verify cleanly.
            let mut one_sec = sample_action_payload();
            one_sec.issued_at = sample_ts("2026-12-20T08:00:00Z") + Duration::milliseconds(900);
            one_sec.expires_at = sample_ts("2026-12-20T08:00:01Z") + Duration::milliseconds(100);
            let signed = sign_envelope(&one_sec, &ed_sk, &pqc_sk, &pqc_pk).unwrap();
            let verified = verify_action_envelope(
                &signed,
                &ed_vk,
                &pqc_pk,
                &VerifyOptions::at(sample_ts("2026-12-20T08:00:00Z")),
            )
            .unwrap();
            assert_eq!(verified.issued_at, sample_ts("2026-12-20T08:00:00Z"));
            assert_eq!(verified.expires_at, sample_ts("2026-12-20T08:00:01Z"));
        });
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow PQC lattice crypto under Miri; verified natively")]
    fn p384_hybrid_and_pure_mldsa87_enterprise_envelopes_and_p384_receipts() {
        with_large_stack(|| {
            let (_ed_sk, ed_vk, pqc_pk, pqc_sk) = deterministic_keys();
            let p384_sk_bytes = [0x33u8; 48];
            let p384_sk = P384SigningKey::from_slice(&p384_sk_bytes).unwrap();
            let p384_vk = *p384_sk.verifying_key();
            let now = sample_ts("2026-12-20T12:30:00Z");

            // 1. HybridP384MlDsa87 enroll, policy, action
            let mut p384_enroll = sample_enroll_payload(&ed_vk, &pqc_pk);
            p384_enroll.trust_anchors.org_ed25519_pubkey_b64 = None;
            p384_enroll.trust_anchors.org_p384_pubkey_b64 = Some(p384_pubkey_to_b64(&p384_vk));
            p384_enroll.trust_anchors.offutt_p384_pubkey_b64 = Some(p384_pubkey_to_b64(&p384_vk));
            p384_enroll.trust_anchors.offutt_mldsa87_pubkey_b64 = Some(mldsa87_pubkey_to_b64(&pqc_pk));

            let signed_p384_enroll = sign_envelope_with_profile(
                &p384_enroll,
                EnterpriseSigningKeys::HybridP384MlDsa87 {
                    p384: &p384_sk,
                    mldsa87_priv: &pqc_sk,
                    mldsa87_pub: &pqc_pk,
                },
            )
            .unwrap();
            assert_eq!(
                signed_p384_enroll.effective_profile(),
                SigningProfile::HybridP384MlDsa87
            );
            assert!(signed_p384_enroll.key_id.is_none());
            assert!(signed_p384_enroll.signature_ed25519_b64.is_none());
            assert_eq!(
                signed_p384_enroll.p384_key_id.as_deref(),
                Some(p384_key_id(&p384_vk).as_str())
            );

            let p384_keys = EnterpriseVerifyingKeys::hybrid_p384(p384_vk, pqc_pk.clone());
            let enroll_json = serde_json::to_string_pretty(&signed_p384_enroll).unwrap();
            assert!(verify_any_envelope_with_keys(&enroll_json, &p384_keys, &VerifyOptions::at(now)).is_ok());

            // Legacy Ed25519 verifier and PureMlDsa87 verifier must reject P-384 envelope
            assert!(verify_any_envelope(&enroll_json, &ed_vk, &pqc_pk, &VerifyOptions::at(now)).is_err());
            let pure_keys = EnterpriseVerifyingKeys::pure_mldsa87(pqc_pk.clone());
            assert!(verify_any_envelope_with_keys(&enroll_json, &pure_keys, &VerifyOptions::at(now)).is_err());

            let policy = sample_policy_payload();
            let signed_p384_policy = sign_envelope_with_profile(
                &policy,
                EnterpriseSigningKeys::HybridP384MlDsa87 {
                    p384: &p384_sk,
                    mldsa87_priv: &pqc_sk,
                    mldsa87_pub: &pqc_pk,
                },
            )
            .unwrap();
            let policy_json = serde_json::to_string(&signed_p384_policy).unwrap();
            assert!(verify_any_envelope_with_keys(&policy_json, &p384_keys, &VerifyOptions::at(now)).is_ok());

            // 2. PureMlDsa87 enroll, policy, action (zero classical keys/signatures)
            let mut pure_enroll = sample_enroll_payload(&ed_vk, &pqc_pk);
            pure_enroll.trust_anchors.org_ed25519_pubkey_b64 = None;
            pure_enroll.trust_anchors.org_p384_pubkey_b64 = None;
            pure_enroll.trust_anchors.offutt_mldsa87_pubkey_b64 = Some(mldsa87_pubkey_to_b64(&pqc_pk));

            let signed_pure_enroll = sign_envelope_with_profile(
                &pure_enroll,
                EnterpriseSigningKeys::PureMlDsa87 {
                    mldsa87_priv: &pqc_sk,
                    mldsa87_pub: &pqc_pk,
                },
            )
            .unwrap();
            assert_eq!(signed_pure_enroll.effective_profile(), SigningProfile::PureMlDsa87);
            assert!(signed_pure_enroll.key_id.is_none());
            assert!(signed_pure_enroll.p384_key_id.is_none());
            assert!(signed_pure_enroll.signature_ed25519_b64.is_none());
            assert!(signed_pure_enroll.signature_p384_b64.is_none());

            let pure_enroll_json = serde_json::to_string(&signed_pure_enroll).unwrap();
            assert!(verify_any_envelope_with_keys(&pure_enroll_json, &pure_keys, &VerifyOptions::at(now)).is_ok());

            let action = sample_action_payload();
            let signed_pure_action = sign_envelope_with_profile(
                &action,
                EnterpriseSigningKeys::PureMlDsa87 {
                    mldsa87_priv: &pqc_sk,
                    mldsa87_pub: &pqc_pk,
                },
            )
            .unwrap();
            let mut act_opts = VerifyOptions::at(now);
            act_opts.expected_device_id = Some("d-7f3a91c0".into());
            act_opts.last_action_seq = Some(18);
            assert!(verify_action_envelope_with_keys(&signed_pure_action, &pure_keys, &act_opts).is_ok());

            // Injecting classical signature into PureMlDsa87 envelope is rejected
            let mut smuggled = signed_pure_action.clone();
            smuggled.signature_ed25519_b64 = Some("AAAA".into());
            assert!(verify_action_envelope_with_keys(&smuggled, &pure_keys, &act_opts).is_err());

            // 3. P-384 device completion receipt roundtrip
            let rcpt = ActionReceipt {
                schema: RECEIPT_SCHEMA.into(),
                org_id: "corp.example".into(),
                device_id: "d-7f3a91c0".into(),
                action_id: "act-20261220-00019".into(),
                action_seq: 19,
                action: LifecycleAction::RevokeAuthLease,
                status: ActionStatus::Executed,
                completed_at: now,
            };
            let p384_rcpt_wire = sign_action_receipt_p384(&rcpt, &p384_sk).unwrap();
            assert!(p384_rcpt_wire.device_signature_ed25519_b64.is_none());
            assert!(p384_rcpt_wire.device_signature_p384_b64.is_some());
            assert_eq!(p384_rcpt_wire.device_key_id, p384_key_id(&p384_vk));
            verify_action_receipt_p384(&p384_rcpt_wire, &p384_vk, &ReceiptVerifyOptions::default()).unwrap();
            assert!(verify_action_receipt(&p384_rcpt_wire, &ed_vk, &ReceiptVerifyOptions::default()).is_err());
        });
    }
}
