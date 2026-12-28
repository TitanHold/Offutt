#![forbid(unsafe_code)]

pub mod catalog;
pub mod crypto;
pub mod enterprise;
pub mod error;
pub mod omaha;
pub mod storage;
pub mod version;

pub use catalog::{
    normalize_channel_name, sign_catalog, validate_catalog_progression, validate_epoch_monotonic, verify_and_decode,
    Catalog, ChannelState, PayloadArtifact, ReleaseEntry, SignedCatalogEnvelope, CANONICAL_CHANNELS,
    CATALOG_SCHEMA_VERSION, DEFAULT_APP_ID, DEFAULT_BOARD,
};
pub use enterprise::{
    canonical_json_bytes, decode_ed25519_verifying_key_b64, envelope_signing_message, parse_any_envelope,
    parse_unsigned_payload, receipt_signing_message, sign_action_receipt, sign_envelope, verify_action_envelope,
    verify_action_receipt, verify_any_envelope, verify_enroll_envelope, verify_envelope, verify_policy_envelope,
    ActionParams, ActionPayload, ActionReceipt, ActionStatus, AnySignedEnvelope, AuthPolicy, BackendMode,
    DevicePinPolicy, DohMode, EnrollEndpoints, EnrollPayload, EnrollTrustAnchors, EnterprisePayload, KioskPwaConfig,
    LdapsSchema, LifecycleAction, NetworkOncPolicy, OffuttPolicy, PolicyPayload, ReceiptVerifyOptions, SessionMode,
    SignedActionEnvelope, SignedActionReceiptWire, SignedEnrollEnvelope, SignedEnvelope, SignedPolicyEnvelope,
    TelemetryPolicy, TelemetryTier, TunnelMode, TunnelPolicy, VerifyOptions, Wifi8021xPolicy, ACTION_DOMAIN_PREFIX,
    ACTION_MLDSA_CONTEXT, ACTION_SCHEMA, ENROLL_DOMAIN_PREFIX, ENROLL_MLDSA_CONTEXT, ENROLL_SCHEMA,
    MAX_ACTION_TTL_SECS, MAX_CLOCK_SKEW_SECS, MAX_ENROLL_TTL_SECS, MAX_POLICY_TTL_SECS, MAX_REBOOT_GRACE_SECONDS,
    POLICY_DOMAIN_PREFIX, POLICY_MLDSA_CONTEXT, POLICY_SCHEMA, RECEIPT_DOMAIN_PREFIX, RECEIPT_SCHEMA,
};
pub use error::{OffuttError, Result};
pub use omaha::{
    parse_omaha_request, parse_omaha_request_with_limit, render_omaha_response, resolve_update, FreshnessAttrs,
    OmahaAppOutcome, OmahaAppRequest, OmahaRequest, UpdateDirective,
};
pub use storage::{validate_payload_filename, StorageBackend};
pub use version::ReleaseVersion;
