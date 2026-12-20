//! Cross-crate deterministic test vector verification for enterprise envelopes.
//!
//! Loads `tests/fixtures/enterprise_vectors.json` (shared byte-for-byte with
//! TitaniumOS `titanium-entd`) and verifies all three envelope types using only
//! the pinned public keys.

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use chrono::{DateTime, Utc};
use ed25519_dalek::VerifyingKey;
use fips204::ml_dsa_87;
use fips204::traits::SerDes;
use offutt_core::crypto::{ed25519_key_id, mldsa87_key_id};
use offutt_core::enterprise::{
    canonical_json_bytes, envelope_signing_message, verify_any_envelope, AnySignedEnvelope, VerifyOptions,
    ACTION_SCHEMA, ENROLL_SCHEMA, POLICY_SCHEMA,
};
use sha2::{Digest, Sha256};

const FIXTURE_JSON: &str = include_str!("fixtures/enterprise_vectors.json");

#[test]
fn fixture_envelopes_verify_byte_for_byte_with_public_keys_only() {
    let fixture: serde_json::Value = serde_json::from_str(FIXTURE_JSON).expect("valid fixture JSON");
    let now = DateTime::parse_from_rfc3339(fixture["verify_now"].as_str().unwrap())
        .unwrap()
        .with_timezone(&Utc);

    let ed_pub_raw: [u8; 32] = BASE64
        .decode(fixture["ed25519_pubkey_b64"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let ed_vk = VerifyingKey::from_bytes(&ed_pub_raw).unwrap();
    assert_eq!(
        hex::encode(ed_vk.as_bytes()),
        fixture["ed25519_pubkey_hex"].as_str().unwrap()
    );
    assert_eq!(ed25519_key_id(&ed_vk), fixture["key_id"].as_str().unwrap());

    let pqc_pub_raw: [u8; ml_dsa_87::PK_LEN] = BASE64
        .decode(fixture["mldsa87_pubkey_b64"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let pqc_pk = ml_dsa_87::PublicKey::try_from_bytes(pqc_pub_raw).unwrap();
    assert_eq!(
        hex::encode(Sha256::digest(pqc_pub_raw)),
        fixture["mldsa87_pubkey_sha256"].as_str().unwrap()
    );
    assert_eq!(mldsa87_key_id(&pqc_pk), fixture["pqc_key_id"].as_str().unwrap());

    let opts = VerifyOptions::at(now);

    for (key, expected_schema) in [
        ("enroll", ENROLL_SCHEMA),
        ("policy", POLICY_SCHEMA),
        ("action", ACTION_SCHEMA),
    ] {
        let entry = &fixture[key];
        let env_json = serde_json::to_string_pretty(&entry["envelope"]).unwrap();
        let verified = verify_any_envelope(&env_json, &ed_vk, &pqc_pk, &opts)
            .unwrap_or_else(|e| panic!("fixture '{key}' failed verification: {e}"));
        assert_eq!(verified.schema(), expected_schema);

        let (canon, msg) = match &verified {
            AnySignedEnvelope::Enroll(e) => (
                canonical_json_bytes(&e.payload).unwrap(),
                envelope_signing_message(&e.payload).unwrap(),
            ),
            AnySignedEnvelope::Policy(p) => (
                canonical_json_bytes(&p.payload).unwrap(),
                envelope_signing_message(&p.payload).unwrap(),
            ),
            AnySignedEnvelope::Action(a) => (
                canonical_json_bytes(&a.payload).unwrap(),
                envelope_signing_message(&a.payload).unwrap(),
            ),
        };
        assert_eq!(
            String::from_utf8(canon.clone()).unwrap(),
            entry["canonical_json"].as_str().unwrap(),
            "canonical JSON mismatch for {key}"
        );
        assert_eq!(
            hex::encode(Sha256::digest(&canon)),
            entry["canonical_sha256"].as_str().unwrap(),
            "canonical SHA-256 mismatch for {key}"
        );
        assert_eq!(
            hex::encode(Sha256::digest(&msg)),
            entry["signing_message_sha256"].as_str().unwrap(),
            "signing message SHA-256 mismatch for {key}"
        );
    }
}
