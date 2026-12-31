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
use offutt_core::crypto::{
    decode_p384_verifying_key_b64, ed25519_key_id, mldsa87_key_id, p384_key_id, p384_pubkey_to_sec1_bytes,
    verify_bound_payload_p384, FileDigest, P384VerifyingKey, PayloadBinding,
};
use offutt_core::enterprise::{
    canonical_json_bytes, envelope_signing_message, receipt_signing_message, verify_action_receipt,
    verify_action_receipt_p384, verify_any_envelope, verify_any_envelope_with_keys, AnySignedEnvelope,
    EnterpriseVerifyingKeys, ReceiptVerifyOptions, SignedActionReceiptWire, VerifyOptions, ACTION_SCHEMA,
    ENROLL_SCHEMA, POLICY_SCHEMA, RECEIPT_SCHEMA,
};
use p384::pkcs8::DecodePublicKey;
use sha2::{Digest, Sha256};

const FIXTURE_JSON: &str = include_str!("fixtures/enterprise_vectors.json");
const PROFILE_FIXTURE_JSON: &str = include_str!("fixtures/enterprise_vectors_profiles.json");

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

    // Verify titanium-receipt-v1 deterministic cross-crate vector.
    let receipt_entry = &fixture["receipt"];
    let dev_pub_raw: [u8; 32] = BASE64
        .decode(receipt_entry["device_ed25519_pubkey_b64"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let dev_vk = VerifyingKey::from_bytes(&dev_pub_raw).unwrap();
    let wire: SignedActionReceiptWire =
        serde_json::from_value(receipt_entry["wire"].clone()).expect("valid receipt wire");
    let verified_rcpt = verify_action_receipt(
        &wire,
        &dev_vk,
        &ReceiptVerifyOptions {
            expected_org_id: Some("corp.example".into()),
            expected_device_id: Some("d-7f3a91c0".into()),
            expected_action_id: Some("act-20261220-00019".into()),
            expected_action_seq: Some(19),
        },
    )
    .expect("receipt fixture must verify");
    assert_eq!(verified_rcpt.schema, RECEIPT_SCHEMA);
    let rcpt_canon = canonical_json_bytes(verified_rcpt).unwrap();
    let rcpt_msg = receipt_signing_message(verified_rcpt).unwrap();
    assert_eq!(
        String::from_utf8(rcpt_canon.clone()).unwrap(),
        receipt_entry["canonical_json"].as_str().unwrap()
    );
    assert_eq!(
        hex::encode(Sha256::digest(&rcpt_canon)),
        receipt_entry["canonical_sha256"].as_str().unwrap()
    );
    assert_eq!(
        hex::encode(Sha256::digest(&rcpt_msg)),
        receipt_entry["signing_message_sha256"].as_str().unwrap()
    );
}

#[test]
fn profile_fixture_vectors_verify_byte_for_byte_with_public_keys_only() {
    let fixture: serde_json::Value = serde_json::from_str(PROFILE_FIXTURE_JSON).expect("valid profile fixture JSON");
    let now = DateTime::parse_from_rfc3339(fixture["verify_now"].as_str().unwrap())
        .unwrap()
        .with_timezone(&Utc);

    let p384_vk = decode_p384_verifying_key_b64(fixture["p384_pubkey_b64"].as_str().unwrap()).unwrap();
    let p384_vk_from_pem = P384VerifyingKey::from_public_key_pem(fixture["p384_spki_pem"].as_str().unwrap()).unwrap();
    assert_eq!(p384_vk, p384_vk_from_pem);
    assert_eq!(
        hex::encode(p384_pubkey_to_sec1_bytes(&p384_vk)),
        fixture["p384_pubkey_hex"].as_str().unwrap()
    );
    assert_eq!(p384_key_id(&p384_vk), fixture["p384_key_id"].as_str().unwrap());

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
    let p384_keys = EnterpriseVerifyingKeys::hybrid_p384(p384_vk, pqc_pk.clone());
    let pure_keys = EnterpriseVerifyingKeys::pure_mldsa87(pqc_pk);

    for (section, keys) in [("hybrid_p384_mldsa87", &p384_keys), ("pure_mldsa87", &pure_keys)] {
        let group = &fixture[section];
        for (key, expected_schema) in [
            ("enroll", ENROLL_SCHEMA),
            ("policy", POLICY_SCHEMA),
            ("action", ACTION_SCHEMA),
        ] {
            let entry = &group[key];
            let env_json = serde_json::to_string_pretty(&entry["envelope"]).unwrap();
            let verified = verify_any_envelope_with_keys(&env_json, keys, &opts)
                .unwrap_or_else(|e| panic!("fixture '{section}.{key}' failed verification: {e}"));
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
                entry["canonical_json"].as_str().unwrap()
            );
            assert_eq!(
                hex::encode(Sha256::digest(&canon)),
                entry["canonical_sha256"].as_str().unwrap()
            );
            assert_eq!(
                hex::encode(Sha256::digest(&msg)),
                entry["signing_message_sha256"].as_str().unwrap()
            );
        }
    }

    // Verify P-384 receipt fixture
    let rcpt = &fixture["hybrid_p384_mldsa87"]["receipt"];
    let dev_p384_vk = decode_p384_verifying_key_b64(rcpt["device_p384_pubkey_b64"].as_str().unwrap()).unwrap();
    let wire: SignedActionReceiptWire = serde_json::from_value(rcpt["wire"].clone()).unwrap();
    let verified_rcpt = verify_action_receipt_p384(
        &wire,
        &dev_p384_vk,
        &ReceiptVerifyOptions {
            expected_org_id: Some("corp.example".into()),
            expected_device_id: Some("d-7f3a91c0".into()),
            expected_action_id: Some("act-20261220-00019".into()),
            expected_action_seq: Some(19),
        },
    )
    .expect("P-384 receipt fixture must verify");
    assert_eq!(verified_rcpt.schema, RECEIPT_SCHEMA);
    let rcpt_canon = canonical_json_bytes(verified_rcpt).unwrap();
    let rcpt_msg = receipt_signing_message(verified_rcpt).unwrap();
    assert_eq!(
        String::from_utf8(rcpt_canon.clone()).unwrap(),
        rcpt["canonical_json"].as_str().unwrap()
    );
    assert_eq!(
        hex::encode(Sha256::digest(&rcpt_canon)),
        rcpt["canonical_sha256"].as_str().unwrap()
    );
    assert_eq!(
        hex::encode(Sha256::digest(&rcpt_msg)),
        rcpt["signing_message_sha256"].as_str().unwrap()
    );

    // Verify P-384 bound payload v2 vector
    let d = FileDigest {
        size: 1,
        sha256_bytes: [0x42; 32],
        sha256_hex: String::new(),
        sha256_b64: String::new(),
        sha512_bytes: [0x55; 64],
        sha512_hex: String::new(),
        sha512_b64: String::new(),
    };
    let b = PayloadBinding::new(
        "{717a4105-a3d6-46e2-9e41-717a41050001}",
        "AMD64-Titanium",
        "Stable-Channel",
        "2026.12.05.0",
        Some("2026.12.04.0"),
    );
    let bound_sig_b64 = fixture["hybrid_p384_mldsa87"]["bound_payload_v2"]["signature_p384_b64"]
        .as_str()
        .unwrap();
    verify_bound_payload_p384(&p384_vk, &d, &b, bound_sig_b64).unwrap();
}
