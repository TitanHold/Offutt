//! End-to-end CLI roundtrip and negative security tests for `offutt-ctl`
//! enterprise subcommands: `ent-keygen`, `sign-enroll`, `sign-policy`,
//! `sign-action`, and `verify-envelope`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use offutt_core::crypto::{
    generate_p384_keypair, load_ed25519_verifying_key, load_mldsa87_public_key, load_p384_verifying_key,
    p384_pubkey_to_b64,
};
use offutt_core::enterprise::{ed25519_pubkey_to_b64, mldsa87_pubkey_to_b64, sign_action_receipt_p384};

fn corrupt_b64_preserving_len(b64: &str) -> String {
    let mut chars: Vec<char> = b64.chars().collect();
    chars[0] = if chars[0] == 'A' { 'B' } else { 'A' };
    chars.into_iter().collect()
}

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_offutt-ctl"))
}

fn run(args: &[&str]) -> Output {
    bin().args(args).output().expect("spawn offutt-ctl")
}

fn ok(args: &[&str]) -> String {
    let out = run(args);
    assert!(
        out.status.success(),
        "offutt-ctl {args:?} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn s(p: &Path) -> &str {
    p.to_str().expect("utf-8 path")
}

struct Tmp(PathBuf);
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn enterprise_cli_roundtrip_and_negative_security_paths() {
    let root = std::env::temp_dir().join(format!("offutt-ent-cli-{}", std::process::id()));
    let _guard = Tmp(root.clone());
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();

    let keys = root.join("org-keys");
    let pub_only = root.join("pub-only");
    let other_keys = root.join("other-keys");
    fs::create_dir_all(&pub_only).unwrap();

    // 1. Generate org authority keys (and a second unrelated keypair for mismatch tests)
    let keygen_out = ok(&["ent-keygen", "--out-dir", s(&keys)]);
    assert!(
        keygen_out.contains("key_id="),
        "missing key_id in output:\n{keygen_out}"
    );
    assert!(
        keygen_out.contains("pqc_key_id="),
        "missing pqc_key_id in output:\n{keygen_out}"
    );

    ok(&["ent-keygen", "--out-dir", s(&other_keys)]);

    // Copy ONLY public keys to pub_only to prove verify-envelope never touches private keys
    fs::copy(keys.join("org-ed25519.pub"), pub_only.join("org-ed25519.pub")).unwrap();
    fs::copy(keys.join("org-mldsa87.pub"), pub_only.join("org-mldsa87.pub")).unwrap();

    let ed_vk = load_ed25519_verifying_key(&pub_only.join("org-ed25519.pub")).unwrap();
    let pqc_pk = load_mldsa87_public_key(&pub_only.join("org-mldsa87.pub")).unwrap();

    // 2. Sign & verify enrollment envelope (`titanium-enroll-v1`)
    let enroll_in = root.join("enroll.json");
    let enroll_out = root.join("enroll.signed.json");
    let enroll_json = serde_json::json!({
        "schema": "titanium-enroll-v1",
        "org_id": "corp.example",
        "org_display_name": "Example Organization",
        "backend_mode": "synology_tier_a",
        "issued_at": "2026-12-20T08:00:00Z",
        "expires_at": "2027-01-20T08:00:00Z",
        "epoch": 1,
        "endpoints": {
            "policy_url": "https://fleet.nas.corp.internal/titaniumos/policies/",
            "actions_url": "https://fleet.nas.corp.internal/titaniumos/actions/",
            "offutt_mirror_url": "https://offutt.nas.corp.internal/",
            "oidc_issuer": "https://sso.nas.corp.internal/webman/sso",
            "oidc_client_id": "titaniumos-workstation",
            "ldaps_urls": ["ldaps://dir.nas.corp.internal:636"],
            "ldaps_schema": "ad_memberof",
            "ldaps_base_dn": "DC=corp,DC=internal",
            "ad_nested_groups": true,
            "syslog_tls_host": "log.nas.corp.internal:6514",
            "telemetry_api_url": null
        },
        "trust_anchors": {
            "org_ed25519_pubkey_b64": ed25519_pubkey_to_b64(&ed_vk),
            "org_mldsa87_pubkey_b64": mldsa87_pubkey_to_b64(&pqc_pk),
            "org_tls_ca_pem_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "offutt_ed25519_pubkey_b64": null,
            "offutt_mldsa87_pubkey_b64": null
        },
        "device_pin": {
            "allow_re_enroll_same_org": true,
            "require_tpm_ek_attestation": true,
            "require_chaps_mtls": true
        }
    });
    fs::write(&enroll_in, serde_json::to_string_pretty(&enroll_json).unwrap()).unwrap();

    ok(&[
        "sign-enroll",
        "--in",
        s(&enroll_in),
        "--out",
        s(&enroll_out),
        "--keys",
        s(&keys),
        "--ttl-hours",
        "720",
    ]);
    let v_enroll = ok(&[
        "verify-envelope",
        "--in",
        s(&enroll_out),
        "--keys",
        s(&pub_only),
        "--expected-org",
        "corp.example",
        "--min-epoch",
        "1",
    ]);
    assert!(v_enroll.contains("schema=titanium-enroll-v1"));

    // 3. Sign & verify policy envelope (`titanium-policy-v1`)
    let policy_in = root.join("policy.json");
    let policy_out = root.join("policy.signed.json");
    let policy_json = serde_json::json!({
        "schema": "titanium-policy-v1",
        "org_id": "corp.example",
        "scope": "device_group:workstations",
        "policy_epoch": 1,
        "issued_at": "2026-12-20T08:00:00Z",
        "expires_at": "2026-12-27T08:00:00Z",
        "auth": {
            "session_modes_allowed": ["persistent", "ephemeral", "managed_guest"],
            "offline_lease_ttl_hours": 168,
            "min_password_length": 14,
            "allow_pin_unlock": true,
            "pin_min_length": 6,
            "idle_lock_seconds": 300,
            "kiosk_pwa": null
        },
        "network_onc": {
            "org_ca_pem_b64": null,
            "doh_mode": "secure",
            "doh_templates": "https://dns.quad9.net/dns-query",
            "wifi_8021x": {
                "ssid": "Corp-Enterprise",
                "eap": "EAP-TLS",
                "use_chaps_system_cert": true,
                "server_ca_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
            },
            "tunnel": {
                "mode": "none",
                "warp_org": null,
                "wireguard_endpoint": null
            },
            "allowed_enterprise_cidrs": ["10.20.0.10/32"]
        },
        "browser_policy": {
            "ExtensionInstallAllowlist": [],
            "PrintingEnabled": false,
            "VideoCaptureAllowed": false,
            "AudioCaptureAllowed": false,
            "BookmarkBarEnabled": true
        },
        "usbguard_allowlist_rules": [
            "allow id 1050:0407 serial \"*\" name \"YubiKey\" with-interface 03:00:*"
        ],
        "offutt": {
            "mirror_url": "https://offutt.nas.corp.internal/",
            "channel": "stable",
            "target_version_prefix": "2027.01.",
            "min_allowed_version": "2026.12.15.4",
            "scatter_max_days": 3,
            "maintenance_window_utc": "02:00-06:00"
        },
        "telemetry": {
            "tier": "security_audit",
            "heartbeat_interval_seconds": 900,
            "syslog_tls_enabled": true
        }
    });
    fs::write(&policy_in, serde_json::to_string_pretty(&policy_json).unwrap()).unwrap();

    // Unbounded TTL (> 30 days = 720h) must be refused by sign-policy
    assert!(!run(&[
        "sign-policy",
        "--in",
        s(&policy_in),
        "--out",
        s(&policy_out),
        "--epoch",
        "42",
        "--ttl-hours",
        "9999",
        "--keys",
        s(&keys),
    ])
    .status
    .success());

    ok(&[
        "sign-policy",
        "--in",
        s(&policy_in),
        "--out",
        s(&policy_out),
        "--epoch",
        "42",
        "--ttl-hours",
        "168",
        "--keys",
        s(&keys),
    ]);
    let v_policy = ok(&[
        "verify-envelope",
        "--in",
        s(&policy_out),
        "--keys",
        s(&pub_only),
        "--min-epoch",
        "42",
    ]);
    assert!(v_policy.contains("policy_epoch=42"));

    // Epoch regression check fails
    assert!(!run(&[
        "verify-envelope",
        "--in",
        s(&policy_out),
        "--keys",
        s(&pub_only),
        "--min-epoch",
        "43",
    ])
    .status
    .success());

    // 4. Sign & verify bounded lifecycle action (`titanium-action-v1`)
    let ek_hex = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let action_out = root.join("act-19.signed.json");

    // Unknown / arbitrary shell action must fail CLI parse immediately
    assert!(!run(&[
        "sign-action",
        "--org",
        "corp.example",
        "--device-id",
        "d-7f3a91c0",
        "--tpm-ek-sha256",
        ek_hex,
        "--seq",
        "19",
        "--action",
        "EXEC_SHELL",
        "--ttl-minutes",
        "60",
        "--keys",
        s(&keys),
        "--out",
        s(&action_out),
    ])
    .status
    .success());

    // Unbounded action TTL (> 7 days = 10080 minutes) must be refused
    assert!(!run(&[
        "sign-action",
        "--org",
        "corp.example",
        "--device-id",
        "d-7f3a91c0",
        "--tpm-ek-sha256",
        ek_hex,
        "--seq",
        "19",
        "--action",
        "REVOKE_AUTH_LEASE",
        "--ttl-minutes",
        "20000",
        "--keys",
        s(&keys),
        "--out",
        s(&action_out),
    ])
    .status
    .success());

    ok(&[
        "sign-action",
        "--org",
        "corp.example",
        "--device-id",
        "d-7f3a91c0",
        "--tpm-ek-sha256",
        ek_hex,
        "--seq",
        "19",
        "--action",
        "REVOKE_AUTH_LEASE",
        "--reason",
        "offboarding_ticket_418",
        "--grace-seconds",
        "0",
        "--ttl-minutes",
        "60",
        "--keys",
        s(&keys),
        "--out",
        s(&action_out),
    ]);
    let v_action = ok(&[
        "verify-envelope",
        "--in",
        s(&action_out),
        "--keys",
        s(&pub_only),
        "--expected-org",
        "corp.example",
        "--expected-device-id",
        "d-7f3a91c0",
        "--expected-tpm-ek",
        ek_hex,
        "--last-action-seq",
        "18",
    ]);
    assert!(v_action.contains("action=REVOKE_AUTH_LEASE"));

    // Action replay (last_action_seq == 19) must fail
    assert!(!run(&[
        "verify-envelope",
        "--in",
        s(&action_out),
        "--keys",
        s(&pub_only),
        "--last-action-seq",
        "19",
    ])
    .status
    .success());

    // 4b. Verify device-signed titanium-receipt-v1 via offutt-ctl verify-receipt
    let dev_sk = ed25519_dalek::SigningKey::from_bytes(&[0x42u8; 32]);
    let dev_pk_b64 = offutt_core::enterprise::ed25519_pubkey_to_b64(&dev_sk.verifying_key());
    let rcpt = offutt_core::enterprise::ActionReceipt {
        schema: offutt_core::enterprise::RECEIPT_SCHEMA.into(),
        org_id: "corp.example".into(),
        device_id: "d-7f3a91c0".into(),
        action_id: "act-20261220-00019".into(),
        action_seq: 19,
        action: offutt_core::enterprise::LifecycleAction::RevokeAuthLease,
        status: offutt_core::enterprise::ActionStatus::Executed,
        completed_at: chrono::DateTime::parse_from_rfc3339("2026-12-20T12:30:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc),
    };
    let rcpt_wire = offutt_core::enterprise::sign_action_receipt(&rcpt, &dev_sk).unwrap();
    let rcpt_path = root.join("receipt.signed.json");
    fs::write(&rcpt_path, serde_json::to_vec_pretty(&rcpt_wire).unwrap()).unwrap();
    let v_rcpt = ok(&[
        "verify-receipt",
        "--in",
        s(&rcpt_path),
        "--device-pubkey",
        &dev_pk_b64,
        "--expected-org",
        "corp.example",
        "--expected-device-id",
        "d-7f3a91c0",
        "--expected-action-id",
        "act-20261220-00019",
        "--expected-seq",
        "19",
    ]);
    assert!(v_rcpt.contains("Receipt OK: schema=titanium-receipt-v1"));
    assert!(!run(&[
        "verify-receipt",
        "--in",
        s(&rcpt_path),
        "--device-pubkey",
        &dev_pk_b64,
        "--expected-seq",
        "20",
    ])
    .status
    .success());

    // 5. Negative verification tests on signed policy JSON
    // 5a. Wrong verifying keys -> key_id/pqc_key_id mismatch
    assert!(
        !run(&["verify-envelope", "--in", s(&policy_out), "--keys", s(&other_keys)])
            .status
            .success()
    );

    // 5b. Tampered JSON payload
    let signed_raw = fs::read_to_string(&policy_out).unwrap();
    let tampered_path = root.join("policy.tampered.json");
    fs::write(
        &tampered_path,
        signed_raw.replace("\"policy_epoch\": 42", "\"policy_epoch\": 99"),
    )
    .unwrap();
    assert!(
        !run(&["verify-envelope", "--in", s(&tampered_path), "--keys", s(&pub_only)])
            .status
            .success()
    );

    // 5c. Single-signature downgrade: corrupt ML-DSA-87 only (Ed25519 still valid)
    let mut env_val: serde_json::Map<String, serde_json::Value> = serde_json::from_str(&signed_raw).unwrap();
    let orig_pqc = env_val["signature_ml_dsa_87_b64"].as_str().unwrap().to_string();
    env_val.insert(
        "signature_ml_dsa_87_b64".into(),
        serde_json::Value::String(corrupt_b64_preserving_len(&orig_pqc)),
    );
    let bad_pqc_path = root.join("policy.bad_pqc.json");
    fs::write(&bad_pqc_path, serde_json::to_string_pretty(&env_val).unwrap()).unwrap();
    assert!(
        !run(&["verify-envelope", "--in", s(&bad_pqc_path), "--keys", s(&pub_only)])
            .status
            .success()
    );

    // 5d. Single-signature downgrade: corrupt Ed25519 only (ML-DSA-87 still valid)
    let mut env_val2: serde_json::Map<String, serde_json::Value> = serde_json::from_str(&signed_raw).unwrap();
    let orig_ed = env_val2["signature_ed25519_b64"].as_str().unwrap().to_string();
    env_val2.insert(
        "signature_ed25519_b64".into(),
        serde_json::Value::String(corrupt_b64_preserving_len(&orig_ed)),
    );
    let bad_ed_path = root.join("policy.bad_ed.json");
    fs::write(&bad_ed_path, serde_json::to_string_pretty(&env_val2).unwrap()).unwrap();
    assert!(
        !run(&["verify-envelope", "--in", s(&bad_ed_path), "--keys", s(&pub_only)])
            .status
            .success()
    );

    // 5e. Single-signature downgrade: strip ML-DSA-87 field entirely
    let mut env_val3: serde_json::Map<String, serde_json::Value> = serde_json::from_str(&signed_raw).unwrap();
    env_val3.remove("signature_ml_dsa_87_b64");
    let stripped_pqc_path = root.join("policy.no_pqc.json");
    fs::write(&stripped_pqc_path, serde_json::to_string_pretty(&env_val3).unwrap()).unwrap();
    assert!(
        !run(&["verify-envelope", "--in", s(&stripped_pqc_path), "--keys", s(&pub_only)])
            .status
            .success()
    );

    // 5e. Expired envelope fails by default and succeeds with --allow-expired
    let mut expired_policy = policy_json.clone();
    expired_policy["issued_at"] = serde_json::json!("2025-01-01T00:00:00Z");
    expired_policy["expires_at"] = serde_json::json!("2025-01-08T00:00:00Z");
    let expired_in = root.join("policy.expired.in.json");
    let expired_out = root.join("policy.expired.signed.json");
    fs::write(&expired_in, serde_json::to_string_pretty(&expired_policy).unwrap()).unwrap();
    ok(&[
        "sign-policy",
        "--in",
        s(&expired_in),
        "--out",
        s(&expired_out),
        "--keys",
        s(&keys),
    ]);
    assert!(
        !run(&["verify-envelope", "--in", s(&expired_out), "--keys", s(&pub_only)])
            .status
            .success()
    );
    ok(&[
        "verify-envelope",
        "--in",
        s(&expired_out),
        "--keys",
        s(&pub_only),
        "--allow-expired",
    ]);

    // 6. Duplicate JSON keys in unsigned input are rejected by sign-enroll and sign-policy
    let dup_enroll_in = root.join("enroll.dup.json");
    let dup_enroll_raw = serde_json::to_string_pretty(&enroll_json).unwrap().replace(
        "\"org_id\": \"corp.example\",",
        "\"org_id\": \"corp.example\",\n  \"org_id\": \"evil.example\",",
    );
    fs::write(&dup_enroll_in, dup_enroll_raw).unwrap();
    assert!(!run(&[
        "sign-enroll",
        "--in",
        s(&dup_enroll_in),
        "--out",
        s(&root.join("enroll.dup.signed.json")),
        "--keys",
        s(&keys),
    ])
    .status
    .success());

    let dup_policy_in = root.join("policy.dup.json");
    let dup_policy_raw = serde_json::to_string_pretty(&policy_json).unwrap().replace(
        "\"PrintingEnabled\": false,",
        "\"PrintingEnabled\": false,\n    \"PrintingEnabled\": true,",
    );
    fs::write(&dup_policy_in, dup_policy_raw).unwrap();
    assert!(!run(&[
        "sign-policy",
        "--in",
        s(&dup_policy_in),
        "--out",
        s(&root.join("policy.dup.signed.json")),
        "--keys",
        s(&keys),
    ])
    .status
    .success());
}

#[test]
fn enterprise_cli_p384_hybrid_and_pure_mldsa87_roundtrip() {
    let root = std::env::temp_dir().join(format!("offutt-ent-profiles-cli-{}", std::process::id()));
    let _guard = Tmp(root.clone());
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();

    // 1. HybridP384MlDsa87 org keys (zero Ed25519 keys on disk)
    let p384_keys = root.join("p384-org-keys");
    ok(&[
        "ent-keygen",
        "--out-dir",
        s(&p384_keys),
        "--profile",
        "hybrid-p384-mldsa87",
    ]);
    assert!(!p384_keys.join("org-ed25519.key").exists());
    assert!(p384_keys.join("org-p384.pub").is_file());
    assert!(p384_keys.join("org-mldsa87.pub").is_file());

    let p384_vk = load_p384_verifying_key(&p384_keys.join("org-p384.pub")).unwrap();
    let pqc_pk = load_mldsa87_public_key(&p384_keys.join("org-mldsa87.pub")).unwrap();

    let enroll_in = root.join("p384-enroll.json");
    let enroll_out = root.join("p384-enroll.signed.json");
    let enroll_json = serde_json::json!({
        "schema": "titanium-enroll-v1",
        "org_id": "corp.example",
        "org_display_name": "Example Organization",
        "backend_mode": "synology_tier_a",
        "issued_at": "2026-12-20T08:00:00Z",
        "expires_at": "2027-01-20T08:00:00Z",
        "epoch": 1,
        "endpoints": {
            "policy_url": "https://fleet.nas.corp.internal/titaniumos/policies/"
        },
        "trust_anchors": {
            "org_p384_pubkey_b64": p384_pubkey_to_b64(&p384_vk),
            "org_mldsa87_pubkey_b64": mldsa87_pubkey_to_b64(&pqc_pk),
            "org_tls_ca_pem_sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        },
        "device_pin": {
            "allow_re_enroll_same_org": true,
            "require_tpm_ek_attestation": true,
            "require_chaps_mtls": true
        }
    });
    fs::write(&enroll_in, serde_json::to_string_pretty(&enroll_json).unwrap()).unwrap();
    ok(&[
        "sign-enroll",
        "--in",
        s(&enroll_in),
        "--out",
        s(&enroll_out),
        "--keys",
        s(&p384_keys),
        "--ttl-hours",
        "720",
    ]);
    let v_p384 = ok(&[
        "verify-envelope",
        "--in",
        s(&enroll_out),
        "--keys",
        s(&p384_keys),
        "--profile",
        "hybrid-p384-mldsa87",
    ]);
    assert!(v_p384.contains("profile=hybrid_p384_mldsa87"));
    assert!(!run(&[
        "verify-envelope",
        "--in",
        s(&enroll_out),
        "--keys",
        s(&p384_keys),
        "--profile",
        "pure-mldsa87",
    ])
    .status
    .success());

    // 2. PureMlDsa87 org keys (zero classical keys on disk)
    let pure_keys = root.join("pure-org-keys");
    ok(&["ent-keygen", "--out-dir", s(&pure_keys), "--profile", "pure-mldsa87"]);
    assert!(!pure_keys.join("org-ed25519.key").exists());
    assert!(!pure_keys.join("org-p384.key").exists());

    let pure_action_out = root.join("pure-act.signed.json");
    ok(&[
        "sign-action",
        "--org",
        "corp.example",
        "--device-id",
        "d-7f3a91c0",
        "--tpm-ek-sha256",
        "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        "--seq",
        "21",
        "--action",
        "FORCE_OTA_CHECK",
        "--ttl-minutes",
        "60",
        "--keys",
        s(&pure_keys),
        "--out",
        s(&pure_action_out),
    ]);
    let v_pure = ok(&[
        "verify-envelope",
        "--in",
        s(&pure_action_out),
        "--keys",
        s(&pure_keys),
        "--profile",
        "pure-mldsa87",
        "--last-action-seq",
        "20",
    ]);
    assert!(v_pure.contains("profile=pure_mldsa87"));

    // 3. P-384 device receipt verification via `verify-receipt`
    let (dev_p384_sk, dev_p384_vk) = generate_p384_keypair();
    let dev_p384_b64 = p384_pubkey_to_b64(&dev_p384_vk);
    let rcpt = offutt_core::enterprise::ActionReceipt {
        schema: offutt_core::enterprise::RECEIPT_SCHEMA.into(),
        org_id: "corp.example".into(),
        device_id: "d-7f3a91c0".into(),
        action_id: "act-20261220-00021".into(),
        action_seq: 21,
        action: offutt_core::enterprise::LifecycleAction::ForceOtaCheck,
        status: offutt_core::enterprise::ActionStatus::Executed,
        completed_at: chrono::DateTime::parse_from_rfc3339("2026-12-20T12:30:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc),
    };
    let rcpt_wire = sign_action_receipt_p384(&rcpt, &dev_p384_sk).unwrap();
    let rcpt_path = root.join("p384-receipt.signed.json");
    fs::write(&rcpt_path, serde_json::to_vec_pretty(&rcpt_wire).unwrap()).unwrap();
    let v_rcpt = ok(&[
        "verify-receipt",
        "--in",
        s(&rcpt_path),
        "--device-pubkey",
        &dev_p384_b64,
        "--expected-org",
        "corp.example",
        "--expected-seq",
        "21",
    ]);
    assert!(v_rcpt.contains("Receipt OK: schema=titanium-receipt-v1"));
}
