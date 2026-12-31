//! End-to-end `offutt-ctl` round trip through the real binary:
//! keygen -> init-catalog -> publish -> verify-catalog -> inspect -> verify-payload,
//! plus the metadata-size and tamper failure paths.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const VERSION: &str = "2026.12.10.1";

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

/// Minimal CrAU v2 payload: 24-byte header, `manifest_len` manifest bytes,
/// then a body. Metadata size is 24 + manifest_len.
fn write_crau(path: &Path, manifest_len: u64, body: &[u8]) {
    let mut bytes = b"CrAU".to_vec();
    bytes.extend_from_slice(&2u64.to_be_bytes());
    bytes.extend_from_slice(&manifest_len.to_be_bytes());
    bytes.extend_from_slice(&0u32.to_be_bytes());
    bytes.extend(vec![
        0xA5u8;
        usize::try_from(manifest_len).expect("manifest_len fits usize")
    ]);
    bytes.extend_from_slice(body);
    fs::write(path, bytes).unwrap();
}

struct Tmp(PathBuf);
impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn keygen_publish_verify_roundtrip_and_failure_paths() {
    let root = std::env::temp_dir().join(format!("offutt-ctl-cli-{}", std::process::id()));
    let _guard = Tmp(root.clone());
    fs::create_dir_all(&root).unwrap();
    let keys = root.join("keys");
    let storage = root.join("payloads");
    let catalog = root.join("catalog.json");

    ok(&["keygen", "--out-dir", s(&keys), "--rsa-bits", "4096"]);
    let rsa_key = keys.join("update-payload-key.pem");
    let rsa_pub = keys.join("update-payload-key.pub.pem");
    let ed_key = keys.join("offutt-ed25519.key");
    let ed_pub = keys.join("offutt-ed25519.pub");
    let ml_key = keys.join("offutt-mldsa87.key");
    let ml_pub = keys.join("offutt-mldsa87.pub");
    for k in [&rsa_key, &rsa_pub, &ed_key, &ed_pub, &ml_key, &ml_pub] {
        assert!(k.is_file(), "missing {}", k.display());
    }

    // RSA keys below 4096 bits are refused.
    assert!(
        !run(&["keygen", "--out-dir", s(&root.join("weak")), "--rsa-bits", "2048"])
            .status
            .success()
    );

    ok(&[
        "init-catalog",
        "--ed25519-key",
        s(&ed_key),
        "--mldsa87-key",
        s(&ml_key),
        "--mldsa87-pubkey",
        s(&ml_pub),
        "--rsa-pubkey",
        s(&rsa_pub),
        "--out",
        s(&catalog),
    ]);

    let payload_name = format!("titaniumos-{VERSION}-full.bin");
    let payload = root.join(&payload_name);
    write_crau(&payload, 100, b"rootfs-and-kernel-operations");

    let publish = |file: &Path, extra: &[&str]| {
        let mut args = vec![
            "publish",
            "--catalog",
            s(&catalog),
            "--channel",
            "alpha",
            "--version",
            VERSION,
            "--file",
            s(file),
            "--rsa-key",
            s(&rsa_key),
            "--ed25519-key",
            s(&ed_key),
            "--mldsa87-key",
            s(&ml_key),
            "--mldsa87-pubkey",
            s(&ml_pub),
            "--storage-dir",
            s(&storage),
        ];
        args.extend_from_slice(extra);
        run(&args)
    };

    // A --metadata-size that disagrees with the CrAU header is refused.
    assert!(!publish(&payload, &["--metadata-size", "65536"]).status.success());

    // A non-CrAU file needs an explicit --metadata-size.
    let raw = root.join(format!("titaniumos-{VERSION}-raw.bin"));
    fs::write(&raw, b"not a CrAU payload").unwrap();
    assert!(!publish(&raw, &[]).status.success());

    // A publish that fails catalog validation (latest_version < min_allowed_version)
    // must not leave an orphaned payload file in --storage-dir.
    assert!(!publish(&payload, &["--min-version", "2099.01.01.0"]).status.success());
    assert!(
        !storage.join(&payload_name).exists(),
        "failed publish must not copy payload into storage_dir"
    );

    // Happy path: metadata size is derived from the CrAU header (24 + 100).
    let out = publish(&payload, &[]);
    assert!(
        out.status.success(),
        "publish failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(storage.join(&payload_name).is_file(), "payload not copied to storage");

    ok(&[
        "verify-catalog",
        "--catalog",
        s(&catalog),
        "--pubkey",
        s(&ed_pub),
        "--mldsa87-pubkey",
        s(&ml_pub),
    ]);
    let inspect = ok(&["inspect", "--catalog", s(&catalog)]);
    assert!(inspect.contains(VERSION), "inspect output lacks version:\n{inspect}");

    // Pull the payload signatures out of the signed catalog.
    let envelope: serde_json::Value = serde_json::from_str(&fs::read_to_string(&catalog).unwrap()).unwrap();
    let inner: serde_json::Value = serde_json::from_str(envelope["catalog_json"].as_str().unwrap()).unwrap();
    let full = &inner["channels"]["alpha"]["releases"][VERSION]["full_payload"];
    assert_eq!(full["metadata_size"].as_u64(), Some(124));
    let meta_sig = full["metadata_signature_rsa"].as_str().unwrap().to_string();
    let ed_sig = full["payload_signature_ed25519"].as_str().unwrap().to_string();
    let ml_sig = full["payload_signature_ml_dsa_87"].as_str().unwrap().to_string();

    let verify = |file: &Path, binding: &[&str]| {
        let mut args = vec![
            "verify-payload",
            "--file",
            s(file),
            "--rsa-pubkey",
            s(&rsa_pub),
            "--ed25519-pubkey",
            s(&ed_pub),
            "--mldsa87-pubkey",
            s(&ml_pub),
            "--metadata-sig",
            &meta_sig,
            "--payload-sig",
            &ed_sig,
            "--mldsa87-sig",
            &ml_sig,
        ];
        args.extend_from_slice(binding);
        run(&args)
    };
    let bound = ["--channel", "alpha", "--version", VERSION];
    let good = verify(&storage.join(&payload_name), &bound);
    assert!(
        good.status.success(),
        "verify-payload failed: {}",
        String::from_utf8_lossy(&good.stderr)
    );

    // One flipped body byte must fail verification.
    let mut tampered = fs::read(&payload).unwrap();
    let last = tampered.len() - 1;
    tampered[last] ^= 0x01;
    let tampered_path = root.join("tampered.bin");
    fs::write(&tampered_path, tampered).unwrap();
    assert!(!verify(&tampered_path, &bound).status.success());

    // Published signatures are v2 (bound): they must not verify as unbound v1
    // signatures, nor under a different channel or version.
    let stored = storage.join(&payload_name);
    assert!(!verify(&stored, &[]).status.success());
    assert!(!verify(&stored, &["--channel", "stable", "--version", VERSION])
        .status
        .success());
    assert!(!verify(&stored, &["--channel", "alpha", "--version", "2099.01.01.0"])
        .status
        .success());
    assert!(!verify(&stored, &["--channel", "alpha"]).status.success());

    // refresh-catalog bumps the epoch and keeps the catalog verifiable.
    let epoch_of = |path: &Path| {
        let env: serde_json::Value = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
        let inner: serde_json::Value = serde_json::from_str(env["catalog_json"].as_str().unwrap()).unwrap();
        inner["epoch"].as_u64().unwrap()
    };
    let before = epoch_of(&catalog);
    ok(&[
        "refresh-catalog",
        "--catalog",
        s(&catalog),
        "--ed25519-key",
        s(&ed_key),
        "--mldsa87-key",
        s(&ml_key),
        "--mldsa87-pubkey",
        s(&ml_pub),
        "--ttl-hours",
        "24",
    ]);
    assert_eq!(epoch_of(&catalog), before + 1);
    ok(&[
        "verify-catalog",
        "--catalog",
        s(&catalog),
        "--pubkey",
        s(&ed_pub),
        "--mldsa87-pubkey",
        s(&ml_pub),
    ]);
}

struct TestCtrRng {
    state: [u8; 32],
    counter: u64,
}

impl TestCtrRng {
    fn new(seed: &[u8]) -> Self {
        use rsa::sha2::{Digest, Sha256};
        Self {
            state: Sha256::digest(seed).into(),
            counter: 0,
        }
    }
}

impl rsa::rand_core::TryRng for TestCtrRng {
    type Error = std::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut buf = [0u8; 4];
        self.try_fill_bytes(&mut buf)?;
        Ok(u32::from_le_bytes(buf))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut buf = [0u8; 8];
        self.try_fill_bytes(&mut buf)?;
        Ok(u64::from_le_bytes(buf))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        use rsa::sha2::{Digest, Sha256};
        for chunk in dst.chunks_mut(32) {
            let mut hasher = Sha256::new();
            hasher.update(self.state);
            hasher.update(self.counter.to_le_bytes());
            self.counter += 1;
            let block: [u8; 32] = hasher.finalize().into();
            chunk.copy_from_slice(&block[..chunk.len()]);
        }
        Ok(())
    }
}

impl rsa::rand_core::TryCryptoRng for TestCtrRng {}

#[test]
fn publish_sign_and_verify_reject_2048_bit_rsa_keys() {
    use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding};

    let root = std::env::temp_dir().join(format!("offutt-ctl-rsa2048-{}", std::process::id()));
    let _guard = Tmp(root.clone());
    fs::create_dir_all(&root).unwrap();
    let keys = root.join("keys");
    let catalog = root.join("catalog.json");

    ok(&["keygen", "--out-dir", s(&keys), "--rsa-bits", "4096"]);
    let rsa4096_key = keys.join("update-payload-key.pem");
    let rsa4096_pub = keys.join("update-payload-key.pub.pem");
    let ed_key = keys.join("offutt-ed25519.key");
    let ed_pub = keys.join("offutt-ed25519.pub");
    let ml_key = keys.join("offutt-mldsa87.key");
    let ml_pub = keys.join("offutt-mldsa87.pub");

    let mut rng = TestCtrRng::new(b"offutt-cli-2048-bit-negative-test");
    let rsa2048_sk = rsa::PrivateKey::new(&mut rng, 2048).unwrap();
    let rsa2048_pk = rsa2048_sk.to_public_key();
    let rsa2048_key_path = root.join("rsa2048.pem");
    let rsa2048_pub_path = root.join("rsa2048.pub.pem");
    fs::write(
        &rsa2048_key_path,
        rsa2048_sk.to_pkcs8_pem(LineEnding::LF).unwrap().as_bytes(),
    )
    .unwrap();
    fs::write(
        &rsa2048_pub_path,
        rsa2048_pk.to_public_key_pem(LineEnding::LF).unwrap().as_bytes(),
    )
    .unwrap();

    ok(&[
        "init-catalog",
        "--ed25519-key",
        s(&ed_key),
        "--mldsa87-key",
        s(&ml_key),
        "--mldsa87-pubkey",
        s(&ml_pub),
        "--rsa-pubkey",
        s(&rsa4096_pub),
        "--out",
        s(&catalog),
    ]);

    let payload = root.join(format!("titaniumos-{VERSION}-full.bin"));
    write_crau(&payload, 100, b"rsa2048-rejection-test-payload");

    // 1. `sign-payload` rejects a 2048-bit RSA private key.
    let sign_out = run(&[
        "sign-payload",
        "--file",
        s(&payload),
        "--rsa-key",
        s(&rsa2048_key_path),
        "--ed25519-key",
        s(&ed_key),
        "--mldsa87-key",
        s(&ml_key),
    ]);
    assert!(
        !sign_out.status.success(),
        "sign-payload unexpectedly accepted 2048-bit RSA key"
    );
    let sign_err = String::from_utf8_lossy(&sign_out.stderr);
    assert!(
        sign_err.contains("4096") || sign_err.contains("too small"),
        "unexpected sign-payload stderr: {sign_err}"
    );

    // 2. `publish` rejects a 2048-bit RSA private key.
    let pub_out = run(&[
        "publish",
        "--catalog",
        s(&catalog),
        "--channel",
        "alpha",
        "--version",
        VERSION,
        "--file",
        s(&payload),
        "--rsa-key",
        s(&rsa2048_key_path),
        "--ed25519-key",
        s(&ed_key),
        "--mldsa87-key",
        s(&ml_key),
        "--mldsa87-pubkey",
        s(&ml_pub),
    ]);
    assert!(
        !pub_out.status.success(),
        "publish unexpectedly accepted 2048-bit RSA key"
    );
    let pub_err = String::from_utf8_lossy(&pub_out.stderr);
    assert!(
        pub_err.contains("4096") || pub_err.contains("too small"),
        "unexpected publish stderr: {pub_err}"
    );

    // 3. `verify-payload` rejects a 2048-bit RSA public key even when valid
    //    Ed25519/ML-DSA-87 signatures exist.
    let valid_signed_json = ok(&[
        "sign-payload",
        "--file",
        s(&payload),
        "--rsa-key",
        s(&rsa4096_key),
        "--ed25519-key",
        s(&ed_key),
        "--mldsa87-key",
        s(&ml_key),
    ]);
    let summary: serde_json::Value = serde_json::from_str(&valid_signed_json).unwrap();
    let verify_out = run(&[
        "verify-payload",
        "--file",
        s(&payload),
        "--rsa-pubkey",
        s(&rsa2048_pub_path),
        "--ed25519-pubkey",
        s(&ed_pub),
        "--mldsa87-pubkey",
        s(&ml_pub),
        "--metadata-sig",
        summary["metadata_signature_rsa"].as_str().unwrap(),
        "--payload-sig",
        summary["payload_signature_ed25519"].as_str().unwrap(),
        "--mldsa87-sig",
        summary["payload_signature_ml_dsa_87"].as_str().unwrap(),
    ]);
    assert!(
        !verify_out.status.success(),
        "verify-payload unexpectedly accepted 2048-bit RSA public key"
    );
    let verify_err = String::from_utf8_lossy(&verify_out.stderr);
    assert!(
        verify_err.contains("4096") || verify_err.contains("too small"),
        "unexpected verify-payload stderr: {verify_err}"
    );
}

#[test]
fn p384_hybrid_and_pure_mldsa87_cli_roundtrips() {
    let root = std::env::temp_dir().join(format!("offutt-ctl-profiles-{}", std::process::id()));
    let _guard = Tmp(root.clone());
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();

    // 1. HybridP384MlDsa87 (--profile hybrid-p384-mldsa87) produces zero Ed25519 keys
    let p384_keys = root.join("p384-keys");
    let p384_storage = root.join("p384-payloads");
    let p384_catalog = root.join("p384-catalog.json");
    ok(&[
        "keygen",
        "--out-dir",
        s(&p384_keys),
        "--rsa-bits",
        "4096",
        "--profile",
        "hybrid-p384-mldsa87",
    ]);
    assert!(!p384_keys.join("offutt-ed25519.key").exists());
    assert!(!p384_keys.join("offutt-ed25519.pub").exists());

    let rsa_key = p384_keys.join("update-payload-key.pem");
    let rsa_pub = p384_keys.join("update-payload-key.pub.pem");
    let p384_key = p384_keys.join("offutt-p384.key");
    let p384_pub = p384_keys.join("offutt-p384.pub");
    let ml_key = p384_keys.join("offutt-mldsa87.key");
    let ml_pub = p384_keys.join("offutt-mldsa87.pub");

    ok(&[
        "init-catalog",
        "--profile",
        "hybrid-p384-mldsa87",
        "--p384-key",
        s(&p384_key),
        "--mldsa87-key",
        s(&ml_key),
        "--mldsa87-pubkey",
        s(&ml_pub),
        "--rsa-pubkey",
        s(&rsa_pub),
        "--out",
        s(&p384_catalog),
    ]);

    let payload_name = format!("titaniumos-{VERSION}-full.bin");
    let payload = root.join(&payload_name);
    write_crau(&payload, 64, b"p384-hybrid-payload-body");

    ok(&[
        "publish",
        "--catalog",
        s(&p384_catalog),
        "--channel",
        "stable",
        "--version",
        VERSION,
        "--file",
        s(&payload),
        "--rsa-key",
        s(&rsa_key),
        "--p384-key",
        s(&p384_key),
        "--mldsa87-key",
        s(&ml_key),
        "--mldsa87-pubkey",
        s(&ml_pub),
        "--storage-dir",
        s(&p384_storage),
    ]);

    let v_p384 = ok(&[
        "verify-catalog",
        "--catalog",
        s(&p384_catalog),
        "--p384-pubkey",
        s(&p384_pub),
        "--mldsa87-pubkey",
        s(&ml_pub),
        "--profile",
        "ecdsa-p384+mldsa87",
    ]);
    assert!(v_p384.contains("profile=hybrid_p384_mldsa87"));

    // Verify fails if policy requires pure-mldsa87
    assert!(!run(&[
        "verify-catalog",
        "--catalog",
        s(&p384_catalog),
        "--p384-pubkey",
        s(&p384_pub),
        "--mldsa87-pubkey",
        s(&ml_pub),
        "--profile",
        "pure-mldsa87",
    ])
    .status
    .success());

    let env_json: serde_json::Value = serde_json::from_str(&fs::read_to_string(&p384_catalog).unwrap()).unwrap();
    let inner: serde_json::Value = serde_json::from_str(env_json["catalog_json"].as_str().unwrap()).unwrap();
    let full = &inner["channels"]["stable"]["releases"][VERSION]["full_payload"];
    assert!(full.get("payload_signature_ed25519").is_none());
    ok(&[
        "verify-payload",
        "--file",
        s(&p384_storage.join(&payload_name)),
        "--rsa-pubkey",
        s(&rsa_pub),
        "--p384-pubkey",
        s(&p384_pub),
        "--mldsa87-pubkey",
        s(&ml_pub),
        "--metadata-sig",
        full["metadata_signature_rsa"].as_str().unwrap(),
        "--p384-sig",
        full["payload_signature_p384"].as_str().unwrap(),
        "--mldsa87-sig",
        full["payload_signature_ml_dsa_87"].as_str().unwrap(),
        "--channel",
        "stable",
        "--version",
        VERSION,
    ]);

    ok(&[
        "refresh-catalog",
        "--catalog",
        s(&p384_catalog),
        "--p384-key",
        s(&p384_key),
        "--mldsa87-key",
        s(&ml_key),
        "--mldsa87-pubkey",
        s(&ml_pub),
    ]);

    // 2. PureMlDsa87 (--profile pure-mldsa87) produces zero Ed25519/P-384 keys
    let pure_keys = root.join("pure-keys");
    let pure_storage = root.join("pure-payloads");
    let pure_catalog = root.join("pure-catalog.json");
    ok(&[
        "keygen",
        "--out-dir",
        s(&pure_keys),
        "--rsa-bits",
        "4096",
        "--profile",
        "pure-mldsa87",
    ]);
    assert!(!pure_keys.join("offutt-ed25519.key").exists());
    assert!(!pure_keys.join("offutt-p384.key").exists());

    let pure_rsa_key = pure_keys.join("update-payload-key.pem");
    let pure_rsa_pub = pure_keys.join("update-payload-key.pub.pem");
    let pure_ml_key = pure_keys.join("offutt-mldsa87.key");
    let pure_ml_pub = pure_keys.join("offutt-mldsa87.pub");

    ok(&[
        "init-catalog",
        "--profile",
        "mldsa87",
        "--mldsa87-key",
        s(&pure_ml_key),
        "--mldsa87-pubkey",
        s(&pure_ml_pub),
        "--rsa-pubkey",
        s(&pure_rsa_pub),
        "--out",
        s(&pure_catalog),
    ]);

    ok(&[
        "publish",
        "--catalog",
        s(&pure_catalog),
        "--channel",
        "stable",
        "--version",
        VERSION,
        "--file",
        s(&payload),
        "--rsa-key",
        s(&pure_rsa_key),
        "--mldsa87-key",
        s(&pure_ml_key),
        "--mldsa87-pubkey",
        s(&pure_ml_pub),
        "--storage-dir",
        s(&pure_storage),
    ]);

    let v_pure = ok(&[
        "verify-catalog",
        "--catalog",
        s(&pure_catalog),
        "--mldsa87-pubkey",
        s(&pure_ml_pub),
        "--profile",
        "pure-mldsa87",
    ]);
    assert!(v_pure.contains("profile=pure_mldsa87"));

    let pure_summary_raw = ok(&[
        "sign-payload",
        "--profile",
        "pure-mldsa87",
        "--file",
        s(&payload),
        "--rsa-key",
        s(&pure_rsa_key),
        "--mldsa87-key",
        s(&pure_ml_key),
    ]);
    let pure_summary: serde_json::Value = serde_json::from_str(&pure_summary_raw).unwrap();
    assert!(pure_summary.get("payload_signature_ed25519").is_none());
    assert!(pure_summary.get("payload_signature_p384").is_none());
    ok(&[
        "verify-payload",
        "--profile",
        "pure-mldsa87",
        "--file",
        s(&payload),
        "--rsa-pubkey",
        s(&pure_rsa_pub),
        "--mldsa87-pubkey",
        s(&pure_ml_pub),
        "--metadata-sig",
        pure_summary["metadata_signature_rsa"].as_str().unwrap(),
        "--mldsa87-sig",
        pure_summary["payload_signature_ml_dsa_87"].as_str().unwrap(),
    ]);
}
