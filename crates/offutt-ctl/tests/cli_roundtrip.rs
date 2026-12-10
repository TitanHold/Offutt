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
    bytes.extend(vec![0xA5u8; manifest_len as usize]);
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
    assert!(!run(&[
        "keygen",
        "--out-dir",
        s(&root.join("weak")),
        "--rsa-bits",
        "2048"
    ])
    .status
    .success());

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
    assert!(!publish(&payload, &["--metadata-size", "65536"])
        .status
        .success());

    // A non-CrAU file needs an explicit --metadata-size.
    let raw = root.join(format!("titaniumos-{VERSION}-raw.bin"));
    fs::write(&raw, b"not a CrAU payload").unwrap();
    assert!(!publish(&raw, &[]).status.success());

    // Happy path: metadata size is derived from the CrAU header (24 + 100).
    let out = publish(&payload, &[]);
    assert!(
        out.status.success(),
        "publish failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        storage.join(&payload_name).is_file(),
        "payload not copied to storage"
    );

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
    assert!(
        inspect.contains(VERSION),
        "inspect output lacks version:\n{inspect}"
    );

    // Pull the payload signatures out of the signed catalog.
    let envelope: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&catalog).unwrap()).unwrap();
    let inner: serde_json::Value =
        serde_json::from_str(envelope["catalog_json"].as_str().unwrap()).unwrap();
    let full = &inner["channels"]["alpha"]["releases"][VERSION]["full_payload"];
    assert_eq!(full["metadata_size"].as_u64(), Some(124));
    let meta_sig = full["metadata_signature_rsa"].as_str().unwrap().to_string();
    let ed_sig = full["payload_signature_ed25519"]
        .as_str()
        .unwrap()
        .to_string();
    let ml_sig = full["payload_signature_ml_dsa_87"]
        .as_str()
        .unwrap()
        .to_string();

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
    assert!(
        !verify(&stored, &["--channel", "stable", "--version", VERSION])
            .status
            .success()
    );
    assert!(!verify(
        &stored,
        &["--channel", "alpha", "--version", "2099.01.01.0"]
    )
    .status
    .success());
    assert!(!verify(&stored, &["--channel", "alpha"]).status.success());

    // refresh-catalog bumps the epoch and keeps the catalog verifiable.
    let epoch_of = |path: &Path| {
        let env: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
        let inner: serde_json::Value =
            serde_json::from_str(env["catalog_json"].as_str().unwrap()).unwrap();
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
