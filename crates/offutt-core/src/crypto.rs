use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::Path;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use ed25519_dalek::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey};
use ed25519_dalek::{Signature as Ed25519Signature, Signer, SigningKey, Verifier, VerifyingKey};
use fips204::ml_dsa_87;
use fips204::traits::{SerDes, Signer as MlDsaSigner, Verifier as MlDsaVerifier};
use rand::rngs::OsRng;
use rsa::pkcs1::{DecodeRsaPrivateKey, DecodeRsaPublicKey};
use rsa::pkcs8::LineEnding;
use rsa::{Pkcs1v15Sign, RsaPrivateKey, RsaPublicKey};
use sha2::{Digest, Sha256, Sha512};

use crate::error::{OffuttError, Result};

const PAYLOAD_SIG_DOMAIN: &[u8] = b"offutt-payload-v1:";
const PAYLOAD_PQC_SIG_DOMAIN: &[u8] = b"offutt-payload-pqc-v1:";
pub const CATALOG_MLDSA_CONTEXT: &[u8] = b"offutt-catalog-v2";
pub const PAYLOAD_MLDSA_CONTEXT: &[u8] = b"offutt-payload-pqc-v1";

const MLDSA87_PRIV_BEGIN: &str = "-----BEGIN OFFUTT ML-DSA-87 PRIVATE KEY-----";
const MLDSA87_PRIV_END: &str = "-----END OFFUTT ML-DSA-87 PRIVATE KEY-----";
const MLDSA87_PUB_BEGIN: &str = "-----BEGIN OFFUTT ML-DSA-87 PUBLIC KEY-----";
const MLDSA87_PUB_END: &str = "-----END OFFUTT ML-DSA-87 PUBLIC KEY-----";

#[derive(Debug, Clone)]
pub struct FileDigest {
    pub size: u64,
    pub sha256_bytes: [u8; 32],
    pub sha256_hex: String,
    pub sha256_b64: String,
    pub sha512_bytes: [u8; 64],
    pub sha512_hex: String,
    pub sha512_b64: String,
}

pub fn generate_ed25519_keypair() -> (SigningKey, VerifyingKey) {
    let mut csprng = OsRng;
    let signing_key = SigningKey::generate(&mut csprng);
    let verifying_key = signing_key.verifying_key();
    (signing_key, verifying_key)
}

pub fn save_ed25519_keys(
    signing_key: &SigningKey,
    private_path: &Path,
    public_path: &Path,
) -> Result<()> {
    let priv_pem = signing_key
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|e| OffuttError::Crypto(format!("failed to encode Ed25519 private key: {e}")))?;
    let pub_pem = signing_key
        .verifying_key()
        .to_public_key_pem(LineEnding::LF)
        .map_err(|e| OffuttError::Crypto(format!("failed to encode Ed25519 public key: {e}")))?;

    write_secret_file(private_path, priv_pem.as_bytes())?;
    write_public_file(public_path, pub_pem.as_bytes())?;
    Ok(())
}

pub fn load_ed25519_signing_key(path: &Path) -> Result<SigningKey> {
    let pem = fs::read_to_string(path)?;
    SigningKey::from_pkcs8_pem(&pem)
        .map_err(|e| OffuttError::Crypto(format!("failed to parse Ed25519 private key: {e}")))
}

pub fn load_ed25519_verifying_key(path: &Path) -> Result<VerifyingKey> {
    let pem = fs::read_to_string(path)?;
    VerifyingKey::from_public_key_pem(&pem)
        .map_err(|e| OffuttError::Crypto(format!("failed to parse Ed25519 public key: {e}")))
}

pub fn ed25519_key_id(verifying_key: &VerifyingKey) -> String {
    let digest = Sha256::digest(verifying_key.as_bytes());
    hex::encode(&digest[..8])
}

pub fn sign_ed25519_b64(signing_key: &SigningKey, data: &[u8]) -> String {
    let sig: Ed25519Signature = signing_key.sign(data);
    BASE64.encode(sig.to_bytes())
}

pub fn verify_ed25519_b64(
    verifying_key: &VerifyingKey,
    data: &[u8],
    signature_b64: &str,
) -> Result<()> {
    let raw = BASE64
        .decode(signature_b64.trim())
        .map_err(|e| OffuttError::InvalidSignature(format!("invalid base64 signature: {e}")))?;
    let sig = Ed25519Signature::from_slice(&raw)
        .map_err(|e| OffuttError::InvalidSignature(format!("invalid Ed25519 signature: {e}")))?;
    verifying_key
        .verify(data, &sig)
        .map_err(|e| OffuttError::InvalidSignature(format!("Ed25519 verification failed: {e}")))
}

// --- Post-Quantum NIST FIPS 204 ML-DSA-87 (Security Level 5) ---

pub fn generate_mldsa87_keypair() -> Result<(ml_dsa_87::PublicKey, ml_dsa_87::PrivateKey)> {
    ml_dsa_87::try_keygen()
        .map_err(|e| OffuttError::Crypto(format!("ML-DSA-87 keygen failed: {e}")))
}

pub fn save_mldsa87_keys(
    public_key: &ml_dsa_87::PublicKey,
    private_key: &ml_dsa_87::PrivateKey,
    private_path: &Path,
    public_path: &Path,
) -> Result<()> {
    let priv_bytes = private_key.clone().into_bytes();
    let pub_bytes = public_key.clone().into_bytes();
    let priv_armored = encode_armored_pem(MLDSA87_PRIV_BEGIN, MLDSA87_PRIV_END, &priv_bytes);
    let pub_armored = encode_armored_pem(MLDSA87_PUB_BEGIN, MLDSA87_PUB_END, &pub_bytes);

    write_secret_file(private_path, priv_armored.as_bytes())?;
    write_public_file(public_path, pub_armored.as_bytes())?;
    Ok(())
}

pub fn load_mldsa87_private_key(path: &Path) -> Result<ml_dsa_87::PrivateKey> {
    let pem = fs::read_to_string(path)?;
    let raw = decode_armored_pem(&pem, MLDSA87_PRIV_BEGIN, MLDSA87_PRIV_END)?;
    let arr: [u8; ml_dsa_87::SK_LEN] = raw.try_into().map_err(|_| {
        OffuttError::Crypto(format!(
            "invalid ML-DSA-87 private key length (expected {} bytes)",
            ml_dsa_87::SK_LEN
        ))
    })?;
    ml_dsa_87::PrivateKey::try_from_bytes(arr)
        .map_err(|e| OffuttError::Crypto(format!("failed to parse ML-DSA-87 private key: {e}")))
}

pub fn load_mldsa87_public_key(path: &Path) -> Result<ml_dsa_87::PublicKey> {
    let pem = fs::read_to_string(path)?;
    let raw = decode_armored_pem(&pem, MLDSA87_PUB_BEGIN, MLDSA87_PUB_END)?;
    let arr: [u8; ml_dsa_87::PK_LEN] = raw.try_into().map_err(|_| {
        OffuttError::Crypto(format!(
            "invalid ML-DSA-87 public key length (expected {} bytes)",
            ml_dsa_87::PK_LEN
        ))
    })?;
    ml_dsa_87::PublicKey::try_from_bytes(arr)
        .map_err(|e| OffuttError::Crypto(format!("failed to parse ML-DSA-87 public key: {e}")))
}

pub fn mldsa87_key_id(public_key: &ml_dsa_87::PublicKey) -> String {
    let digest = Sha256::digest(public_key.clone().into_bytes());
    hex::encode(&digest[..8])
}

pub fn sign_mldsa87_b64(
    private_key: &ml_dsa_87::PrivateKey,
    data: &[u8],
    context: &[u8],
) -> Result<String> {
    let sig = private_key
        .try_sign(data, context)
        .map_err(|e| OffuttError::Crypto(format!("ML-DSA-87 signing failed: {e}")))?;
    Ok(BASE64.encode(sig))
}

pub fn verify_mldsa87_b64(
    public_key: &ml_dsa_87::PublicKey,
    data: &[u8],
    context: &[u8],
    signature_b64: &str,
) -> Result<()> {
    let raw = BASE64.decode(signature_b64.trim()).map_err(|e| {
        OffuttError::InvalidSignature(format!("invalid ML-DSA-87 base64 signature: {e}"))
    })?;
    let sig: [u8; ml_dsa_87::SIG_LEN] = raw.try_into().map_err(|_| {
        OffuttError::InvalidSignature(format!(
            "invalid ML-DSA-87 signature length (expected {} bytes)",
            ml_dsa_87::SIG_LEN
        ))
    })?;
    if !public_key.verify(data, &sig, context) {
        return Err(OffuttError::InvalidSignature(
            "ML-DSA-87 verification failed".into(),
        ));
    }
    Ok(())
}

// --- RSA (ChromiumOS update_engine MetadataSignatureRsa compatibility) ---

pub fn generate_rsa_keypair(bits: usize) -> Result<(RsaPrivateKey, RsaPublicKey)> {
    // docs/PQC.md: RSA-4096 minimum for MetadataSignatureRsa; RSA-2048 is prohibited.
    if bits < 4096 {
        return Err(OffuttError::Crypto(format!(
            "RSA key size {bits} is too small; minimum is 4096 bits"
        )));
    }
    let mut rng = OsRng;
    let priv_key = RsaPrivateKey::new(&mut rng, bits)
        .map_err(|e| OffuttError::Crypto(format!("RSA keygen failed: {e}")))?;
    let pub_key = priv_key.to_public_key();
    Ok((priv_key, pub_key))
}

pub fn save_rsa_keys(
    private_key: &RsaPrivateKey,
    private_path: &Path,
    public_path: &Path,
) -> Result<()> {
    let priv_pem = private_key
        .to_pkcs8_pem(LineEnding::LF)
        .map_err(|e| OffuttError::Crypto(format!("failed to encode RSA private key: {e}")))?;
    let pub_pem = private_key
        .to_public_key()
        .to_public_key_pem(LineEnding::LF)
        .map_err(|e| OffuttError::Crypto(format!("failed to encode RSA public key: {e}")))?;

    write_secret_file(private_path, priv_pem.as_bytes())?;
    write_public_file(public_path, pub_pem.as_bytes())?;
    Ok(())
}

pub fn load_rsa_private_key(path: &Path) -> Result<RsaPrivateKey> {
    let pem = fs::read_to_string(path)?;
    RsaPrivateKey::from_pkcs8_pem(&pem)
        .or_else(|_| RsaPrivateKey::from_pkcs1_pem(&pem))
        .map_err(|e| OffuttError::Crypto(format!("failed to parse RSA private key: {e}")))
}

pub fn load_rsa_public_key(path: &Path) -> Result<RsaPublicKey> {
    let pem = fs::read_to_string(path)?;
    load_rsa_public_key_pem(&pem)
}

pub fn load_rsa_public_key_pem(pem: &str) -> Result<RsaPublicKey> {
    RsaPublicKey::from_public_key_pem(pem)
        .or_else(|_| RsaPublicKey::from_pkcs1_pem(pem))
        .map_err(|e| OffuttError::Crypto(format!("failed to parse RSA public key: {e}")))
}

pub fn sign_rsa_sha256_digest_b64(
    private_key: &RsaPrivateKey,
    sha256_digest: &[u8; 32],
) -> Result<String> {
    let sig = private_key
        .sign(Pkcs1v15Sign::new::<Sha256>(), sha256_digest)
        .map_err(|e| OffuttError::Crypto(format!("RSA signing failed: {e}")))?;
    Ok(BASE64.encode(sig))
}

pub fn verify_rsa_sha256_digest_b64(
    public_key: &RsaPublicKey,
    sha256_digest: &[u8; 32],
    signature_b64: &str,
) -> Result<()> {
    let sig = BASE64
        .decode(signature_b64.trim())
        .map_err(|e| OffuttError::InvalidSignature(format!("invalid RSA base64 signature: {e}")))?;
    public_key
        .verify(Pkcs1v15Sign::new::<Sha256>(), sha256_digest, &sig)
        .map_err(|e| OffuttError::InvalidSignature(format!("RSA verification failed: {e}")))
}

// --- Streaming SHA-256 + SHA-512 & Hybrid Payload Signatures ---

pub fn sha256_file(path: &Path) -> Result<FileDigest> {
    let mut file = File::open(path)?;
    let mut hasher256 = Sha256::new();
    let mut hasher512 = Sha512::new();
    let mut buf = [0u8; 64 * 1024];
    let mut size: u64 = 0;

    loop {
        let read = file.read(&mut buf)?;
        if read == 0 {
            break;
        }
        hasher256.update(&buf[..read]);
        hasher512.update(&buf[..read]);
        size = size
            .checked_add(read as u64)
            .ok_or_else(|| OffuttError::Crypto("file size overflow".into()))?;
    }

    let sha256_bytes: [u8; 32] = hasher256.finalize().into();
    let sha512_bytes: [u8; 64] = hasher512.finalize().into();
    Ok(FileDigest {
        size,
        sha256_bytes,
        sha256_hex: hex::encode(sha256_bytes),
        sha256_b64: BASE64.encode(sha256_bytes),
        sha512_bytes,
        sha512_hex: hex::encode(sha512_bytes),
        sha512_b64: BASE64.encode(sha512_bytes),
    })
}

/// Reads the ChromiumOS `CrAU` update payload header and returns the size of
/// the payload metadata (header + manifest) that `MetadataSignatureRsa` must
/// cover, matching update_engine's `PayloadMetadata::GetMetadataSize()`.
///
/// Returns `Ok(None)` when the file is not a `CrAU` payload.
pub fn crau_metadata_size(path: &Path) -> Result<Option<u64>> {
    let mut header = [0u8; 24];
    let mut f = File::open(path)?;
    let mut read = 0;
    while read < header.len() {
        let n = f.read(&mut header[read..])?;
        if n == 0 {
            break;
        }
        read += n;
    }
    if read < 20 || &header[..4] != b"CrAU" {
        return Ok(None);
    }
    let major = u64::from_be_bytes(header[4..12].try_into().expect("8 bytes"));
    let manifest_size = u64::from_be_bytes(header[12..20].try_into().expect("8 bytes"));
    let header_size: u64 = match major {
        1 => 20,
        2 => {
            if read < 24 {
                return Err(OffuttError::Crypto(
                    "truncated CrAU v2 payload header".into(),
                ));
            }
            24
        }
        other => {
            return Err(OffuttError::Crypto(format!(
                "unsupported CrAU payload major version {other}"
            )))
        }
    };
    let meta = header_size
        .checked_add(manifest_size)
        .ok_or_else(|| OffuttError::Crypto("CrAU manifest size overflows metadata size".into()))?;
    let file_len = fs::metadata(path)?.len();
    if meta > file_len {
        return Err(OffuttError::Crypto(format!(
            "CrAU metadata size {meta} exceeds payload length {file_len}"
        )));
    }
    Ok(Some(meta))
}

pub fn sha256_prefix(path: &Path, byte_len: u64) -> Result<[u8; 32]> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut remaining = byte_len;

    while remaining > 0 {
        let to_read = (remaining.min(buf.len() as u64)) as usize;
        let read = file.read(&mut buf[..to_read])?;
        if read == 0 {
            return Err(OffuttError::InvalidCatalog(format!(
                "metadata size ({byte_len} bytes) exceeds payload length"
            )));
        }
        hasher.update(&buf[..read]);
        remaining -= read as u64;
    }

    Ok(hasher.finalize().into())
}

pub fn payload_signing_message(digest: &FileDigest) -> Vec<u8> {
    let mut msg = Vec::with_capacity(PAYLOAD_SIG_DOMAIN.len() + 32 + 8);
    msg.extend_from_slice(PAYLOAD_SIG_DOMAIN);
    msg.extend_from_slice(&digest.sha256_bytes);
    msg.extend_from_slice(&digest.size.to_le_bytes());
    msg
}

pub fn payload_pqc_signing_message(digest: &FileDigest) -> Vec<u8> {
    let mut msg = Vec::with_capacity(PAYLOAD_PQC_SIG_DOMAIN.len() + 32 + 64 + 8);
    msg.extend_from_slice(PAYLOAD_PQC_SIG_DOMAIN);
    msg.extend_from_slice(&digest.sha256_bytes);
    msg.extend_from_slice(&digest.sha512_bytes);
    msg.extend_from_slice(&digest.size.to_le_bytes());
    msg
}

pub fn sign_payload_ed25519(signing_key: &SigningKey, digest: &FileDigest) -> String {
    let msg = payload_signing_message(digest);
    sign_ed25519_b64(signing_key, &msg)
}

pub fn verify_payload_ed25519(
    verifying_key: &VerifyingKey,
    digest: &FileDigest,
    signature_b64: &str,
) -> Result<()> {
    let msg = payload_signing_message(digest);
    verify_ed25519_b64(verifying_key, &msg, signature_b64)
}

pub fn sign_payload_mldsa87(
    private_key: &ml_dsa_87::PrivateKey,
    digest: &FileDigest,
) -> Result<String> {
    let msg = payload_pqc_signing_message(digest);
    sign_mldsa87_b64(private_key, &msg, PAYLOAD_MLDSA_CONTEXT)
}

pub fn verify_payload_mldsa87(
    public_key: &ml_dsa_87::PublicKey,
    digest: &FileDigest,
    signature_b64: &str,
) -> Result<()> {
    let msg = payload_pqc_signing_message(digest);
    verify_mldsa87_b64(public_key, &msg, PAYLOAD_MLDSA_CONTEXT, signature_b64)
}

fn encode_armored_pem(begin: &str, end: &str, bytes: &[u8]) -> String {
    let b64 = BASE64.encode(bytes);
    let mut out = String::with_capacity(begin.len() + end.len() + b64.len() + b64.len() / 64 + 8);
    out.push_str(begin);
    out.push('\n');
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push('\n');
    }
    out.push_str(end);
    out.push('\n');
    out
}

fn decode_armored_pem(pem: &str, begin: &str, end: &str) -> Result<Vec<u8>> {
    let start_idx = pem
        .find(begin)
        .ok_or_else(|| OffuttError::Crypto(format!("missing PEM header '{begin}'")))?;
    let body_start = start_idx + begin.len();
    let end_rel = pem[body_start..]
        .find(end)
        .ok_or_else(|| OffuttError::Crypto(format!("missing PEM footer '{end}'")))?;
    let body: String = pem[body_start..body_start + end_rel]
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    BASE64
        .decode(body)
        .map_err(|e| OffuttError::Crypto(format!("invalid armored Base64 body: {e}")))
}

fn write_secret_file(path: &Path, contents: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(contents)?;
        f.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        fs::write(path, contents)?;
    }
    Ok(())
}

fn write_public_file(path: &Path, contents: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    fs::write(path, contents)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn ed25519_sign_verify_roundtrip() {
        let (sk, vk) = generate_ed25519_keypair();
        let msg = b"titaniumos-offutt-catalog-v2";
        let sig = sign_ed25519_b64(&sk, msg);
        verify_ed25519_b64(&vk, msg, &sig).unwrap();
        assert!(verify_ed25519_b64(&vk, b"tampered", &sig).is_err());
    }

    #[test]
    fn mldsa87_keygen_armored_roundtrip_and_context_separation() {
        let (pk, sk) = generate_mldsa87_keypair().unwrap();
        let dir = std::env::temp_dir().join(format!("offutt-mldsa-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let priv_path = dir.join("offutt-mldsa87.key");
        let pub_path = dir.join("offutt-mldsa87.pub");

        save_mldsa87_keys(&pk, &sk, &priv_path, &pub_path).unwrap();
        let loaded_sk = load_mldsa87_private_key(&priv_path).unwrap();
        let loaded_pk = load_mldsa87_public_key(&pub_path).unwrap();
        assert_eq!(mldsa87_key_id(&pk), mldsa87_key_id(&loaded_pk));

        let msg = b"offutt-pqc-catalog-payload";
        let sig = sign_mldsa87_b64(&loaded_sk, msg, CATALOG_MLDSA_CONTEXT).unwrap();
        verify_mldsa87_b64(&loaded_pk, msg, CATALOG_MLDSA_CONTEXT, &sig).unwrap();
        assert!(verify_mldsa87_b64(&loaded_pk, b"tampered", CATALOG_MLDSA_CONTEXT, &sig).is_err());
        assert!(verify_mldsa87_b64(&loaded_pk, msg, PAYLOAD_MLDSA_CONTEXT, &sig).is_err());

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn rsa_keygen_rejects_below_4096_bits() {
        assert!(generate_rsa_keypair(2048).is_err());
        assert!(generate_rsa_keypair(3072).is_err());
    }

    #[test]
    fn crau_metadata_size_parses_v2_and_rejects_bad_headers() {
        let dir = std::env::temp_dir().join(format!("offutt-crau-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();

        let v2 = dir.join("v2.bin");
        let mut bytes = b"CrAU".to_vec();
        bytes.extend_from_slice(&2u64.to_be_bytes());
        bytes.extend_from_slice(&100u64.to_be_bytes());
        bytes.extend_from_slice(&256u32.to_be_bytes());
        bytes.extend_from_slice(&[0u8; 1000]);
        fs::write(&v2, &bytes).unwrap();
        assert_eq!(crau_metadata_size(&v2).unwrap(), Some(124));

        let not_crau = dir.join("plain.bin");
        fs::write(&not_crau, b"not a payload at all, just bytes").unwrap();
        assert_eq!(crau_metadata_size(&not_crau).unwrap(), None);

        let too_big = dir.join("toobig.bin");
        let mut bytes = b"CrAU".to_vec();
        bytes.extend_from_slice(&2u64.to_be_bytes());
        bytes.extend_from_slice(&u64::MAX.to_be_bytes());
        bytes.extend_from_slice(&0u32.to_be_bytes());
        fs::write(&too_big, &bytes).unwrap();
        assert!(crau_metadata_size(&too_big).is_err());

        let bad_ver = dir.join("v9.bin");
        let mut bytes = b"CrAU".to_vec();
        bytes.extend_from_slice(&9u64.to_be_bytes());
        bytes.extend_from_slice(&0u64.to_be_bytes());
        bytes.extend_from_slice(&0u32.to_be_bytes());
        fs::write(&bad_ver, &bytes).unwrap();
        assert!(crau_metadata_size(&bad_ver).is_err());

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn rsa_ed25519_mldsa87_and_sha512_payload_roundtrip() {
        let (sk, pk) = generate_rsa_keypair(4096).unwrap();
        let dir = std::env::temp_dir().join(format!("offutt-crypto-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let payload_path = dir.join("test_payload.bin");
        {
            let mut f = File::create(&payload_path).unwrap();
            f.write_all(b"CrAU\x00\x02\x00\x00titaniumos-metadata-and-rootfs-payload")
                .unwrap();
        }

        let digest = sha256_file(&payload_path).unwrap();
        assert_eq!(digest.sha256_hex.len(), 64);
        assert_eq!(digest.sha512_hex.len(), 128);

        let meta_digest = sha256_prefix(&payload_path, 16).unwrap();
        let rsa_sig = sign_rsa_sha256_digest_b64(&sk, &meta_digest).unwrap();
        verify_rsa_sha256_digest_b64(&pk, &meta_digest, &rsa_sig).unwrap();

        let (ed_sk, ed_vk) = generate_ed25519_keypair();
        let ed_sig = sign_payload_ed25519(&ed_sk, &digest);
        verify_payload_ed25519(&ed_vk, &digest, &ed_sig).unwrap();

        let (pqc_pk, pqc_sk) = generate_mldsa87_keypair().unwrap();
        let pqc_sig = sign_payload_mldsa87(&pqc_sk, &digest).unwrap();
        verify_payload_mldsa87(&pqc_pk, &digest, &pqc_sig).unwrap();

        fs::remove_dir_all(&dir).unwrap();
    }
}
