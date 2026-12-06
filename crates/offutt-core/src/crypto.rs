use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::path::Path;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use ed25519_dalek::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey};
use ed25519_dalek::{Signature as Ed25519Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use rsa::pkcs1::{DecodeRsaPrivateKey, DecodeRsaPublicKey};
use rsa::pkcs8::LineEnding;
use rsa::{Pkcs1v15Sign, RsaPrivateKey, RsaPublicKey};
use sha2::{Digest, Sha256};

use crate::error::{OffuttError, Result};

const PAYLOAD_SIG_DOMAIN: &[u8] = b"offutt-payload-v1:";

#[derive(Debug, Clone)]
pub struct FileDigest {
    pub size: u64,
    pub sha256_bytes: [u8; 32],
    pub sha256_hex: String,
    pub sha256_b64: String,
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

pub fn generate_rsa_keypair(bits: usize) -> Result<(RsaPrivateKey, RsaPublicKey)> {
    if bits < 2048 {
        return Err(OffuttError::Crypto(format!(
            "RSA key size {bits} is too small; minimum is 2048 bits (4096 recommended)"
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

pub fn sha256_file(path: &Path) -> Result<FileDigest> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut size: u64 = 0;

    loop {
        let read = file.read(&mut buf)?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
        size = size
            .checked_add(read as u64)
            .ok_or_else(|| OffuttError::Crypto("file size overflow".into()))?;
    }

    let digest: [u8; 32] = hasher.finalize().into();
    Ok(FileDigest {
        size,
        sha256_bytes: digest,
        sha256_hex: hex::encode(digest),
        sha256_b64: BASE64.encode(digest),
    })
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
        let msg = b"titaniumos-offutt-catalog-v1";
        let sig = sign_ed25519_b64(&sk, msg);
        verify_ed25519_b64(&vk, msg, &sig).unwrap();
        assert!(verify_ed25519_b64(&vk, b"tampered", &sig).is_err());
    }

    #[test]
    fn rsa_and_payload_hash_roundtrip() {
        let (sk, pk) = generate_rsa_keypair(2048).unwrap();
        let dir = std::env::temp_dir().join(format!("offutt-crypto-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let payload_path = dir.join("test_payload.bin");
        {
            let mut f = File::create(&payload_path).unwrap();
            f.write_all(b"CrAU\x00\x02\x00\x00titaniumos-metadata-and-rootfs-payload")
                .unwrap();
        }

        let digest = sha256_file(&payload_path).unwrap();
        let meta_digest = sha256_prefix(&payload_path, 16).unwrap();
        let rsa_sig = sign_rsa_sha256_digest_b64(&sk, &meta_digest).unwrap();
        verify_rsa_sha256_digest_b64(&pk, &meta_digest, &rsa_sig).unwrap();

        let (ed_sk, ed_vk) = generate_ed25519_keypair();
        let ed_sig = sign_payload_ed25519(&ed_sk, &digest);
        verify_payload_ed25519(&ed_vk, &digest, &ed_sig).unwrap();

        fs::remove_dir_all(&dir).unwrap();
    }
}
