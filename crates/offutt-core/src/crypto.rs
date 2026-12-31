use std::fmt;
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::str::FromStr;

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use ed25519_dalek::pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey};
use ed25519_dalek::{Signature as Ed25519Signature, Signer, SigningKey, VerifyingKey};
use fips204::ml_dsa_87;
use fips204::traits::{SerDes, Signer as MlDsaSigner, Verifier as MlDsaVerifier};
use p384::ecdsa::signature::Verifier as P384Verifier;
pub use p384::ecdsa::{Signature as P384Signature, SigningKey as P384SigningKey, VerifyingKey as P384VerifyingKey};
use p384::elliptic_curve::Generate;
use p384::pkcs8::{
    DecodePrivateKey as P384DecodePrivateKey, DecodePublicKey as P384DecodePublicKey,
    EncodePrivateKey as P384EncodePrivateKey, EncodePublicKey as P384EncodePublicKey, LineEnding as P384LineEnding,
};
use rsa::pkcs1::{DecodeRsaPrivateKey, DecodeRsaPublicKey};
use rsa::pkcs8::LineEnding;
use rsa::traits::PublicKeyParts;
use rsa::{Pkcs1v15Sign, PrivateKey as RsaPrivateKey, PublicKey as RsaPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::{OffuttError, Result};

/// Cryptographic signing/verification profile for Offutt catalogs, Omaha responses,
/// and TitaniumOS enterprise envelopes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum SigningProfile {
    /// Backward-compatible v1/v2 hybrid: Ed25519 + NIST FIPS 204 ML-DSA-87.
    #[default]
    #[serde(rename = "hybrid_ed25519_mldsa87", alias = "ed25519+mldsa87")]
    HybridEd25519MlDsa87,
    /// CNSA-aligned interim hybrid: ECDSA P-384 (SHA-384) + NIST FIPS 204 ML-DSA-87.
    #[serde(rename = "hybrid_p384_mldsa87", alias = "ecdsa-p384+mldsa87")]
    HybridP384MlDsa87,
    /// Post-2027 strict pure-PQC mode: NIST FIPS 204 ML-DSA-87 only (zero classical curves).
    #[serde(rename = "pure_mldsa87", alias = "mldsa87")]
    PureMlDsa87,
}

impl SigningProfile {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HybridEd25519MlDsa87 => "hybrid_ed25519_mldsa87",
            Self::HybridP384MlDsa87 => "hybrid_p384_mldsa87",
            Self::PureMlDsa87 => "pure_mldsa87",
        }
    }

    pub const fn omaha_attr(self) -> &'static str {
        match self {
            Self::HybridEd25519MlDsa87 => "ed25519+mldsa87",
            Self::HybridP384MlDsa87 => "ecdsa-p384+mldsa87",
            Self::PureMlDsa87 => "mldsa87",
        }
    }
}

impl fmt::Display for SigningProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SigningProfile {
    type Err = OffuttError;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "hybrid_ed25519_mldsa87" | "hybrid-ed25519-mldsa87" | "ed25519+mldsa87" => Ok(Self::HybridEd25519MlDsa87),
            "hybrid_p384_mldsa87" | "hybrid-p384-mldsa87" | "ecdsa-p384+mldsa87" => Ok(Self::HybridP384MlDsa87),
            "pure_mldsa87" | "pure-mldsa87" | "mldsa87" => Ok(Self::PureMlDsa87),
            other => Err(OffuttError::Crypto(format!("unknown signing profile '{other}'"))),
        }
    }
}

const PAYLOAD_SIG_DOMAIN: &[u8] = b"offutt-payload-v1:";
const PAYLOAD_PQC_SIG_DOMAIN: &[u8] = b"offutt-payload-pqc-v1:";
pub const CATALOG_MLDSA_CONTEXT: &[u8] = b"offutt-catalog-v2";
pub const PAYLOAD_MLDSA_CONTEXT: &[u8] = b"offutt-payload-pqc-v1";
const BOUND_PAYLOAD_SIG_DOMAIN: &[u8] = b"offutt-payload-v2:";
const BOUND_PAYLOAD_PQC_SIG_DOMAIN: &[u8] = b"offutt-payload-pqc-v2:";
pub const BOUND_PAYLOAD_MLDSA_CONTEXT: &[u8] = b"offutt-payload-pqc-v2";
const FRESHNESS_SIG_DOMAIN: &[u8] = b"offutt-freshness-v1:";
pub const FRESHNESS_MLDSA_CONTEXT: &[u8] = b"offutt-freshness-v1";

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
    let mut secret = Zeroizing::new([0u8; 32]);
    rand::fill(&mut *secret);
    let signing_key = SigningKey::from_bytes(&secret);
    let verifying_key = signing_key.verifying_key();
    (signing_key, verifying_key)
}

pub fn save_ed25519_keys(signing_key: &SigningKey, private_path: &Path, public_path: &Path) -> Result<()> {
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
    let pem = Zeroizing::new(fs::read_to_string(path)?);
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

pub fn verify_ed25519_b64(verifying_key: &VerifyingKey, data: &[u8], signature_b64: &str) -> Result<()> {
    let raw = BASE64
        .decode(signature_b64.trim())
        .map_err(|e| OffuttError::InvalidSignature(format!("invalid base64 signature: {e}")))?;
    let sig = Ed25519Signature::from_slice(&raw)
        .map_err(|e| OffuttError::InvalidSignature(format!("invalid Ed25519 signature: {e}")))?;
    verifying_key
        .verify_strict(data, &sig)
        .map_err(|e| OffuttError::InvalidSignature(format!("Ed25519 verification failed: {e}")))
}

// --- CNSA-Aligned Classical Bridge: ECDSA P-384 + SHA-384 ---

pub const P384_SEC1_UNCOMPRESSED_LEN: usize = 97;
pub const P384_RAW_SIGNATURE_LEN: usize = 96;

pub fn generate_p384_keypair() -> (P384SigningKey, P384VerifyingKey) {
    let signing_key = P384SigningKey::generate();
    let verifying_key = *signing_key.verifying_key();
    (signing_key, verifying_key)
}

pub fn save_p384_keys(signing_key: &P384SigningKey, private_path: &Path, public_path: &Path) -> Result<()> {
    let priv_pem = P384EncodePrivateKey::to_pkcs8_pem(signing_key, P384LineEnding::LF)
        .map_err(|e| OffuttError::Crypto(format!("failed to encode P-384 private key: {e}")))?;
    let pub_pem = P384EncodePublicKey::to_public_key_pem(signing_key.verifying_key(), P384LineEnding::LF)
        .map_err(|e| OffuttError::Crypto(format!("failed to encode P-384 public key: {e}")))?;

    write_secret_file(private_path, priv_pem.as_bytes())?;
    write_public_file(public_path, pub_pem.as_bytes())?;
    Ok(())
}

pub fn load_p384_signing_key(path: &Path) -> Result<P384SigningKey> {
    let pem = Zeroizing::new(fs::read_to_string(path)?);
    P384DecodePrivateKey::from_pkcs8_pem(&pem)
        .map_err(|e| OffuttError::Crypto(format!("failed to parse P-384 private key: {e}")))
}

pub fn load_p384_verifying_key(path: &Path) -> Result<P384VerifyingKey> {
    let pem = fs::read_to_string(path)?;
    P384DecodePublicKey::from_public_key_pem(&pem)
        .map_err(|e| OffuttError::Crypto(format!("failed to parse P-384 public key: {e}")))
}

pub fn p384_pubkey_to_sec1_bytes(verifying_key: &P384VerifyingKey) -> [u8; P384_SEC1_UNCOMPRESSED_LEN] {
    let point = verifying_key.to_sec1_point(false);
    let mut out = [0u8; P384_SEC1_UNCOMPRESSED_LEN];
    out.copy_from_slice(point.as_bytes());
    out
}

pub fn p384_pubkey_to_b64(verifying_key: &P384VerifyingKey) -> String {
    BASE64.encode(p384_pubkey_to_sec1_bytes(verifying_key))
}

pub fn decode_p384_verifying_key_b64(b64: &str) -> Result<P384VerifyingKey> {
    let raw = BASE64
        .decode(b64.trim())
        .map_err(|e| OffuttError::InvalidEnvelope(format!("invalid P-384 pubkey b64: {e}")))?;
    if raw.len() != P384_SEC1_UNCOMPRESSED_LEN || raw[0] != 0x04 {
        return Err(OffuttError::InvalidEnvelope(format!(
            "P-384 pubkey must decode to {P384_SEC1_UNCOMPRESSED_LEN}-byte uncompressed SEC1 point (0x04 || X || Y)"
        )));
    }
    P384VerifyingKey::from_sec1_bytes(&raw)
        .map_err(|e| OffuttError::InvalidEnvelope(format!("invalid P-384 verifying key bytes: {e}")))
}

pub fn p384_key_id(verifying_key: &P384VerifyingKey) -> String {
    let sec1 = p384_pubkey_to_sec1_bytes(verifying_key);
    let digest = Sha256::digest(sec1);
    hex::encode(&digest[..8])
}

pub fn sign_p384_b64(signing_key: &P384SigningKey, data: &[u8]) -> String {
    let sig: P384Signature = signing_key.sign(data);
    BASE64.encode(sig.to_bytes())
}

pub fn verify_p384_b64(verifying_key: &P384VerifyingKey, data: &[u8], signature_b64: &str) -> Result<()> {
    let raw = BASE64
        .decode(signature_b64.trim())
        .map_err(|e| OffuttError::InvalidSignature(format!("invalid P-384 base64 signature: {e}")))?;
    if raw.len() != P384_RAW_SIGNATURE_LEN {
        return Err(OffuttError::InvalidSignature(format!(
            "invalid P-384 signature length (expected {P384_RAW_SIGNATURE_LEN} bytes IEEE P1363 r||s, got {})",
            raw.len()
        )));
    }
    let sig = P384Signature::from_slice(&raw)
        .map_err(|e| OffuttError::InvalidSignature(format!("invalid P-384 signature: {e}")))?;
    verifying_key
        .verify(data, &sig)
        .map_err(|e| OffuttError::InvalidSignature(format!("P-384 verification failed: {e}")))
}

// --- Post-Quantum NIST FIPS 204 ML-DSA-87 (Security Level 5) ---

pub fn generate_mldsa87_keypair() -> Result<(ml_dsa_87::PublicKey, ml_dsa_87::PrivateKey)> {
    ml_dsa_87::try_keygen().map_err(|e| OffuttError::Crypto(format!("ML-DSA-87 keygen failed: {e}")))
}

pub fn save_mldsa87_keys(
    public_key: &ml_dsa_87::PublicKey,
    private_key: &ml_dsa_87::PrivateKey,
    private_path: &Path,
    public_path: &Path,
) -> Result<()> {
    let priv_bytes = Zeroizing::new(private_key.clone().into_bytes());
    let pub_bytes = public_key.clone().into_bytes();
    let priv_armored = encode_armored_pem(MLDSA87_PRIV_BEGIN, MLDSA87_PRIV_END, priv_bytes.as_slice());
    let pub_armored = encode_armored_pem(MLDSA87_PUB_BEGIN, MLDSA87_PUB_END, &pub_bytes);

    write_secret_file(private_path, priv_armored.as_bytes())?;
    write_public_file(public_path, pub_armored.as_bytes())?;
    Ok(())
}

pub fn load_mldsa87_private_key(path: &Path) -> Result<ml_dsa_87::PrivateKey> {
    let pem = Zeroizing::new(fs::read_to_string(path)?);
    let raw = decode_armored_pem(&pem, MLDSA87_PRIV_BEGIN, MLDSA87_PRIV_END)?;
    if raw.len() != ml_dsa_87::SK_LEN {
        return Err(OffuttError::Crypto(format!(
            "invalid ML-DSA-87 private key length (expected {} bytes)",
            ml_dsa_87::SK_LEN
        )));
    }
    let mut arr = Zeroizing::new([0u8; ml_dsa_87::SK_LEN]);
    arr.copy_from_slice(&raw);
    ml_dsa_87::PrivateKey::try_from_bytes(*arr)
        .map_err(|e| OffuttError::Crypto(format!("failed to parse ML-DSA-87 private key: {e}")))
}

pub fn load_mldsa87_public_key(path: &Path) -> Result<ml_dsa_87::PublicKey> {
    let pem = fs::read_to_string(path)?;
    let raw = decode_armored_pem(&pem, MLDSA87_PUB_BEGIN, MLDSA87_PUB_END)?;
    let arr: [u8; ml_dsa_87::PK_LEN] = raw.as_slice().try_into().map_err(|_| {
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

/// Verifies that `public_key` is the exact public key corresponding to `private_key`.
pub fn verify_mldsa87_keypair(private_key: &ml_dsa_87::PrivateKey, public_key: &ml_dsa_87::PublicKey) -> Result<()> {
    let derived = private_key.get_public_key().into_bytes();
    let provided = public_key.clone().into_bytes();
    let matches: bool = derived.ct_eq(&provided).into();
    if !matches {
        return Err(OffuttError::Crypto(
            "ML-DSA-87 public key does not match private signing key".into(),
        ));
    }
    Ok(())
}

pub fn sign_mldsa87_b64(private_key: &ml_dsa_87::PrivateKey, data: &[u8], context: &[u8]) -> Result<String> {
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
    let raw = BASE64
        .decode(signature_b64.trim())
        .map_err(|e| OffuttError::InvalidSignature(format!("invalid ML-DSA-87 base64 signature: {e}")))?;
    let sig: [u8; ml_dsa_87::SIG_LEN] = raw.try_into().map_err(|_| {
        OffuttError::InvalidSignature(format!(
            "invalid ML-DSA-87 signature length (expected {} bytes)",
            ml_dsa_87::SIG_LEN
        ))
    })?;
    if !public_key.verify(data, &sig, context) {
        return Err(OffuttError::InvalidSignature("ML-DSA-87 verification failed".into()));
    }
    Ok(())
}

// --- RSA (ChromiumOS update_engine MetadataSignatureRsa compatibility) ---

pub const MIN_RSA_BITS: usize = 4096;

pub fn validate_rsa_key_bits(bits: usize) -> Result<()> {
    // docs/PQC.md: RSA-4096 minimum for MetadataSignatureRsa; RSA-2048 is prohibited.
    if bits < MIN_RSA_BITS {
        return Err(OffuttError::Crypto(format!(
            "RSA key size {bits} is too small; minimum is {MIN_RSA_BITS} bits"
        )));
    }
    Ok(())
}

pub fn generate_rsa_keypair(bits: usize) -> Result<(RsaPrivateKey, RsaPublicKey)> {
    validate_rsa_key_bits(bits)?;
    let priv_key = RsaPrivateKey::new(&mut rand::rng(), bits)
        .map_err(|e| OffuttError::Crypto(format!("RSA keygen failed: {e}")))?;
    let pub_key = priv_key.to_public_key();
    Ok((priv_key, pub_key))
}

pub fn save_rsa_keys(private_key: &RsaPrivateKey, private_path: &Path, public_path: &Path) -> Result<()> {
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
    let pem = Zeroizing::new(fs::read_to_string(path)?);
    let key = RsaPrivateKey::from_pkcs8_pem(&pem)
        .or_else(|_| RsaPrivateKey::from_pkcs1_pem(&pem))
        .map_err(|e| OffuttError::Crypto(format!("failed to parse RSA private key: {e}")))?;
    validate_rsa_key_bits(key.size() * 8)?;
    Ok(key)
}

pub fn load_rsa_public_key(path: &Path) -> Result<RsaPublicKey> {
    let pem = fs::read_to_string(path)?;
    load_rsa_public_key_pem(&pem)
}

pub fn load_rsa_public_key_pem(pem: &str) -> Result<RsaPublicKey> {
    let key = RsaPublicKey::from_public_key_pem(pem)
        .or_else(|_| RsaPublicKey::from_pkcs1_pem(pem))
        .map_err(|e| OffuttError::Crypto(format!("failed to parse RSA public key: {e}")))?;
    validate_rsa_key_bits(key.size() * 8)?;
    Ok(key)
}

pub fn sign_rsa_sha256_digest_b64(private_key: &RsaPrivateKey, sha256_digest: &[u8; 32]) -> Result<String> {
    validate_rsa_key_bits(private_key.size() * 8)?;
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
    validate_rsa_key_bits(public_key.size() * 8)?;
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
    if read < 4 || &header[..4] != b"CrAU" {
        return Ok(None);
    }
    if read < 20 {
        return Err(OffuttError::Crypto("truncated CrAU payload header".into()));
    }
    let major = u64::from_be_bytes(header[4..12].try_into().expect("8 bytes"));
    let manifest_size = u64::from_be_bytes(header[12..20].try_into().expect("8 bytes"));
    let header_size: u64 = match major {
        1 => 20,
        2 => {
            if read < 24 {
                return Err(OffuttError::Crypto("truncated CrAU v2 payload header".into()));
            }
            24
        }
        other => {
            return Err(OffuttError::Crypto(format!(
                "unsupported CrAU payload major version {other}"
            )));
        }
    };
    let meta = header_size
        .checked_add(manifest_size)
        .ok_or_else(|| OffuttError::Crypto("CrAU manifest size overflows metadata size".into()))?;
    let file_len = f.metadata()?.len();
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
        let to_read = usize::try_from(remaining).unwrap_or(buf.len()).min(buf.len());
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

pub fn verify_payload_ed25519(verifying_key: &VerifyingKey, digest: &FileDigest, signature_b64: &str) -> Result<()> {
    let msg = payload_signing_message(digest);
    verify_ed25519_b64(verifying_key, &msg, signature_b64)
}

pub fn sign_payload_p384(signing_key: &P384SigningKey, digest: &FileDigest) -> String {
    let msg = payload_signing_message(digest);
    sign_p384_b64(signing_key, &msg)
}

pub fn verify_payload_p384(verifying_key: &P384VerifyingKey, digest: &FileDigest, signature_b64: &str) -> Result<()> {
    let msg = payload_signing_message(digest);
    verify_p384_b64(verifying_key, &msg, signature_b64)
}

pub fn sign_payload_mldsa87(private_key: &ml_dsa_87::PrivateKey, digest: &FileDigest) -> Result<String> {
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

// --- v2 bound payload signatures (Omaha payloads served to update_engine) ---
//
// v1 payload signatures (above) only cover (sha256, [sha512,] size), so a
// compromised server could re-label an old, validly signed payload as a newer
// version. v2 also binds the canonical app ID, board, channel, target version
// and (for deltas) source version. TitaniumOS patch 0002 rebuilds this exact
// message from the device's own identity, so it must stay byte-identical with
// `OffuttBoundPayloadMessage` in update_engine.

/// Canonical identity a v2 payload signature is bound to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PayloadBinding {
    pub app_id: String,
    pub board: String,
    pub channel: String,
    pub version: String,
    /// Source version for delta payloads; empty for full payloads.
    pub source_version: String,
}

impl PayloadBinding {
    /// Builds a binding with canonical encodings: app ID upper-cased, board
    /// lower-cased, channel lower-cased with any `-channel` suffix removed.
    pub fn new(app_id: &str, board: &str, channel: &str, version: &str, source_version: Option<&str>) -> Self {
        Self {
            app_id: app_id.trim().to_ascii_uppercase(),
            board: board.trim().to_ascii_lowercase(),
            channel: crate::catalog::normalize_channel_name(channel),
            version: version.trim().to_string(),
            source_version: source_version.unwrap_or("").trim().to_string(),
        }
    }
}

/// Appends `len_le_u16 || bytes`. Fields are capped at 255 bytes.
fn push_field(msg: &mut Vec<u8>, field: &str) -> Result<()> {
    let bytes = field.as_bytes();
    if bytes.len() > 255 {
        return Err(OffuttError::Crypto(format!(
            "signed field too long ({} bytes, max 255)",
            bytes.len()
        )));
    }
    let len_u16 = u16::try_from(bytes.len())
        .map_err(|_| OffuttError::Crypto(format!("signed field too long ({} bytes, max 255)", bytes.len())))?;
    msg.extend_from_slice(&len_u16.to_le_bytes());
    msg.extend_from_slice(bytes);
    Ok(())
}

fn push_binding(msg: &mut Vec<u8>, binding: &PayloadBinding) -> Result<()> {
    push_field(msg, &binding.app_id)?;
    push_field(msg, &binding.board)?;
    push_field(msg, &binding.channel)?;
    push_field(msg, &binding.version)?;
    push_field(msg, &binding.source_version)
}

/// `"offutt-payload-v2:" || sha256(32) || size_le(8) || fields`
pub fn bound_payload_signing_message(digest: &FileDigest, binding: &PayloadBinding) -> Result<Vec<u8>> {
    let mut msg = Vec::with_capacity(BOUND_PAYLOAD_SIG_DOMAIN.len() + 32 + 8 + 128);
    msg.extend_from_slice(BOUND_PAYLOAD_SIG_DOMAIN);
    msg.extend_from_slice(&digest.sha256_bytes);
    msg.extend_from_slice(&digest.size.to_le_bytes());
    push_binding(&mut msg, binding)?;
    Ok(msg)
}

/// `"offutt-payload-pqc-v2:" || sha256(32) || sha512(64) || size_le(8) || fields`
pub fn bound_payload_pqc_signing_message(digest: &FileDigest, binding: &PayloadBinding) -> Result<Vec<u8>> {
    let mut msg = Vec::with_capacity(BOUND_PAYLOAD_PQC_SIG_DOMAIN.len() + 32 + 64 + 8 + 128);
    msg.extend_from_slice(BOUND_PAYLOAD_PQC_SIG_DOMAIN);
    msg.extend_from_slice(&digest.sha256_bytes);
    msg.extend_from_slice(&digest.sha512_bytes);
    msg.extend_from_slice(&digest.size.to_le_bytes());
    push_binding(&mut msg, binding)?;
    Ok(msg)
}

pub fn sign_bound_payload_ed25519(
    signing_key: &SigningKey,
    digest: &FileDigest,
    binding: &PayloadBinding,
) -> Result<String> {
    let msg = bound_payload_signing_message(digest, binding)?;
    Ok(sign_ed25519_b64(signing_key, &msg))
}

pub fn verify_bound_payload_ed25519(
    verifying_key: &VerifyingKey,
    digest: &FileDigest,
    binding: &PayloadBinding,
    signature_b64: &str,
) -> Result<()> {
    let msg = bound_payload_signing_message(digest, binding)?;
    verify_ed25519_b64(verifying_key, &msg, signature_b64)
}

pub fn sign_bound_payload_p384(
    signing_key: &P384SigningKey,
    digest: &FileDigest,
    binding: &PayloadBinding,
) -> Result<String> {
    let msg = bound_payload_signing_message(digest, binding)?;
    Ok(sign_p384_b64(signing_key, &msg))
}

pub fn verify_bound_payload_p384(
    verifying_key: &P384VerifyingKey,
    digest: &FileDigest,
    binding: &PayloadBinding,
    signature_b64: &str,
) -> Result<()> {
    let msg = bound_payload_signing_message(digest, binding)?;
    verify_p384_b64(verifying_key, &msg, signature_b64)
}

pub fn sign_bound_payload_mldsa87(
    private_key: &ml_dsa_87::PrivateKey,
    digest: &FileDigest,
    binding: &PayloadBinding,
) -> Result<String> {
    let msg = bound_payload_pqc_signing_message(digest, binding)?;
    sign_mldsa87_b64(private_key, &msg, BOUND_PAYLOAD_MLDSA_CONTEXT)
}

pub fn verify_bound_payload_mldsa87(
    public_key: &ml_dsa_87::PublicKey,
    digest: &FileDigest,
    binding: &PayloadBinding,
    signature_b64: &str,
) -> Result<()> {
    let msg = bound_payload_pqc_signing_message(digest, binding)?;
    verify_mldsa87_b64(public_key, &msg, BOUND_PAYLOAD_MLDSA_CONTEXT, signature_b64)
}

// --- Offline-signed freshness statement (anti-freeze) ---
//
// Signed offline together with the catalog and attached to every Omaha
// <updatecheck>, including "noupdate", so update_engine can refuse stale or
// replayed responses without trusting the online server.

/// `"offutt-freshness-v1:" || field(app_id) || field(board) || epoch_le(8) || expires_unix_le(8)`
pub fn freshness_message(app_id: &str, board: &str, epoch: u64, expires_at_unix: i64) -> Result<Vec<u8>> {
    let mut msg = Vec::with_capacity(FRESHNESS_SIG_DOMAIN.len() + 96);
    msg.extend_from_slice(FRESHNESS_SIG_DOMAIN);
    push_field(&mut msg, &app_id.trim().to_ascii_uppercase())?;
    push_field(&mut msg, &board.trim().to_ascii_lowercase())?;
    msg.extend_from_slice(&epoch.to_le_bytes());
    msg.extend_from_slice(&expires_at_unix.to_le_bytes());
    Ok(msg)
}

fn encode_armored_pem(begin: &str, end: &str, bytes: &[u8]) -> Zeroizing<String> {
    let b64 = Zeroizing::new(BASE64.encode(bytes));
    let mut out = Zeroizing::new(String::with_capacity(
        begin.len() + end.len() + b64.len() + b64.len() / 64 + 8,
    ));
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

fn decode_armored_pem(pem: &str, begin: &str, end: &str) -> Result<Zeroizing<Vec<u8>>> {
    let start_idx = pem
        .find(begin)
        .ok_or_else(|| OffuttError::Crypto(format!("missing PEM header '{begin}'")))?;
    let body_start = start_idx + begin.len();
    let end_rel = pem[body_start..]
        .find(end)
        .ok_or_else(|| OffuttError::Crypto(format!("missing PEM footer '{end}'")))?;
    let body = Zeroizing::new(
        pem[body_start..body_start + end_rel]
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect::<String>(),
    );
    BASE64
        .decode(body.as_str())
        .map(Zeroizing::new)
        .map_err(|e| OffuttError::Crypto(format!("invalid armored Base64 body: {e}")))
}

fn write_secret_file(path: &Path, contents: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| OffuttError::Crypto(format!("invalid secret file path '{}'", path.display())))?;
    let nonce = hex::encode(rand_bytes_16());
    let tmp_path = parent.join(format!(".{file_name}.{nonce}.tmp"));
    #[cfg(unix)]
    {
        use std::fs::OpenOptions;
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)?;
        if let Err(err) = f.write_all(contents).and_then(|()| f.sync_all()) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err.into());
        }
        drop(f);
        if let Err(err) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err.into());
        }
        if let Ok(dir_f) = fs::File::open(parent) {
            let _ = dir_f.sync_all();
        }
    }
    #[cfg(not(unix))]
    {
        use std::fs::OpenOptions;
        use std::io::Write;
        let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp_path)?;
        if let Err(err) = f.write_all(contents).and_then(|()| f.sync_all()) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err.into());
        }
        drop(f);
        if let Err(err) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(err.into());
        }
    }
    Ok(())
}

fn rand_bytes_16() -> [u8; 16] {
    use rand::Rng;
    let mut b = [0u8; 16];
    rand::rng().fill_bytes(&mut b);
    b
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
    #[cfg_attr(miri, ignore = "OsRng asymmetric keygen under Miri; verified natively")]
    fn ed25519_sign_verify_roundtrip() {
        let (sk, vk) = generate_ed25519_keypair();
        let msg = b"titaniumos-offutt-catalog-v2";
        let sig = sign_ed25519_b64(&sk, msg);
        verify_ed25519_b64(&vk, msg, &sig).unwrap();
        assert!(verify_ed25519_b64(&vk, b"tampered", &sig).is_err());
    }

    #[test]
    fn signing_profile_parsing_and_serialization() {
        assert_eq!(SigningProfile::default(), SigningProfile::HybridEd25519MlDsa87);
        assert_eq!(
            "hybrid_p384_mldsa87".parse::<SigningProfile>().unwrap(),
            SigningProfile::HybridP384MlDsa87
        );
        assert_eq!(
            "ecdsa-p384+mldsa87".parse::<SigningProfile>().unwrap(),
            SigningProfile::HybridP384MlDsa87
        );
        assert_eq!(
            "pure_mldsa87".parse::<SigningProfile>().unwrap(),
            SigningProfile::PureMlDsa87
        );
        assert_eq!(
            "mldsa87".parse::<SigningProfile>().unwrap(),
            SigningProfile::PureMlDsa87
        );
        assert_eq!(
            serde_json::from_str::<SigningProfile>("\"ecdsa-p384+mldsa87\"").unwrap(),
            SigningProfile::HybridP384MlDsa87
        );
        assert_eq!(
            serde_json::to_string(&SigningProfile::HybridP384MlDsa87).unwrap(),
            "\"hybrid_p384_mldsa87\""
        );
        assert_eq!(SigningProfile::HybridP384MlDsa87.omaha_attr(), "ecdsa-p384+mldsa87");
        assert_eq!(SigningProfile::PureMlDsa87.omaha_attr(), "mldsa87");
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow P-384 scalar arithmetic under Miri; verified natively")]
    fn p384_rfc6979_sha384_vector_and_sec1_encoding() {
        let sk_bytes = hex::decode(
            "6b9d3dad2e1b8c1c05b19875b6659f4de23c3b667bf297ba9aa47740787137d896d5724e4c70a825f872c9ea60d2edf5",
        )
        .unwrap();
        let sk = P384SigningKey::from_slice(&sk_bytes).unwrap();
        let vk = *sk.verifying_key();

        let sig_b64 = sign_p384_b64(&sk, b"sample");
        let sig_raw = BASE64.decode(&sig_b64).unwrap();
        assert_eq!(sig_raw.len(), 96);
        assert_eq!(
            hex::encode(&sig_raw),
            "94edbb92a5ecb8aad4736e56c691916b3f88140666ce9fa73d64c4ea95ad133c81a648152e44acf96e36dd1e80fabe46\
99ef4aeb15f178cea1fe40db2603138f130e740a19624526203b6351d0a3a94fa329c145786e679e7b82c71a38628ac8"
        );
        verify_p384_b64(&vk, b"sample", &sig_b64).unwrap();
        assert!(verify_p384_b64(&vk, b"tampered", &sig_b64).is_err());

        let sec1 = p384_pubkey_to_sec1_bytes(&vk);
        assert_eq!(sec1.len(), 97);
        assert_eq!(sec1[0], 0x04);
        let b64 = p384_pubkey_to_b64(&vk);
        let decoded = decode_p384_verifying_key_b64(&b64).unwrap();
        assert_eq!(p384_key_id(&vk), p384_key_id(&decoded));

        // Reject compressed 49-byte SEC1 key
        let compressed_b64 = BASE64.encode(vk.to_sec1_point(true).as_bytes());
        assert!(decode_p384_verifying_key_b64(&compressed_b64).is_err());
        // Reject malformed 95-byte or zeroed 96-byte signature
        assert!(verify_p384_b64(&vk, b"sample", &BASE64.encode([0u8; 95])).is_err());
        assert!(verify_p384_b64(&vk, b"sample", &BASE64.encode([0u8; 96])).is_err());
    }

    #[test]
    #[cfg_attr(miri, ignore)]
    fn p384_pem_roundtrip_and_bound_payload() {
        let (sk, vk) = generate_p384_keypair();
        let dir = std::env::temp_dir().join(format!("offutt-p384-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let priv_path = dir.join("offutt-p384.key");
        let pub_path = dir.join("offutt-p384.pub");

        save_p384_keys(&sk, &priv_path, &pub_path).unwrap();
        let loaded_sk = load_p384_signing_key(&priv_path).unwrap();
        let loaded_pk = load_p384_verifying_key(&pub_path).unwrap();
        assert_eq!(p384_key_id(&vk), p384_key_id(&loaded_pk));

        let digest = FileDigest {
            sha256_bytes: [7u8; 32],
            sha512_bytes: [9u8; 64],
            sha256_hex: String::new(),
            sha256_b64: String::new(),
            sha512_hex: String::new(),
            sha512_b64: String::new(),
            size: 4096,
        };
        let binding = PayloadBinding::new(
            "{717a4105-a3d6-46e2-9e41-717a41050001}",
            "AMD64-Titanium",
            "Alpha-Channel",
            "2026.12.10.1",
            None,
        );
        let sig = sign_bound_payload_p384(&loaded_sk, &digest, &binding).unwrap();
        verify_bound_payload_p384(&loaded_pk, &digest, &binding, &sig).unwrap();
        assert!(verify_payload_p384(&loaded_pk, &digest, &sig).is_err());

        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    #[cfg_attr(miri, ignore)]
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
    fn p384_wire_decoders_reject_malformed_inputs() {
        assert!(decode_p384_verifying_key_b64(&BASE64.encode([0x02u8; 49])).is_err());
        assert!(decode_p384_verifying_key_b64(&BASE64.encode([0x02u8; 97])).is_err());
        assert!(decode_p384_verifying_key_b64("not-valid-base64!").is_err());
        assert_eq!(P384_SEC1_UNCOMPRESSED_LEN, 97);
        assert_eq!(P384_RAW_SIGNATURE_LEN, 96);
    }

    #[test]
    #[cfg_attr(miri, ignore = "slow asymmetric/PQC crypto under Miri; verified natively")]
    fn bound_payload_signatures_reject_relabelled_identity() {
        let (ed_sk, ed_vk) = generate_ed25519_keypair();
        let (pqc_pk, pqc_sk) = ml_dsa_87::try_keygen().unwrap();
        let digest = FileDigest {
            sha256_bytes: [7u8; 32],
            sha512_bytes: [9u8; 64],
            sha256_hex: String::new(),
            sha256_b64: String::new(),
            sha512_hex: String::new(),
            sha512_b64: String::new(),
            size: 4096,
        };
        let binding = PayloadBinding::new(
            "{717a4105-a3d6-46e2-9e41-717a41050001}",
            "AMD64-Titanium",
            "Alpha-Channel",
            "2026.12.10.1",
            None,
        );
        assert_eq!(binding.app_id, "{717A4105-A3D6-46E2-9E41-717A41050001}");
        assert_eq!(binding.board, "amd64-titanium");
        assert_eq!(binding.channel, "alpha");

        let ed_sig = sign_bound_payload_ed25519(&ed_sk, &digest, &binding).unwrap();
        let ml_sig = sign_bound_payload_mldsa87(&pqc_sk, &digest, &binding).unwrap();
        verify_bound_payload_ed25519(&ed_vk, &digest, &binding, &ed_sig).unwrap();
        verify_bound_payload_mldsa87(&pqc_pk, &digest, &binding, &ml_sig).unwrap();

        // Re-labelling any bound field must break both signatures.
        let relabels = [
            PayloadBinding {
                version: "2099.01.01.1".into(),
                ..binding.clone()
            },
            PayloadBinding {
                channel: "stable".into(),
                ..binding.clone()
            },
            PayloadBinding {
                board: "amd64-generic".into(),
                ..binding.clone()
            },
            PayloadBinding {
                app_id: "{00000000-0000-0000-0000-000000000000}".into(),
                ..binding.clone()
            },
            PayloadBinding {
                source_version: "2026.12.09.1".into(),
                ..binding.clone()
            },
        ];
        for other in &relabels {
            assert!(verify_bound_payload_ed25519(&ed_vk, &digest, other, &ed_sig).is_err());
            assert!(verify_bound_payload_mldsa87(&pqc_pk, &digest, other, &ml_sig).is_err());
        }

        // v1 (unbound) signatures never verify as v2 and vice versa.
        let v1 = sign_payload_ed25519(&ed_sk, &digest);
        assert!(verify_bound_payload_ed25519(&ed_vk, &digest, &binding, &v1).is_err());
        assert!(verify_payload_ed25519(&ed_vk, &digest, &ed_sig).is_err());

        // Field length cap.
        let long = PayloadBinding {
            version: "9".repeat(256),
            ..binding.clone()
        };
        assert!(bound_payload_signing_message(&digest, &long).is_err());
    }

    #[test]
    fn freshness_message_layout_is_stable() {
        let msg = freshness_message("{abc}", "AMD64-Titanium", 7, 1_800_000_000).unwrap();
        let mut expected = b"offutt-freshness-v1:".to_vec();
        expected.extend_from_slice(&5u16.to_le_bytes());
        expected.extend_from_slice(b"{ABC}");
        expected.extend_from_slice(&14u16.to_le_bytes());
        expected.extend_from_slice(b"amd64-titanium");
        expected.extend_from_slice(&7u64.to_le_bytes());
        expected.extend_from_slice(&1_800_000_000i64.to_le_bytes());
        assert_eq!(msg, expected);
    }

    #[test]
    fn rsa_keygen_rejects_below_4096_bits() {
        assert!(generate_rsa_keypair(2048).is_err());
        assert!(generate_rsa_keypair(3072).is_err());
    }

    #[test]
    #[cfg_attr(miri, ignore)]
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

        let short_non_crau = dir.join("short.bin");
        fs::write(&short_non_crau, b"abc").unwrap();
        assert_eq!(crau_metadata_size(&short_non_crau).unwrap(), None);

        let trunc_magic = dir.join("trunc_magic.bin");
        fs::write(&trunc_magic, b"CrAU").unwrap();
        assert!(crau_metadata_size(&trunc_magic).is_err());

        let trunc_v1 = dir.join("trunc_v1.bin");
        fs::write(&trunc_v1, b"CrAU\x00\x00\x00\x00\x00\x00\x00\x01").unwrap();
        assert!(crau_metadata_size(&trunc_v1).is_err());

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
    #[cfg_attr(miri, ignore)]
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

    #[test]
    #[cfg_attr(miri, ignore)]
    fn rsa_rejects_2048_bit_keys_across_load_sign_and_verify() {
        use rsa::pkcs1::{EncodeRsaPrivateKey, EncodeRsaPublicKey};
        use rsa::pkcs8::{EncodePrivateKey, EncodePublicKey};

        assert_eq!(MIN_RSA_BITS, 4096);
        assert!(validate_rsa_key_bits(4096).is_ok());
        assert!(matches!(validate_rsa_key_bits(4095), Err(OffuttError::Crypto(_))));
        assert!(matches!(validate_rsa_key_bits(2048), Err(OffuttError::Crypto(_))));

        let dir = std::env::temp_dir().join(format!("offutt-rsa2048-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let sk = RsaPrivateKey::new(&mut rand::rng(), 2048).unwrap();
        let pk = sk.to_public_key();

        let pkcs8_priv_path = dir.join("rsa2048-pkcs8.pem");
        let pkcs1_priv_path = dir.join("rsa2048-pkcs1.pem");
        let spki_pub_path = dir.join("rsa2048-spki.pub.pem");
        let pkcs1_pub_path = dir.join("rsa2048-pkcs1.pub.pem");

        let pkcs8_priv_pem = sk.to_pkcs8_pem(LineEnding::LF).unwrap();
        let pkcs1_priv_pem = sk.to_pkcs1_pem(LineEnding::LF).unwrap();
        let spki_pub_pem = pk.to_public_key_pem(LineEnding::LF).unwrap();
        let pkcs1_pub_pem = pk.to_pkcs1_pem(LineEnding::LF).unwrap();

        fs::write(&pkcs8_priv_path, pkcs8_priv_pem.as_bytes()).unwrap();
        fs::write(&pkcs1_priv_path, pkcs1_priv_pem.as_bytes()).unwrap();
        fs::write(&spki_pub_path, spki_pub_pem.as_bytes()).unwrap();
        fs::write(&pkcs1_pub_path, pkcs1_pub_pem.as_bytes()).unwrap();

        assert!(matches!(
            load_rsa_private_key(&pkcs8_priv_path),
            Err(OffuttError::Crypto(_))
        ));
        assert!(matches!(
            load_rsa_private_key(&pkcs1_priv_path),
            Err(OffuttError::Crypto(_))
        ));
        assert!(matches!(
            load_rsa_public_key(&spki_pub_path),
            Err(OffuttError::Crypto(_))
        ));
        assert!(matches!(
            load_rsa_public_key(&pkcs1_pub_path),
            Err(OffuttError::Crypto(_))
        ));
        assert!(matches!(
            load_rsa_public_key_pem(&spki_pub_pem),
            Err(OffuttError::Crypto(_))
        ));
        assert!(matches!(
            load_rsa_public_key_pem(&pkcs1_pub_pem),
            Err(OffuttError::Crypto(_))
        ));

        let digest = [0x42u8; 32];
        assert!(matches!(
            sign_rsa_sha256_digest_b64(&sk, &digest),
            Err(OffuttError::Crypto(_))
        ));

        // Even a mathematically valid signature made with a 2048-bit key must be rejected.
        let raw_sig = sk.sign(Pkcs1v15Sign::new::<Sha256>(), &digest).unwrap();
        let sig_b64 = BASE64.encode(raw_sig);
        assert!(matches!(
            verify_rsa_sha256_digest_b64(&pk, &digest, &sig_b64),
            Err(OffuttError::Crypto(_))
        ));

        fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    #[cfg_attr(miri, ignore)]
    fn write_secret_file_tightens_existing_0644_to_0600() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("offutt-secret-perm-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let secret_path = dir.join("secret.key");
        fs::write(&secret_path, b"stale-world-readable").unwrap();
        fs::set_permissions(&secret_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(fs::metadata(&secret_path).unwrap().permissions().mode() & 0o777, 0o644);

        write_secret_file(&secret_path, b"fresh-secret-material").unwrap();

        assert_eq!(fs::metadata(&secret_path).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::read(&secret_path).unwrap(), b"fresh-secret-material");

        fs::remove_dir_all(&dir).unwrap();
    }
}

/// Cross-implementation vectors. TitaniumOS update_engine (patch 0002) and its
/// fuzz harness pin the same SHA-256 digests of these signing messages, so any
/// layout change here must be mirrored on the device.
#[cfg(test)]
mod cross_impl_vectors {
    use super::*;

    #[test]
    fn signing_message_digests_match_device_vectors() {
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
        let digest = |m: Vec<u8>| hex::encode(Sha256::digest(&m));
        assert_eq!(
            digest(bound_payload_signing_message(&d, &b).unwrap()),
            "4fcb5e379c694fdf305e38e585151f4733e3d4a2497d710e1c989694ecbe325e"
        );
        assert_eq!(
            digest(bound_payload_pqc_signing_message(&d, &b).unwrap()),
            "6bb2639659db6e5428fd5406fd31fb1d4f6da9a5d831d34582518004bbf46ebf"
        );
        assert_eq!(
            digest(
                freshness_message(
                    "{717a4105-a3d6-46e2-9e41-717a41050001}",
                    "amd64-titanium",
                    42,
                    1765497600
                )
                .unwrap()
            ),
            "ced89931cfadcb0abf97a7a5faa3c7514455f87c5943cd7cae2fae29c2521aaa"
        );
    }
}
