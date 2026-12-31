#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{bail, Context, Result};
use chrono::{DateTime, Duration, Utc};
use clap::{Parser, Subcommand, ValueEnum};
use offutt_core::catalog::{
    normalize_channel_name, sign_catalog_with_profile, verify_and_decode_with_profile, Catalog, CatalogSigningKeys,
    CatalogVerifyingKeys, ChannelState, PayloadArtifact, ReleaseEntry, SignedCatalogEnvelope, DEFAULT_APP_ID,
    DEFAULT_BOARD, MAX_CATALOG_TTL_HOURS,
};
use offutt_core::crypto::{
    crau_metadata_size, decode_p384_verifying_key_b64, ed25519_key_id, generate_ed25519_keypair,
    generate_mldsa87_keypair, generate_p384_keypair, generate_rsa_keypair, load_ed25519_signing_key,
    load_ed25519_verifying_key, load_mldsa87_private_key, load_mldsa87_public_key, load_p384_signing_key,
    load_p384_verifying_key, load_rsa_private_key, load_rsa_public_key, mldsa87_key_id, p384_key_id, save_ed25519_keys,
    save_mldsa87_keys, save_p384_keys, save_rsa_keys, sha256_file, sha256_prefix, sign_bound_payload_ed25519,
    sign_bound_payload_mldsa87, sign_bound_payload_p384, sign_payload_ed25519, sign_payload_mldsa87, sign_payload_p384,
    sign_rsa_sha256_digest_b64, verify_bound_payload_ed25519, verify_bound_payload_mldsa87, verify_bound_payload_p384,
    verify_payload_ed25519, verify_payload_mldsa87, verify_payload_p384, verify_rsa_sha256_digest_b64, PayloadBinding,
    SigningProfile,
};
use offutt_core::enterprise::{
    decode_ed25519_verifying_key_b64, parse_action_receipt_wire, parse_unsigned_payload, sign_envelope_with_profile,
    verify_action_receipt_with_key, verify_any_envelope_with_keys, ActionParams, ActionPayload, AnySignedEnvelope,
    DeviceVerifyingKey, EnrollPayload, EnterpriseSigningKeys, EnterpriseVerifyingKeys, LifecycleAction, PolicyPayload,
    ReceiptVerifyOptions, VerifyOptions, ACTION_SCHEMA, MAX_ENROLL_TTL_SECS, MAX_POLICY_TTL_SECS,
};
use offutt_core::{validate_payload_filename, ReleaseVersion};
use rsa::pkcs8::{EncodePublicKey, LineEnding};
use serde::Serialize;

#[derive(Parser)]
#[command(
    name = "offutt-ctl",
    version,
    about = "Cryptographic hybrid PQC release signing and catalog CLI for Offutt / TitaniumOS"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
enum CliKeygenProfile {
    #[value(name = "all")]
    All,
    #[value(
        name = "hybrid-ed25519-mldsa87",
        alias = "hybrid_ed25519_mldsa87",
        alias = "ed25519+mldsa87"
    )]
    HybridEd25519MlDsa87,
    #[value(
        name = "hybrid-p384-mldsa87",
        alias = "hybrid_p384_mldsa87",
        alias = "ecdsa-p384+mldsa87"
    )]
    HybridP384MlDsa87,
    #[value(name = "pure-mldsa87", alias = "pure_mldsa87", alias = "mldsa87")]
    PureMlDsa87,
}

#[derive(Clone, Copy, ValueEnum)]
enum CliSigningProfile {
    #[value(
        name = "hybrid-ed25519-mldsa87",
        alias = "hybrid_ed25519_mldsa87",
        alias = "ed25519+mldsa87"
    )]
    HybridEd25519MlDsa87,
    #[value(
        name = "hybrid-p384-mldsa87",
        alias = "hybrid_p384_mldsa87",
        alias = "ecdsa-p384+mldsa87"
    )]
    HybridP384MlDsa87,
    #[value(name = "pure-mldsa87", alias = "pure_mldsa87", alias = "mldsa87")]
    PureMlDsa87,
}

impl From<CliSigningProfile> for SigningProfile {
    fn from(value: CliSigningProfile) -> Self {
        match value {
            CliSigningProfile::HybridEd25519MlDsa87 => Self::HybridEd25519MlDsa87,
            CliSigningProfile::HybridP384MlDsa87 => Self::HybridP384MlDsa87,
            CliSigningProfile::PureMlDsa87 => Self::PureMlDsa87,
        }
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Generate Ed25519 / ECDSA P-384 + FIPS 204 ML-DSA-87 catalog/payload keys and RSA payload signing keys.
    Keygen {
        #[arg(long)]
        out_dir: PathBuf,
        #[arg(long, default_value_t = 4096)]
        rsa_bits: usize,
        /// Overwrite existing key files in --out-dir.
        #[arg(long)]
        force: bool,
        /// Key generation profile (default: all).
        #[arg(long, value_enum, default_value_t = CliKeygenProfile::All)]
        profile: CliKeygenProfile,
    },

    /// Initialize an empty signed release catalog (epoch 1, schema v3).
    InitCatalog {
        #[arg(long, default_value = DEFAULT_APP_ID)]
        app_id: String,
        #[arg(long, default_value = DEFAULT_BOARD)]
        board: String,
        #[arg(long, value_enum)]
        profile: Option<CliSigningProfile>,
        #[arg(long)]
        ed25519_key: Option<PathBuf>,
        #[arg(long)]
        p384_key: Option<PathBuf>,
        #[arg(long)]
        mldsa87_key: PathBuf,
        #[arg(long)]
        mldsa87_pubkey: PathBuf,
        #[arg(long)]
        rsa_pubkey: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value_t = 168)]
        ttl_hours: i64,
    },

    /// Sign a single ChromiumOS update payload with RSA, profile classical key (if any), and ML-DSA-87.
    SignPayload {
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        rsa_key: PathBuf,
        #[arg(long, value_enum)]
        profile: Option<CliSigningProfile>,
        #[arg(long)]
        ed25519_key: Option<PathBuf>,
        #[arg(long)]
        p384_key: Option<PathBuf>,
        #[arg(long)]
        mldsa87_key: PathBuf,
        #[arg(long)]
        metadata_size: Option<u64>,
    },

    /// Sign and publish a full or delta payload into a signed catalog.
    Publish {
        #[arg(long)]
        catalog: PathBuf,
        #[arg(long)]
        channel: String,
        #[arg(long)]
        version: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        rsa_key: PathBuf,
        #[arg(long, value_enum)]
        profile: Option<CliSigningProfile>,
        #[arg(long)]
        ed25519_key: Option<PathBuf>,
        #[arg(long)]
        p384_key: Option<PathBuf>,
        #[arg(long)]
        mldsa87_key: PathBuf,
        #[arg(long)]
        mldsa87_pubkey: PathBuf,
        #[arg(long)]
        delta_from: Option<String>,
        #[arg(long)]
        min_version: Option<String>,
        #[arg(long, default_value_t = 100)]
        rollout_pct: u8,
        #[arg(long, default_value_t = 7)]
        max_days_to_scatter: u32,
        #[arg(long)]
        metadata_size: Option<u64>,
        #[arg(long)]
        storage_dir: Option<PathBuf>,
        #[arg(long, default_value_t = 168)]
        ttl_hours: i64,
        #[arg(long)]
        deadline: Option<String>,
        #[arg(long)]
        release_notes_url: Option<String>,
    },

    /// Verify a signed catalog envelope against ML-DSA-87 and profile classical public keys.
    VerifyCatalog {
        #[arg(long)]
        catalog: PathBuf,
        #[arg(long, alias = "ed25519-pubkey")]
        pubkey: Option<PathBuf>,
        #[arg(long)]
        p384_pubkey: Option<PathBuf>,
        #[arg(long)]
        mldsa87_pubkey: PathBuf,
        #[arg(long, value_enum)]
        profile: Option<CliSigningProfile>,
        #[arg(long)]
        allow_expired: bool,
    },

    /// Verify a payload file against RSA metadata, ML-DSA-87, profile classical signature, and SHA-256/SHA-512.
    VerifyPayload {
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        rsa_pubkey: PathBuf,
        #[arg(long, value_enum)]
        profile: Option<CliSigningProfile>,
        #[arg(long)]
        ed25519_pubkey: Option<PathBuf>,
        #[arg(long)]
        p384_pubkey: Option<PathBuf>,
        #[arg(long)]
        mldsa87_pubkey: PathBuf,
        #[arg(long)]
        metadata_sig: String,
        #[arg(long)]
        payload_sig: Option<String>,
        #[arg(long)]
        p384_sig: Option<String>,
        #[arg(long)]
        mldsa87_sig: String,
        #[arg(long)]
        metadata_size: Option<u64>,
        #[arg(long)]
        expected_sha256: Option<String>,
        #[arg(long)]
        expected_sha512: Option<String>,
        /// Verify the v2 signatures that bind the payload to this channel
        /// (as served over Omaha). Requires --version. Without it, the v1
        /// unbound signatures from `sign-payload` are verified.
        #[arg(long)]
        channel: Option<String>,
        /// Target version the v2 signatures are bound to (with --channel).
        #[arg(long)]
        version: Option<String>,
        /// Source version for a delta payload (with --channel/--version).
        #[arg(long)]
        delta_from: Option<String>,
        #[arg(long, default_value = DEFAULT_APP_ID)]
        app_id: String,
        #[arg(long, default_value = DEFAULT_BOARD)]
        board: String,
    },

    /// Re-sign the catalog with a new expiry and epoch+1 (no release changes).
    /// Run on the offline signing host before `expires_at`, so devices keep
    /// receiving a fresh, offline-signed freshness statement.
    RefreshCatalog {
        #[arg(long)]
        catalog: PathBuf,
        #[arg(long, value_enum)]
        profile: Option<CliSigningProfile>,
        #[arg(long)]
        ed25519_key: Option<PathBuf>,
        #[arg(long)]
        p384_key: Option<PathBuf>,
        #[arg(long)]
        mldsa87_key: PathBuf,
        #[arg(long)]
        mldsa87_pubkey: PathBuf,
        #[arg(long, default_value_t = 168)]
        ttl_hours: i64,
    },

    /// Inspect channels, versions, and payload artifacts in a catalog file.
    Inspect {
        #[arg(long)]
        catalog: PathBuf,
    },

    /// Generate offline organization authority keys (Ed25519 / ECDSA P-384 + FIPS 204 ML-DSA-87).
    EntKeygen {
        #[arg(long)]
        out_dir: PathBuf,
        /// Overwrite existing key files in --out-dir.
        #[arg(long)]
        force: bool,
        /// Key generation profile (default: all).
        #[arg(long, value_enum, default_value_t = CliKeygenProfile::All)]
        profile: CliKeygenProfile,
    },

    /// Sign an enterprise enrollment manifest (`titanium-enroll-v1`).
    SignEnroll {
        #[arg(long = "in")]
        input: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        keys: PathBuf,
        #[arg(long, value_enum)]
        profile: Option<CliSigningProfile>,
        #[arg(long)]
        epoch: Option<u64>,
        #[arg(long)]
        ttl_hours: Option<i64>,
    },

    /// Sign an enterprise policy bundle (`titanium-policy-v1`).
    SignPolicy {
        #[arg(long = "in")]
        input: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        keys: PathBuf,
        #[arg(long, value_enum)]
        profile: Option<CliSigningProfile>,
        #[arg(long)]
        epoch: Option<u64>,
        #[arg(long)]
        ttl_hours: Option<i64>,
    },

    /// Sign a single bounded enterprise lifecycle action (`titanium-action-v1`).
    SignAction {
        #[arg(long)]
        org: String,
        #[arg(long)]
        device_id: String,
        #[arg(long)]
        tpm_ek_sha256: String,
        #[arg(long)]
        seq: u64,
        #[arg(long, value_enum)]
        action: CliLifecycleAction,
        #[arg(long, default_value_t = 60)]
        ttl_minutes: i64,
        #[arg(long)]
        action_id: Option<String>,
        #[arg(long)]
        reason: Option<String>,
        #[arg(long)]
        grace_seconds: Option<u32>,
        #[arg(long)]
        keys: PathBuf,
        #[arg(long, value_enum)]
        profile: Option<CliSigningProfile>,
        #[arg(long)]
        out: PathBuf,
    },

    /// Verify a signed enterprise envelope (`titanium-enroll-v1`, `titanium-policy-v1`, or `titanium-action-v1`).
    VerifyEnvelope {
        #[arg(long = "in")]
        input: PathBuf,
        #[arg(long)]
        keys: PathBuf,
        #[arg(long, value_enum)]
        profile: Option<CliSigningProfile>,
        #[arg(long)]
        expected_org: Option<String>,
        #[arg(long)]
        min_epoch: Option<u64>,
        #[arg(long)]
        last_action_seq: Option<u64>,
        #[arg(long)]
        expected_device_id: Option<String>,
        #[arg(long)]
        expected_tpm_ek: Option<String>,
        #[arg(long)]
        allow_expired: bool,
    },

    /// Verify a device-signed `titanium-receipt-v1` action completion receipt (Ed25519 or P-384).
    VerifyReceipt {
        #[arg(long = "in")]
        input: PathBuf,
        /// Device Ed25519 or P-384 public key (Base64 raw/SEC1, or path to PEM/Base64 file).
        #[arg(long)]
        device_pubkey: String,
        #[arg(long)]
        expected_org: Option<String>,
        #[arg(long)]
        expected_device_id: Option<String>,
        #[arg(long)]
        expected_action_id: Option<String>,
        #[arg(long)]
        expected_seq: Option<u64>,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum CliLifecycleAction {
    #[value(name = "FORCE_OTA_CHECK")]
    ForceOtaCheck,
    #[value(name = "LOCK_SESSION")]
    LockSession,
    #[value(name = "REVOKE_AUTH_LEASE")]
    RevokeAuthLease,
    #[value(name = "REBOOT_SCHEDULED")]
    RebootScheduled,
    #[value(name = "REMOTE_WIPE")]
    RemoteWipe,
}

impl From<CliLifecycleAction> for LifecycleAction {
    fn from(value: CliLifecycleAction) -> Self {
        match value {
            CliLifecycleAction::ForceOtaCheck => Self::ForceOtaCheck,
            CliLifecycleAction::LockSession => Self::LockSession,
            CliLifecycleAction::RevokeAuthLease => Self::RevokeAuthLease,
            CliLifecycleAction::RebootScheduled => Self::RebootScheduled,
            CliLifecycleAction::RemoteWipe => Self::RemoteWipe,
        }
    }
}

#[derive(Serialize)]
struct SignedPayloadSummary {
    filename: String,
    size: u64,
    sha256_b64: String,
    sha256_hex: String,
    sha512_b64: String,
    sha512_hex: String,
    metadata_size: u64,
    metadata_signature_rsa: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    signing_profile: Option<SigningProfile>,
    #[serde(skip_serializing_if = "Option::is_none")]
    payload_signature_ed25519: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    payload_signature_p384: Option<String>,
    payload_signature_ml_dsa_87: String,
}

/// Stack size for CLI command execution.
///
/// FIPS 204 ML-DSA-87 key generation and signing allocate large lattice
/// matrices on the stack; in unoptimized debug builds this exceeds the
/// default 1 MiB main-thread stack on Windows MSVC.
const WORKER_STACK_SIZE: usize = 8 * 1024 * 1024;

fn main() -> Result<()> {
    let cli = Cli::parse();
    let handle = std::thread::Builder::new()
        .name("offutt-ctl".to_string())
        .stack_size(WORKER_STACK_SIZE)
        .spawn(move || run(cli))
        .context("failed to spawn offutt-ctl worker thread")?;

    match handle.join() {
        Ok(res) => res,
        Err(payload) => std::panic::resume_unwind(payload),
    }
}

fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Commands::Keygen {
            out_dir,
            rsa_bits,
            force,
            profile,
        } => cmd_keygen(&out_dir, rsa_bits, force, profile),
        Commands::InitCatalog {
            app_id,
            board,
            profile,
            ed25519_key,
            p384_key,
            mldsa87_key,
            mldsa87_pubkey,
            rsa_pubkey,
            out,
            ttl_hours,
        } => cmd_init_catalog(InitCatalogArgs {
            app_id,
            board,
            profile: profile.map(Into::into),
            ed25519_key,
            p384_key,
            mldsa87_key,
            mldsa87_pubkey,
            rsa_pubkey,
            out,
            ttl_hours,
        }),
        Commands::SignPayload {
            file,
            rsa_key,
            profile,
            ed25519_key,
            p384_key,
            mldsa87_key,
            metadata_size,
        } => cmd_sign_payload(SignPayloadArgs {
            file,
            rsa_key,
            profile: profile.map(Into::into),
            ed25519_key,
            p384_key,
            mldsa87_key,
            metadata_size,
        }),
        Commands::Publish {
            catalog,
            channel,
            version,
            file,
            rsa_key,
            profile,
            ed25519_key,
            p384_key,
            mldsa87_key,
            mldsa87_pubkey,
            delta_from,
            min_version,
            rollout_pct,
            max_days_to_scatter,
            metadata_size,
            storage_dir,
            ttl_hours,
            deadline,
            release_notes_url,
        } => cmd_publish(PublishArgs {
            catalog,
            channel,
            version,
            file,
            rsa_key,
            profile: profile.map(Into::into),
            ed25519_key,
            p384_key,
            mldsa87_key,
            mldsa87_pubkey,
            delta_from,
            min_version,
            rollout_pct,
            max_days_to_scatter,
            metadata_size,
            storage_dir,
            ttl_hours,
            deadline,
            release_notes_url,
        }),
        Commands::VerifyCatalog {
            catalog,
            pubkey,
            p384_pubkey,
            mldsa87_pubkey,
            profile,
            allow_expired,
        } => cmd_verify_catalog(
            &catalog,
            pubkey.as_deref(),
            p384_pubkey.as_deref(),
            &mldsa87_pubkey,
            profile.map(Into::into),
            allow_expired,
        ),
        Commands::VerifyPayload {
            file,
            rsa_pubkey,
            profile,
            ed25519_pubkey,
            p384_pubkey,
            mldsa87_pubkey,
            metadata_sig,
            payload_sig,
            p384_sig,
            mldsa87_sig,
            metadata_size,
            expected_sha256,
            expected_sha512,
            channel,
            version,
            delta_from,
            app_id,
            board,
        } => cmd_verify_payload(VerifyPayloadArgs {
            file,
            rsa_pubkey,
            profile: profile.map(Into::into),
            ed25519_pubkey,
            p384_pubkey,
            mldsa87_pubkey,
            metadata_sig,
            payload_sig,
            p384_sig,
            mldsa87_sig,
            metadata_size,
            expected_sha256,
            expected_sha512,
            channel,
            version,
            delta_from,
            app_id,
            board,
        }),
        Commands::RefreshCatalog {
            catalog,
            profile,
            ed25519_key,
            p384_key,
            mldsa87_key,
            mldsa87_pubkey,
            ttl_hours,
        } => cmd_refresh_catalog(RefreshCatalogArgs {
            catalog,
            profile: profile.map(Into::into),
            ed25519_key,
            p384_key,
            mldsa87_key,
            mldsa87_pubkey,
            ttl_hours,
        }),
        Commands::Inspect { catalog } => cmd_inspect(&catalog),
        Commands::EntKeygen {
            out_dir,
            force,
            profile,
        } => cmd_ent_keygen(&out_dir, force, profile),
        Commands::SignEnroll {
            input,
            out,
            keys,
            profile,
            epoch,
            ttl_hours,
        } => cmd_sign_enroll(&input, &out, &keys, profile.map(Into::into), epoch, ttl_hours),
        Commands::SignPolicy {
            input,
            out,
            keys,
            profile,
            epoch,
            ttl_hours,
        } => cmd_sign_policy(&input, &out, &keys, profile.map(Into::into), epoch, ttl_hours),
        Commands::SignAction {
            org,
            device_id,
            tpm_ek_sha256,
            seq,
            action,
            ttl_minutes,
            action_id,
            reason,
            grace_seconds,
            keys,
            profile,
            out,
        } => cmd_sign_action(SignActionArgs {
            org,
            device_id,
            tpm_ek_sha256,
            seq,
            action: action.into(),
            ttl_minutes,
            action_id,
            reason,
            grace_seconds,
            keys,
            profile: profile.map(Into::into),
            out,
        }),
        Commands::VerifyEnvelope {
            input,
            keys,
            profile,
            expected_org,
            min_epoch,
            last_action_seq,
            expected_device_id,
            expected_tpm_ek,
            allow_expired,
        } => cmd_verify_envelope(VerifyEnvelopeArgs {
            input,
            keys,
            profile: profile.map(Into::into),
            expected_org,
            min_epoch,
            last_action_seq,
            expected_device_id,
            expected_tpm_ek,
            allow_expired,
        }),
        Commands::VerifyReceipt {
            input,
            device_pubkey,
            expected_org,
            expected_device_id,
            expected_action_id,
            expected_seq,
        } => cmd_verify_receipt(VerifyReceiptArgs {
            input,
            device_pubkey,
            expected_org,
            expected_device_id,
            expected_action_id,
            expected_seq,
        }),
    }
}

fn refuse_overwrite_keys(out_dir: &Path, filenames: &[&str], force: bool) -> Result<()> {
    if force {
        return Ok(());
    }
    let existing: Vec<String> = filenames
        .iter()
        .filter(|name| out_dir.join(name).exists())
        .map(|name| (*name).to_string())
        .collect();
    if !existing.is_empty() {
        bail!(
            "refusing to overwrite existing key file(s) in '{}': {} (pass --force to overwrite)",
            out_dir.display(),
            existing.join(", ")
        );
    }
    Ok(())
}

fn cmd_keygen(out_dir: &Path, rsa_bits: usize, force: bool, profile: CliKeygenProfile) -> Result<()> {
    fs::create_dir_all(out_dir)?;
    let gen_ed = matches!(profile, CliKeygenProfile::All | CliKeygenProfile::HybridEd25519MlDsa87);
    let gen_p384 = matches!(profile, CliKeygenProfile::All | CliKeygenProfile::HybridP384MlDsa87);

    let mut check_files = vec![
        "offutt-mldsa87.key",
        "offutt-mldsa87.pub",
        "update-payload-key.pem",
        "update-payload-key.pub.pem",
    ];
    if gen_ed {
        check_files.extend(["offutt-ed25519.key", "offutt-ed25519.pub"]);
    }
    if gen_p384 {
        check_files.extend(["offutt-p384.key", "offutt-p384.pub"]);
    }
    refuse_overwrite_keys(out_dir, &check_files, force)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(out_dir, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("failed to set mode 0700 on key directory '{}'", out_dir.display()))?;
    }
    if gen_ed {
        let (ed_sk, _) = generate_ed25519_keypair();
        save_ed25519_keys(
            &ed_sk,
            &out_dir.join("offutt-ed25519.key"),
            &out_dir.join("offutt-ed25519.pub"),
        )?;
    }
    if gen_p384 {
        let (p384_sk, _) = generate_p384_keypair();
        save_p384_keys(
            &p384_sk,
            &out_dir.join("offutt-p384.key"),
            &out_dir.join("offutt-p384.pub"),
        )?;
    }

    let (pqc_pk, pqc_sk) = generate_mldsa87_keypair()?;
    save_mldsa87_keys(
        &pqc_pk,
        &pqc_sk,
        &out_dir.join("offutt-mldsa87.key"),
        &out_dir.join("offutt-mldsa87.pub"),
    )?;

    let (rsa_sk, _) = generate_rsa_keypair(rsa_bits)?;
    save_rsa_keys(
        &rsa_sk,
        &out_dir.join("update-payload-key.pem"),
        &out_dir.join("update-payload-key.pub.pem"),
    )?;

    println!("Generated Offutt signing keys in {}:", out_dir.display());
    if gen_ed {
        println!("  offutt-ed25519.key         (mode 0600, keep offline)");
        println!("  offutt-ed25519.pub         (deploy to offutt-server & device)");
    }
    if gen_p384 {
        println!("  offutt-p384.key            (mode 0600, ECDSA P-384, keep offline)");
        println!("  offutt-p384.pub            (deploy to offutt-server & device)");
    }
    println!("  offutt-mldsa87.key         (mode 0600, FIPS 204 ML-DSA-87, keep offline)");
    println!("  offutt-mldsa87.pub         (deploy to offutt-server & /usr/share/update_engine/)");
    println!("  update-payload-key.pem     (mode 0600, RSA-{rsa_bits}, keep offline)");
    println!("  update-payload-key.pub.pem (deploy to /usr/share/update_engine/)");
    Ok(())
}

fn checked_expiry_max(now: chrono::DateTime<Utc>, ttl_hours: i64, max_hours: i64) -> Result<chrono::DateTime<Utc>> {
    if ttl_hours <= 0 {
        bail!("--ttl-hours must be positive");
    }
    if ttl_hours > max_hours {
        bail!("--ttl-hours ({ttl_hours}) exceeds maximum allowed {max_hours}");
    }
    let ttl = Duration::try_hours(ttl_hours).context("--ttl-hours overflows duration range")?;
    now.checked_add_signed(ttl)
        .context("--ttl-hours overflows UTC timestamp range")
}

fn checked_expiry(now: chrono::DateTime<Utc>, ttl_hours: i64) -> Result<chrono::DateTime<Utc>> {
    checked_expiry_max(now, ttl_hours, MAX_CATALOG_TTL_HOURS)
}

fn resolve_signing_profile(explicit: Option<SigningProfile>, has_ed: bool, has_p384: bool) -> Result<SigningProfile> {
    match explicit {
        Some(p) => {
            match p {
                SigningProfile::HybridEd25519MlDsa87 => {
                    if !has_ed {
                        bail!("--ed25519-key is required for profile {}", p);
                    }
                    if has_p384 {
                        bail!("--p384-key cannot be used with profile {}", p);
                    }
                }
                SigningProfile::HybridP384MlDsa87 => {
                    if !has_p384 {
                        bail!("--p384-key is required for profile {}", p);
                    }
                    if has_ed {
                        bail!("--ed25519-key cannot be used with profile {}", p);
                    }
                }
                SigningProfile::PureMlDsa87 => {
                    if has_ed || has_p384 {
                        bail!("classical keys cannot be used with profile {}", p);
                    }
                }
            }
            Ok(p)
        }
        None => match (has_ed, has_p384) {
            (true, true) => bail!("specify --profile when both --ed25519-key and --p384-key are provided"),
            (true, false) => Ok(SigningProfile::HybridEd25519MlDsa87),
            (false, true) => Ok(SigningProfile::HybridP384MlDsa87),
            (false, false) => Ok(SigningProfile::PureMlDsa87),
        },
    }
}

struct InitCatalogArgs {
    app_id: String,
    board: String,
    profile: Option<SigningProfile>,
    ed25519_key: Option<PathBuf>,
    p384_key: Option<PathBuf>,
    mldsa87_key: PathBuf,
    mldsa87_pubkey: PathBuf,
    rsa_pubkey: PathBuf,
    out: PathBuf,
    ttl_hours: i64,
}

fn cmd_init_catalog(args: InitCatalogArgs) -> Result<()> {
    let profile = resolve_signing_profile(args.profile, args.ed25519_key.is_some(), args.p384_key.is_some())?;
    let now = Utc::now();
    let expires_at = checked_expiry(now, args.ttl_hours)?;
    let pqc_sk = load_mldsa87_private_key(&args.mldsa87_key)?;
    let pqc_pk = load_mldsa87_public_key(&args.mldsa87_pubkey)?;
    let rsa_pk = load_rsa_public_key(&args.rsa_pubkey)?;
    let rsa_pem = rsa_pk.to_public_key_pem(LineEnding::LF)?;

    let catalog = Catalog::empty(args.app_id, args.board, rsa_pem, now, expires_at);
    let envelope = match profile {
        SigningProfile::HybridEd25519MlDsa87 => {
            let ed_sk = load_ed25519_signing_key(args.ed25519_key.as_ref().expect("validated"))?;
            sign_catalog_with_profile(
                &catalog,
                CatalogSigningKeys::HybridEd25519MlDsa87 {
                    ed25519: &ed_sk,
                    mldsa87_priv: &pqc_sk,
                    mldsa87_pub: &pqc_pk,
                },
            )?
        }
        SigningProfile::HybridP384MlDsa87 => {
            let p384_sk = load_p384_signing_key(args.p384_key.as_ref().expect("validated"))?;
            sign_catalog_with_profile(
                &catalog,
                CatalogSigningKeys::HybridP384MlDsa87 {
                    p384: &p384_sk,
                    mldsa87_priv: &pqc_sk,
                    mldsa87_pub: &pqc_pk,
                },
            )?
        }
        SigningProfile::PureMlDsa87 => sign_catalog_with_profile(
            &catalog,
            CatalogSigningKeys::PureMlDsa87 {
                mldsa87_priv: &pqc_sk,
                mldsa87_pub: &pqc_pk,
            },
        )?,
    };
    write_json_atomic(&args.out, &envelope)?;
    println!(
        "Initialized {} catalog at {} (epoch 1, key_id={}, p384_key_id={}, pqc_key_id={})",
        profile,
        args.out.display(),
        envelope.key_id.as_deref().unwrap_or("<none>"),
        envelope.p384_key_id.as_deref().unwrap_or("<none>"),
        envelope.pqc_key_id
    );
    Ok(())
}

struct SignPayloadArgs {
    file: PathBuf,
    rsa_key: PathBuf,
    profile: Option<SigningProfile>,
    ed25519_key: Option<PathBuf>,
    p384_key: Option<PathBuf>,
    mldsa87_key: PathBuf,
    metadata_size: Option<u64>,
}

fn cmd_sign_payload(args: SignPayloadArgs) -> Result<()> {
    let profile = resolve_signing_profile(args.profile, args.ed25519_key.is_some(), args.p384_key.is_some())?;
    let rsa_key = load_rsa_private_key(&args.rsa_key)?;
    let pqc_key = load_mldsa87_private_key(&args.mldsa87_key)?;
    let filename = extract_filename(&args.file)?;

    let digest = sha256_file(&args.file)?;
    let eff_meta_size = resolve_metadata_size(&args.file, args.metadata_size, true)?;
    let meta_digest = sha256_prefix(&args.file, eff_meta_size)?;
    let metadata_signature_rsa = sign_rsa_sha256_digest_b64(&rsa_key, &meta_digest)?;
    let payload_signature_ml_dsa_87 = sign_payload_mldsa87(&pqc_key, &digest)?;

    let (signing_profile, payload_signature_ed25519, payload_signature_p384) = match profile {
        SigningProfile::HybridEd25519MlDsa87 => {
            let ed_key = load_ed25519_signing_key(args.ed25519_key.as_ref().expect("validated"))?;
            (None, Some(sign_payload_ed25519(&ed_key, &digest)), None)
        }
        SigningProfile::HybridP384MlDsa87 => {
            let p384_key = load_p384_signing_key(args.p384_key.as_ref().expect("validated"))?;
            (
                Some(SigningProfile::HybridP384MlDsa87),
                None,
                Some(sign_payload_p384(&p384_key, &digest)),
            )
        }
        SigningProfile::PureMlDsa87 => (Some(SigningProfile::PureMlDsa87), None, None),
    };

    let summary = SignedPayloadSummary {
        filename,
        size: digest.size,
        sha256_b64: digest.sha256_b64,
        sha256_hex: digest.sha256_hex,
        sha512_b64: digest.sha512_b64,
        sha512_hex: digest.sha512_hex,
        metadata_size: eff_meta_size,
        metadata_signature_rsa,
        signing_profile,
        payload_signature_ed25519,
        payload_signature_p384,
        payload_signature_ml_dsa_87,
    };
    println!("{}", serde_json::to_string_pretty(&summary)?);
    Ok(())
}

struct PublishArgs {
    catalog: PathBuf,
    channel: String,
    version: String,
    file: PathBuf,
    rsa_key: PathBuf,
    profile: Option<SigningProfile>,
    ed25519_key: Option<PathBuf>,
    p384_key: Option<PathBuf>,
    mldsa87_key: PathBuf,
    mldsa87_pubkey: PathBuf,
    delta_from: Option<String>,
    min_version: Option<String>,
    rollout_pct: u8,
    max_days_to_scatter: u32,
    metadata_size: Option<u64>,
    storage_dir: Option<PathBuf>,
    ttl_hours: i64,
    deadline: Option<String>,
    release_notes_url: Option<String>,
}

fn cmd_publish(args: PublishArgs) -> Result<()> {
    if args.ttl_hours <= 0 {
        bail!("--ttl-hours must be positive");
    }
    if args.rollout_pct > 100 {
        bail!("--rollout-pct must be between 0 and 100");
    }

    let parsed_ver = ReleaseVersion::parse(&args.version)?;
    let version = parsed_ver.as_str().to_string();
    let channel_name = normalize_channel_name(&args.channel);
    let filename = extract_filename(&args.file)?;

    let rsa_key = load_rsa_private_key(&args.rsa_key)?;
    let pqc_sk = load_mldsa87_private_key(&args.mldsa87_key)?;
    let pqc_pk = load_mldsa87_public_key(&args.mldsa87_pubkey)?;

    let raw_env = fs::read_to_string(&args.catalog)
        .with_context(|| format!("failed to read catalog '{}'", args.catalog.display()))?;
    let envelope: SignedCatalogEnvelope = serde_json::from_str(&raw_env)?;
    let cat_profile = envelope.effective_profile();
    if let Some(expected_profile) = args.profile {
        if expected_profile != cat_profile {
            bail!(
                "catalog profile '{}' does not match --profile '{}'",
                cat_profile,
                expected_profile
            );
        }
    }
    let _ = resolve_signing_profile(Some(cat_profile), args.ed25519_key.is_some(), args.p384_key.is_some())?;

    let ed_sk = match cat_profile {
        SigningProfile::HybridEd25519MlDsa87 => {
            Some(load_ed25519_signing_key(args.ed25519_key.as_ref().expect("validated"))?)
        }
        _ => None,
    };
    let p384_sk = match cat_profile {
        SigningProfile::HybridP384MlDsa87 => Some(load_p384_signing_key(args.p384_key.as_ref().expect("validated"))?),
        _ => None,
    };

    let verify_keys = CatalogVerifyingKeys {
        ed25519: ed_sk.as_ref().map(|k| k.verifying_key()),
        p384: p384_sk.as_ref().map(|k| *k.verifying_key()),
        mldsa87: pqc_pk.clone(),
        allowed_profiles: Some(vec![cat_profile]),
    };

    let now = Utc::now();
    let mut catalog = verify_and_decode_with_profile(&envelope, &verify_keys, now, true)
        .with_context(|| format!("existing catalog failed {} verification", cat_profile))?;

    let rsa_pub_pem = rsa_key.to_public_key().to_public_key_pem(LineEnding::LF)?;
    let catalog_rsa_pem = catalog.rsa_public_key_pem.replace("\r\n", "\n");
    if rsa_pub_pem.trim() != catalog_rsa_pem.trim() {
        bail!("--rsa-key public key does not match catalog.rsa_public_key_pem");
    }

    let delta_from_canon = match args.delta_from {
        Some(ref src) => Some(ReleaseVersion::parse(src)?.as_str().to_string()),
        None => None,
    };

    let digest = sha256_file(&args.file)?;
    let eff_meta_size = resolve_metadata_size(&args.file, args.metadata_size, false)?;
    let meta_digest = sha256_prefix(&args.file, eff_meta_size)?;
    let metadata_signature_rsa = sign_rsa_sha256_digest_b64(&rsa_key, &meta_digest)?;
    // v2: bind the signatures to the catalog's app ID and board, the channel,
    // the target version and (for deltas) the source version, so a compromised
    // server cannot re-label an old payload as a newer release.
    let binding = PayloadBinding::new(
        &catalog.app_id,
        &catalog.board,
        &channel_name,
        &version,
        delta_from_canon.as_deref(),
    );
    let payload_signature_ed25519 = ed_sk
        .as_ref()
        .map(|k| sign_bound_payload_ed25519(k, &digest, &binding))
        .transpose()?;
    let payload_signature_p384 = p384_sk
        .as_ref()
        .map(|k| sign_bound_payload_p384(k, &digest, &binding))
        .transpose()?;
    let payload_signature_ml_dsa_87 = sign_bound_payload_mldsa87(&pqc_sk, &digest, &binding)?;

    let artifact = PayloadArtifact {
        filename: filename.clone(),
        size: digest.size,
        sha256_b64: digest.sha256_b64,
        sha256_hex: digest.sha256_hex,
        sha512_b64: digest.sha512_b64,
        sha512_hex: digest.sha512_hex,
        metadata_size: eff_meta_size,
        metadata_signature_rsa,
        payload_signature_ed25519,
        payload_signature_p384,
        payload_signature_ml_dsa_87,
        is_delta: delta_from_canon.is_some(),
        source_version: delta_from_canon.clone(),
    };

    let channel_entry = catalog
        .channels
        .entry(channel_name.clone())
        .or_insert_with(|| ChannelState {
            name: channel_name.clone(),
            latest_version: None,
            min_allowed_version: None,
            releases: BTreeMap::new(),
        });

    if let Some(ref min_ver_str) = args.min_version {
        let parsed_min = ReleaseVersion::parse(min_ver_str)?;
        channel_entry.min_allowed_version = Some(parsed_min.as_str().to_string());
    }

    if let Some(ref notes_url) = args.release_notes_url {
        let trimmed = notes_url.trim();
        if !trimmed.starts_with("https://") || trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
            bail!("--release-notes-url must be a valid https:// URL without whitespace or control characters");
        }
    }
    if let Some(ref src_ver) = delta_from_canon {
        let parsed_src = ReleaseVersion::parse(src_ver)?;
        if parsed_src >= parsed_ver {
            bail!("delta source version '{src_ver}' must be strictly less than target version '{version}'");
        }
        let release = channel_entry.releases.get_mut(&version).with_context(|| {
            format!("cannot publish delta for '{channel_name}/{version}' before publishing its full payload")
        })?;
        release.delta_payloads.insert(src_ver.clone(), artifact);
    } else {
        let existing_deltas = channel_entry
            .releases
            .get(&version)
            .map(|r| r.delta_payloads.clone())
            .unwrap_or_default();
        channel_entry.releases.insert(
            version.clone(),
            ReleaseEntry {
                version: version.clone(),
                published_at: now,
                rollout_percentage: args.rollout_pct,
                max_days_to_scatter: args.max_days_to_scatter,
                deadline: args.deadline,
                full_payload: artifact,
                delta_payloads: existing_deltas,
                release_notes_url: args.release_notes_url,
            },
        );
        let should_promote = match &channel_entry.latest_version {
            None => true,
            Some(existing) => parsed_ver >= ReleaseVersion::parse(existing)?,
        };
        if should_promote {
            channel_entry.latest_version = Some(version.clone());
        }
    }

    let expires_at = checked_expiry(now, args.ttl_hours)?;
    catalog.epoch = catalog.epoch.checked_add(1).context("catalog epoch overflow")?;
    catalog.generated_at = now;
    catalog.expires_at = expires_at;

    let updated_envelope = match cat_profile {
        SigningProfile::HybridEd25519MlDsa87 => sign_catalog_with_profile(
            &catalog,
            CatalogSigningKeys::HybridEd25519MlDsa87 {
                ed25519: ed_sk.as_ref().expect("validated"),
                mldsa87_priv: &pqc_sk,
                mldsa87_pub: &pqc_pk,
            },
        )?,
        SigningProfile::HybridP384MlDsa87 => sign_catalog_with_profile(
            &catalog,
            CatalogSigningKeys::HybridP384MlDsa87 {
                p384: p384_sk.as_ref().expect("validated"),
                mldsa87_priv: &pqc_sk,
                mldsa87_pub: &pqc_pk,
            },
        )?,
        SigningProfile::PureMlDsa87 => sign_catalog_with_profile(
            &catalog,
            CatalogSigningKeys::PureMlDsa87 {
                mldsa87_priv: &pqc_sk,
                mldsa87_pub: &pqc_pk,
            },
        )?,
    };

    // Copy the payload into storage only after catalog validation and signing
    // succeed so a failed publish never leaves orphaned artifacts behind.
    if let Some(ref storage_dir) = args.storage_dir {
        fs::create_dir_all(storage_dir)?;
        let dest = storage_dir.join(&filename);
        copy_atomic(&args.file, &dest)?;
    }

    write_json_atomic(&args.catalog, &updated_envelope)?;

    println!(
        "Published {} payload '{}' for channel '{}' version {} (new epoch: {}, expires: {})",
        if delta_from_canon.is_some() { "delta" } else { "full" },
        filename,
        channel_name,
        version,
        catalog.epoch,
        catalog.expires_at.to_rfc3339()
    );
    Ok(())
}

fn cmd_verify_catalog(
    catalog_path: &Path,
    pubkey_path: Option<&Path>,
    p384_pubkey_path: Option<&Path>,
    mldsa87_pubkey_path: &Path,
    profile: Option<SigningProfile>,
    allow_expired: bool,
) -> Result<()> {
    let ed_vk = pubkey_path.map(load_ed25519_verifying_key).transpose()?;
    let p384_vk = p384_pubkey_path.map(load_p384_verifying_key).transpose()?;
    let pqc_pk = load_mldsa87_public_key(mldsa87_pubkey_path)?;
    let raw = fs::read_to_string(catalog_path)?;
    let envelope: SignedCatalogEnvelope = serde_json::from_str(&raw)?;
    let keys = CatalogVerifyingKeys {
        ed25519: ed_vk,
        p384: p384_vk,
        mldsa87: pqc_pk,
        allowed_profiles: profile.map(|p| vec![p]),
    };
    let catalog = verify_and_decode_with_profile(&envelope, &keys, Utc::now(), allow_expired)?;
    println!(
        "Catalog OK: profile={} app_id={} board={} epoch={} key_id={} p384_key_id={} pqc_key_id={} expires_at={}",
        envelope.effective_profile(),
        catalog.app_id,
        catalog.board,
        catalog.epoch,
        envelope.key_id.as_deref().unwrap_or("<none>"),
        envelope.p384_key_id.as_deref().unwrap_or("<none>"),
        envelope.pqc_key_id,
        catalog.expires_at.to_rfc3339()
    );
    Ok(())
}

struct VerifyPayloadArgs {
    file: PathBuf,
    rsa_pubkey: PathBuf,
    profile: Option<SigningProfile>,
    ed25519_pubkey: Option<PathBuf>,
    p384_pubkey: Option<PathBuf>,
    mldsa87_pubkey: PathBuf,
    metadata_sig: String,
    payload_sig: Option<String>,
    p384_sig: Option<String>,
    mldsa87_sig: String,
    metadata_size: Option<u64>,
    expected_sha256: Option<String>,
    expected_sha512: Option<String>,
    channel: Option<String>,
    version: Option<String>,
    delta_from: Option<String>,
    app_id: String,
    board: String,
}

fn cmd_verify_payload(args: VerifyPayloadArgs) -> Result<()> {
    let has_ed = args.ed25519_pubkey.is_some() || args.payload_sig.is_some();
    let has_p384 = args.p384_pubkey.is_some() || args.p384_sig.is_some();
    let profile = match args.profile {
        Some(p) => {
            match p {
                SigningProfile::HybridEd25519MlDsa87 => {
                    if args.ed25519_pubkey.is_none() || args.payload_sig.is_none() {
                        bail!("--ed25519-pubkey and --payload-sig are required for profile {p}");
                    }
                    if has_p384 {
                        bail!("--p384-pubkey/--p384-sig cannot be used with profile {p}");
                    }
                }
                SigningProfile::HybridP384MlDsa87 => {
                    if args.p384_pubkey.is_none() || args.p384_sig.is_none() {
                        bail!("--p384-pubkey and --p384-sig are required for profile {p}");
                    }
                    if has_ed {
                        bail!("--ed25519-pubkey/--payload-sig cannot be used with profile {p}");
                    }
                }
                SigningProfile::PureMlDsa87 => {
                    if has_ed || has_p384 {
                        bail!("classical pubkeys/signatures cannot be used with profile {p}");
                    }
                }
            }
            p
        }
        None => match (has_ed, has_p384) {
            (true, true) => bail!("specify --profile when both Ed25519 and P-384 arguments are provided"),
            (true, false) => {
                if args.ed25519_pubkey.is_none() || args.payload_sig.is_none() {
                    bail!("--ed25519-pubkey and --payload-sig must be provided together");
                }
                SigningProfile::HybridEd25519MlDsa87
            }
            (false, true) => {
                if args.p384_pubkey.is_none() || args.p384_sig.is_none() {
                    bail!("--p384-pubkey and --p384-sig must be provided together");
                }
                SigningProfile::HybridP384MlDsa87
            }
            (false, false) => SigningProfile::PureMlDsa87,
        },
    };

    let rsa_pk = load_rsa_public_key(&args.rsa_pubkey)?;
    let ed_vk = args
        .ed25519_pubkey
        .as_deref()
        .map(load_ed25519_verifying_key)
        .transpose()?;
    let p384_vk = args.p384_pubkey.as_deref().map(load_p384_verifying_key).transpose()?;
    let pqc_pk = load_mldsa87_public_key(&args.mldsa87_pubkey)?;
    let digest = sha256_file(&args.file)?;

    if let Some(expected) = args.expected_sha256 {
        let normalized = expected.trim();
        let matches = normalized.eq_ignore_ascii_case(&digest.sha256_hex) || normalized == digest.sha256_b64;
        if !matches {
            bail!(
                "SHA-256 mismatch: expected '{}', got hex '{}' (b64 '{}')",
                normalized,
                digest.sha256_hex,
                digest.sha256_b64
            );
        }
    }

    if let Some(expected512) = args.expected_sha512 {
        let normalized = expected512.trim();
        let matches = normalized.eq_ignore_ascii_case(&digest.sha512_hex) || normalized == digest.sha512_b64;
        if !matches {
            bail!(
                "SHA-512 mismatch: expected '{}', got hex '{}' (b64 '{}')",
                normalized,
                digest.sha512_hex,
                digest.sha512_b64
            );
        }
    }

    let eff_meta_size = resolve_metadata_size(&args.file, args.metadata_size, true)?;
    let meta_digest = sha256_prefix(&args.file, eff_meta_size)?;
    verify_rsa_sha256_digest_b64(&rsa_pk, &meta_digest, &args.metadata_sig)?;
    match (&args.channel, &args.version) {
        (Some(channel), Some(version)) => {
            ReleaseVersion::parse(version)?;
            let binding = PayloadBinding::new(&args.app_id, &args.board, channel, version, args.delta_from.as_deref());
            match profile {
                SigningProfile::HybridEd25519MlDsa87 => {
                    verify_bound_payload_ed25519(
                        ed_vk.as_ref().expect("validated"),
                        &digest,
                        &binding,
                        args.payload_sig.as_deref().expect("validated"),
                    )
                    .context("v2 Ed25519 payload signature (bound to app/board/channel/version)")?;
                }
                SigningProfile::HybridP384MlDsa87 => {
                    verify_bound_payload_p384(
                        p384_vk.as_ref().expect("validated"),
                        &digest,
                        &binding,
                        args.p384_sig.as_deref().expect("validated"),
                    )
                    .context("v2 P-384 payload signature (bound to app/board/channel/version)")?;
                }
                SigningProfile::PureMlDsa87 => {}
            }
            verify_bound_payload_mldsa87(&pqc_pk, &digest, &binding, &args.mldsa87_sig)
                .context("v2 ML-DSA-87 payload signature (bound to app/board/channel/version)")?;
        }
        (None, None) => {
            if args.delta_from.is_some() {
                bail!("--delta-from requires --channel and --version");
            }
            match profile {
                SigningProfile::HybridEd25519MlDsa87 => {
                    verify_payload_ed25519(
                        ed_vk.as_ref().expect("validated"),
                        &digest,
                        args.payload_sig.as_deref().expect("validated"),
                    )?;
                }
                SigningProfile::HybridP384MlDsa87 => {
                    verify_payload_p384(
                        p384_vk.as_ref().expect("validated"),
                        &digest,
                        args.p384_sig.as_deref().expect("validated"),
                    )?;
                }
                SigningProfile::PureMlDsa87 => {}
            }
            verify_payload_mldsa87(&pqc_pk, &digest, &args.mldsa87_sig)?;
        }
        _ => bail!("--channel and --version must be given together"),
    }

    println!(
        "Payload OK: profile={} file={} size={} sha256={} sha512={} metadata_rsa=valid payload_ed25519={} payload_p384={} payload_mldsa87=valid",
        profile,
        args.file.display(),
        digest.size,
        digest.sha256_hex,
        digest.sha512_hex,
        if matches!(profile, SigningProfile::HybridEd25519MlDsa87) { "valid" } else { "omitted" },
        if matches!(profile, SigningProfile::HybridP384MlDsa87) { "valid" } else { "omitted" }
    );
    Ok(())
}

fn cmd_inspect(catalog_path: &Path) -> Result<()> {
    let raw = fs::read_to_string(catalog_path)?;
    let envelope: SignedCatalogEnvelope = serde_json::from_str(&raw)?;
    let catalog: Catalog = serde_json::from_str(&envelope.catalog_json)?;

    println!(
        "Catalog: {} [UNVERIFIED — run verify-catalog before trusting]",
        catalog_path.display()
    );
    println!("  Profile:      {}", envelope.effective_profile());
    println!("  Schema:       v{}", catalog.schema_version);
    println!("  App ID:       {}", catalog.app_id);
    println!("  Board:        {}", catalog.board);
    println!("  Epoch:        {}", catalog.epoch);
    if let Some(ref kid) = envelope.key_id {
        println!("  Key ID:       {kid} (Ed25519)");
    }
    if let Some(ref p384_kid) = envelope.p384_key_id {
        println!("  P-384 Key ID: {p384_kid} (ECDSA P-384)");
    }
    println!("  PQC Key ID:   {} (ML-DSA-87)", envelope.pqc_key_id);
    println!("  Generated At: {}", catalog.generated_at.to_rfc3339());
    println!("  Expires At:   {}", catalog.expires_at.to_rfc3339());
    println!("  Channels:");
    for (name, ch) in &catalog.channels {
        println!(
            "    - {}: latest={} min_allowed={} releases={}",
            name,
            ch.latest_version.as_deref().unwrap_or("<none>"),
            ch.min_allowed_version.as_deref().unwrap_or("<none>"),
            ch.releases.len()
        );
        for (ver, rel) in &ch.releases {
            println!(
                "        * {} (rollout={}%, full={}, deltas={})",
                ver,
                rel.rollout_percentage,
                rel.full_payload.filename,
                rel.delta_payloads.len()
            );
        }
    }
    Ok(())
}

fn extract_filename(path: &Path) -> Result<String> {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .context("payload path has no valid UTF-8 filename")?;
    validate_payload_filename(name)?;
    Ok(name.to_string())
}

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn create_exclusive_temp_file(parent: &Path, file_name: &str) -> Result<(PathBuf, File)> {
    for _ in 0..64 {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = Utc::now().timestamp_nanos_opt().unwrap_or(0) as u64;
        let nonce = nanos
            .wrapping_mul(6364136223846793005)
            .wrapping_add(seq.wrapping_mul(1442695040888963407));
        let candidate = parent.join(format!(".{file_name}.tmp.{}.{nonce:016x}", std::process::id()));
        match OpenOptions::new().write(true).create_new(true).open(&candidate) {
            Ok(file) => return Ok((candidate, file)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err.into()),
        }
    }
    bail!(
        "failed to create unique temporary file in '{}' after 64 attempts",
        parent.display()
    )
}

fn write_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .context("invalid output path")?;
    let json = serde_json::to_string_pretty(value)?;
    let (tmp_path, mut f) = create_exclusive_temp_file(parent, file_name)?;
    let write_res = (|| -> Result<()> {
        f.write_all(json.as_bytes())?;
        f.write_all(b"\n")?;
        f.sync_all()?;
        Ok(())
    })();
    drop(f);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    Ok(())
}

fn copy_atomic(src: &Path, dst: &Path) -> Result<()> {
    if matches!((src.canonicalize(), dst.canonicalize()), (Ok(a), Ok(b)) if a == b) {
        return Ok(());
    }
    let parent = dst
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = dst
        .file_name()
        .and_then(|n| n.to_str())
        .context("invalid destination path")?;
    let mut reader = File::open(src)?;
    let (tmp_path, mut writer) = create_exclusive_temp_file(parent, file_name)?;
    let copy_res = (|| -> Result<()> {
        let mut buf = [0u8; 64 * 1024];
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            writer.write_all(&buf[..n])?;
        }
        writer.sync_all()?;
        Ok(())
    })();
    drop(writer);
    if let Err(err) = copy_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp_path, dst) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.into());
    }
    Ok(())
}

struct RefreshCatalogArgs {
    catalog: PathBuf,
    profile: Option<SigningProfile>,
    ed25519_key: Option<PathBuf>,
    p384_key: Option<PathBuf>,
    mldsa87_key: PathBuf,
    mldsa87_pubkey: PathBuf,
    ttl_hours: i64,
}

fn cmd_refresh_catalog(args: RefreshCatalogArgs) -> Result<()> {
    let now = Utc::now();
    let expires_at = checked_expiry(now, args.ttl_hours)?;
    let pqc_sk = load_mldsa87_private_key(&args.mldsa87_key)?;
    let pqc_pk = load_mldsa87_public_key(&args.mldsa87_pubkey)?;

    let raw_env = fs::read_to_string(&args.catalog)
        .with_context(|| format!("failed to read catalog '{}'", args.catalog.display()))?;
    let envelope: SignedCatalogEnvelope = serde_json::from_str(&raw_env)?;
    let cat_profile = envelope.effective_profile();
    if let Some(expected) = args.profile {
        if expected != cat_profile {
            bail!("catalog profile '{cat_profile}' does not match --profile '{expected}'");
        }
    }
    let _ = resolve_signing_profile(Some(cat_profile), args.ed25519_key.is_some(), args.p384_key.is_some())?;

    let ed_sk = match cat_profile {
        SigningProfile::HybridEd25519MlDsa87 => {
            Some(load_ed25519_signing_key(args.ed25519_key.as_ref().expect("validated"))?)
        }
        _ => None,
    };
    let p384_sk = match cat_profile {
        SigningProfile::HybridP384MlDsa87 => Some(load_p384_signing_key(args.p384_key.as_ref().expect("validated"))?),
        _ => None,
    };

    let verify_keys = CatalogVerifyingKeys {
        ed25519: ed_sk.as_ref().map(|k| k.verifying_key()),
        p384: p384_sk.as_ref().map(|k| *k.verifying_key()),
        mldsa87: pqc_pk.clone(),
        allowed_profiles: Some(vec![cat_profile]),
    };

    let mut catalog = verify_and_decode_with_profile(&envelope, &verify_keys, now, true)
        .with_context(|| format!("existing catalog failed {} verification", cat_profile))?;

    catalog.epoch = catalog.epoch.checked_add(1).context("catalog epoch overflow")?;
    catalog.generated_at = now;
    catalog.expires_at = expires_at;

    let updated = match cat_profile {
        SigningProfile::HybridEd25519MlDsa87 => sign_catalog_with_profile(
            &catalog,
            CatalogSigningKeys::HybridEd25519MlDsa87 {
                ed25519: ed_sk.as_ref().expect("validated"),
                mldsa87_priv: &pqc_sk,
                mldsa87_pub: &pqc_pk,
            },
        )?,
        SigningProfile::HybridP384MlDsa87 => sign_catalog_with_profile(
            &catalog,
            CatalogSigningKeys::HybridP384MlDsa87 {
                p384: p384_sk.as_ref().expect("validated"),
                mldsa87_priv: &pqc_sk,
                mldsa87_pub: &pqc_pk,
            },
        )?,
        SigningProfile::PureMlDsa87 => sign_catalog_with_profile(
            &catalog,
            CatalogSigningKeys::PureMlDsa87 {
                mldsa87_priv: &pqc_sk,
                mldsa87_pub: &pqc_pk,
            },
        )?,
    };
    write_json_atomic(&args.catalog, &updated)?;
    println!(
        "Refreshed {} catalog {} (new epoch: {}, expires: {})",
        cat_profile,
        args.catalog.display(),
        catalog.epoch,
        catalog.expires_at.to_rfc3339()
    );
    Ok(())
}

/// Determines the byte length covered by `MetadataSignatureRsa`.
///
/// For ChromiumOS `CrAU` payloads the size is read from the payload header;
/// an explicit `--metadata-size` must agree with it.
///
/// For non-`CrAU` files, `publish` (`allow_whole_file = false`) requires an
/// explicit `--metadata-size`, because a whole-file signature is rejected by
/// update_engine. `sign-payload` / `verify-payload` (`allow_whole_file = true`)
/// keep signing the whole file, which is what detached disk-image
/// signatures (`<image>.offutt.sig.json`) use.
fn resolve_metadata_size(file: &Path, explicit: Option<u64>, allow_whole_file: bool) -> Result<u64> {
    let parsed =
        crau_metadata_size(file).with_context(|| format!("failed to read CrAU header of {}", file.display()))?;
    match (parsed, explicit) {
        (Some(p), Some(e)) if p != e => bail!(
            "--metadata-size {e} does not match the CrAU payload header ({p}) in {}",
            file.display()
        ),
        (Some(p), _) => Ok(p),
        (None, Some(e)) => Ok(e),
        (None, None) if allow_whole_file => Ok(fs::metadata(file)?.len()),
        (None, None) => bail!(
            "{} is not a CrAU update payload; pass --metadata-size explicitly",
            file.display()
        ),
    }
}

fn now_utc_whole_secs() -> DateTime<Utc> {
    DateTime::from_timestamp(Utc::now().timestamp(), 0).expect("current UTC timestamp in range")
}

fn checked_expiry_minutes(now: DateTime<Utc>, ttl_minutes: i64) -> Result<DateTime<Utc>> {
    if ttl_minutes <= 0 {
        bail!("--ttl-minutes must be positive");
    }
    let ttl = Duration::try_minutes(ttl_minutes).context("--ttl-minutes overflows duration range")?;
    now.checked_add_signed(ttl)
        .context("--ttl-minutes overflows UTC timestamp range")
}

fn resolve_key_file(keys_dir: &Path, primary: &str, fallback: &str) -> Result<PathBuf> {
    let p = keys_dir.join(primary);
    if p.is_file() {
        return Ok(p);
    }
    let f = keys_dir.join(fallback);
    if f.is_file() {
        return Ok(f);
    }
    bail!(
        "key file not found in '{}' (expected '{}' or '{}')",
        keys_dir.display(),
        primary,
        fallback
    )
}

fn resolve_optional_key_file(keys_dir: &Path, primary: &str, fallback: &str) -> Option<PathBuf> {
    let p = keys_dir.join(primary);
    if p.is_file() {
        return Some(p);
    }
    let f = keys_dir.join(fallback);
    if f.is_file() {
        return Some(f);
    }
    None
}

enum LoadedEnterpriseSigningKeys {
    HybridEd25519MlDsa87 {
        ed25519: ed25519_dalek::SigningKey,
        mldsa87_priv: fips204::ml_dsa_87::PrivateKey,
        mldsa87_pub: fips204::ml_dsa_87::PublicKey,
    },
    HybridP384MlDsa87 {
        p384: offutt_core::P384SigningKey,
        mldsa87_priv: fips204::ml_dsa_87::PrivateKey,
        mldsa87_pub: fips204::ml_dsa_87::PublicKey,
    },
    PureMlDsa87 {
        mldsa87_priv: fips204::ml_dsa_87::PrivateKey,
        mldsa87_pub: fips204::ml_dsa_87::PublicKey,
    },
}

impl LoadedEnterpriseSigningKeys {
    fn as_ref(&self) -> EnterpriseSigningKeys<'_> {
        match self {
            Self::HybridEd25519MlDsa87 {
                ed25519,
                mldsa87_priv,
                mldsa87_pub,
            } => EnterpriseSigningKeys::HybridEd25519MlDsa87 {
                ed25519,
                mldsa87_priv,
                mldsa87_pub,
            },
            Self::HybridP384MlDsa87 {
                p384,
                mldsa87_priv,
                mldsa87_pub,
            } => EnterpriseSigningKeys::HybridP384MlDsa87 {
                p384,
                mldsa87_priv,
                mldsa87_pub,
            },
            Self::PureMlDsa87 {
                mldsa87_priv,
                mldsa87_pub,
            } => EnterpriseSigningKeys::PureMlDsa87 {
                mldsa87_priv,
                mldsa87_pub,
            },
        }
    }
}

fn load_enterprise_signing_keys(
    keys_dir: &Path,
    explicit_profile: Option<SigningProfile>,
) -> Result<LoadedEnterpriseSigningKeys> {
    let pqc_key_path = resolve_key_file(keys_dir, "org-mldsa87.key", "offutt-mldsa87.key")?;
    let pqc_pub_path = resolve_key_file(keys_dir, "org-mldsa87.pub", "offutt-mldsa87.pub")?;
    let pqc_sk = load_mldsa87_private_key(&pqc_key_path)?;
    let pqc_pk = load_mldsa87_public_key(&pqc_pub_path)?;

    let ed_path = resolve_optional_key_file(keys_dir, "org-ed25519.key", "offutt-ed25519.key");
    let p384_path = resolve_optional_key_file(keys_dir, "org-p384.key", "offutt-p384.key");

    let profile = match explicit_profile {
        Some(p) => p,
        None => {
            if ed_path.is_some() {
                SigningProfile::HybridEd25519MlDsa87
            } else if p384_path.is_some() {
                SigningProfile::HybridP384MlDsa87
            } else {
                SigningProfile::PureMlDsa87
            }
        }
    };

    match profile {
        SigningProfile::HybridEd25519MlDsa87 => {
            let path = resolve_key_file(keys_dir, "org-ed25519.key", "offutt-ed25519.key")?;
            Ok(LoadedEnterpriseSigningKeys::HybridEd25519MlDsa87 {
                ed25519: load_ed25519_signing_key(&path)?,
                mldsa87_priv: pqc_sk,
                mldsa87_pub: pqc_pk,
            })
        }
        SigningProfile::HybridP384MlDsa87 => {
            let path = resolve_key_file(keys_dir, "org-p384.key", "offutt-p384.key")?;
            Ok(LoadedEnterpriseSigningKeys::HybridP384MlDsa87 {
                p384: load_p384_signing_key(&path)?,
                mldsa87_priv: pqc_sk,
                mldsa87_pub: pqc_pk,
            })
        }
        SigningProfile::PureMlDsa87 => Ok(LoadedEnterpriseSigningKeys::PureMlDsa87 {
            mldsa87_priv: pqc_sk,
            mldsa87_pub: pqc_pk,
        }),
    }
}

fn load_enterprise_verifying_keys(
    keys_dir: &Path,
    explicit_profile: Option<SigningProfile>,
) -> Result<EnterpriseVerifyingKeys> {
    let pqc_pub_path = resolve_key_file(keys_dir, "org-mldsa87.pub", "offutt-mldsa87.pub")?;
    let pqc_pk = load_mldsa87_public_key(&pqc_pub_path)?;

    let ed25519 = resolve_optional_key_file(keys_dir, "org-ed25519.pub", "offutt-ed25519.pub")
        .as_deref()
        .map(load_ed25519_verifying_key)
        .transpose()?;
    let p384 = resolve_optional_key_file(keys_dir, "org-p384.pub", "offutt-p384.pub")
        .as_deref()
        .map(load_p384_verifying_key)
        .transpose()?;

    Ok(EnterpriseVerifyingKeys {
        ed25519,
        p384,
        mldsa87: pqc_pk,
        allowed_profiles: explicit_profile.map(|p| vec![p]),
    })
}

fn cmd_ent_keygen(out_dir: &Path, force: bool, profile: CliKeygenProfile) -> Result<()> {
    fs::create_dir_all(out_dir)?;
    let gen_ed = matches!(profile, CliKeygenProfile::All | CliKeygenProfile::HybridEd25519MlDsa87);
    let gen_p384 = matches!(profile, CliKeygenProfile::All | CliKeygenProfile::HybridP384MlDsa87);

    let mut check_files = vec!["org-mldsa87.key", "org-mldsa87.pub"];
    if gen_ed {
        check_files.extend(["org-ed25519.key", "org-ed25519.pub"]);
    }
    if gen_p384 {
        check_files.extend(["org-p384.key", "org-p384.pub"]);
    }
    refuse_overwrite_keys(out_dir, &check_files, force)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(out_dir, fs::Permissions::from_mode(0o700))
            .with_context(|| format!("failed to set mode 0700 on key directory '{}'", out_dir.display()))?;
    }

    println!(
        "Generated TitaniumOS enterprise authority keys in {}:",
        out_dir.display()
    );
    if gen_ed {
        let (ed_sk, ed_vk) = generate_ed25519_keypair();
        save_ed25519_keys(
            &ed_sk,
            &out_dir.join("org-ed25519.key"),
            &out_dir.join("org-ed25519.pub"),
        )?;
        println!("  org-ed25519.key  (mode 0600, keep offline)");
        println!("  org-ed25519.pub  (key_id={})", ed25519_key_id(&ed_vk));
    }
    if gen_p384 {
        let (p384_sk, p384_vk) = generate_p384_keypair();
        save_p384_keys(&p384_sk, &out_dir.join("org-p384.key"), &out_dir.join("org-p384.pub"))?;
        println!("  org-p384.key     (mode 0600, ECDSA P-384, keep offline)");
        println!("  org-p384.pub     (p384_key_id={})", p384_key_id(&p384_vk));
    }

    let (pqc_pk, pqc_sk) = generate_mldsa87_keypair()?;
    save_mldsa87_keys(
        &pqc_pk,
        &pqc_sk,
        &out_dir.join("org-mldsa87.key"),
        &out_dir.join("org-mldsa87.pub"),
    )?;
    println!("  org-mldsa87.key  (mode 0600, FIPS 204 ML-DSA-87, keep offline)");
    println!("  org-mldsa87.pub  (pqc_key_id={})", mldsa87_key_id(&pqc_pk));
    Ok(())
}

fn cmd_sign_enroll(
    input: &Path,
    out: &Path,
    keys_dir: &Path,
    profile: Option<SigningProfile>,
    epoch: Option<u64>,
    ttl_hours: Option<i64>,
) -> Result<()> {
    let raw =
        fs::read_to_string(input).with_context(|| format!("failed to read enrollment JSON '{}'", input.display()))?;
    let mut payload: EnrollPayload = parse_unsigned_payload(&raw)?;
    if let Some(ep) = epoch {
        payload.epoch = ep;
    }
    if let Some(hours) = ttl_hours {
        let now = now_utc_whole_secs();
        payload.issued_at = now;
        payload.expires_at = checked_expiry_max(now, hours, MAX_ENROLL_TTL_SECS / 3600)?;
    }

    let loaded_keys = load_enterprise_signing_keys(keys_dir, profile)?;
    let envelope = sign_envelope_with_profile(&payload, loaded_keys.as_ref())?;
    write_json_atomic(out, &envelope)?;
    println!(
        "Signed titanium-enroll-v1 -> {} (profile={} org={} epoch={} key_id={} p384_key_id={} pqc_key_id={} expires_at={})",
        out.display(),
        envelope.effective_profile(),
        envelope.payload.org_id,
        envelope.payload.epoch,
        envelope.key_id.as_deref().unwrap_or("<none>"),
        envelope.p384_key_id.as_deref().unwrap_or("<none>"),
        envelope.pqc_key_id,
        envelope.payload.expires_at.to_rfc3339()
    );
    Ok(())
}

fn cmd_sign_policy(
    input: &Path,
    out: &Path,
    keys_dir: &Path,
    profile: Option<SigningProfile>,
    epoch: Option<u64>,
    ttl_hours: Option<i64>,
) -> Result<()> {
    let raw = fs::read_to_string(input).with_context(|| format!("failed to read policy JSON '{}'", input.display()))?;
    let mut payload: PolicyPayload = parse_unsigned_payload(&raw)?;
    if let Some(ep) = epoch {
        payload.policy_epoch = ep;
    }
    if let Some(hours) = ttl_hours {
        let now = now_utc_whole_secs();
        payload.issued_at = now;
        payload.expires_at = checked_expiry_max(now, hours, MAX_POLICY_TTL_SECS / 3600)?;
    }

    let loaded_keys = load_enterprise_signing_keys(keys_dir, profile)?;
    let envelope = sign_envelope_with_profile(&payload, loaded_keys.as_ref())?;
    write_json_atomic(out, &envelope)?;
    println!(
        "Signed titanium-policy-v1 -> {} (profile={} org={} scope={} policy_epoch={} key_id={} p384_key_id={} pqc_key_id={} expires_at={})",
        out.display(),
        envelope.effective_profile(),
        envelope.payload.org_id,
        envelope.payload.scope,
        envelope.payload.policy_epoch,
        envelope.key_id.as_deref().unwrap_or("<none>"),
        envelope.p384_key_id.as_deref().unwrap_or("<none>"),
        envelope.pqc_key_id,
        envelope.payload.expires_at.to_rfc3339()
    );
    Ok(())
}

struct SignActionArgs {
    org: String,
    device_id: String,
    tpm_ek_sha256: String,
    seq: u64,
    action: LifecycleAction,
    ttl_minutes: i64,
    action_id: Option<String>,
    reason: Option<String>,
    grace_seconds: Option<u32>,
    keys: PathBuf,
    profile: Option<SigningProfile>,
    out: PathBuf,
}

fn cmd_sign_action(args: SignActionArgs) -> Result<()> {
    let now = now_utc_whole_secs();
    let expires_at = checked_expiry_minutes(now, args.ttl_minutes)?;
    let action_id = args
        .action_id
        .unwrap_or_else(|| format!("act-{}-{:05}", now.format("%Y%m%d"), args.seq));

    let payload = ActionPayload {
        schema: ACTION_SCHEMA.to_string(),
        org_id: args.org,
        action_id,
        target_device_id: args.device_id,
        tpm_ek_sha256: args.tpm_ek_sha256,
        action_seq: args.seq,
        action: args.action,
        params: ActionParams {
            reason: args.reason,
            grace_seconds: args.grace_seconds,
        },
        issued_at: now,
        expires_at,
    };

    let loaded_keys = load_enterprise_signing_keys(&args.keys, args.profile)?;
    let envelope = sign_envelope_with_profile(&payload, loaded_keys.as_ref())?;
    write_json_atomic(&args.out, &envelope)?;
    println!(
        "Signed titanium-action-v1 -> {} (profile={} org={} device={} seq={} action={} key_id={} p384_key_id={} pqc_key_id={} expires_at={})",
        args.out.display(),
        envelope.effective_profile(),
        envelope.payload.org_id,
        envelope.payload.target_device_id,
        envelope.payload.action_seq,
        envelope.payload.action.as_str(),
        envelope.key_id.as_deref().unwrap_or("<none>"),
        envelope.p384_key_id.as_deref().unwrap_or("<none>"),
        envelope.pqc_key_id,
        envelope.payload.expires_at.to_rfc3339()
    );
    Ok(())
}

struct VerifyEnvelopeArgs {
    input: PathBuf,
    keys: PathBuf,
    profile: Option<SigningProfile>,
    expected_org: Option<String>,
    min_epoch: Option<u64>,
    last_action_seq: Option<u64>,
    expected_device_id: Option<String>,
    expected_tpm_ek: Option<String>,
    allow_expired: bool,
}

fn cmd_verify_envelope(args: VerifyEnvelopeArgs) -> Result<()> {
    let verifying_keys = load_enterprise_verifying_keys(&args.keys, args.profile)?;
    let raw = fs::read_to_string(&args.input)
        .with_context(|| format!("failed to read envelope '{}'", args.input.display()))?;
    let opts = VerifyOptions {
        now: now_utc_whole_secs(),
        allow_expired: args.allow_expired,
        expected_org_id: args.expected_org,
        min_epoch: args.min_epoch,
        last_action_seq: args.last_action_seq,
        expected_device_id: args.expected_device_id,
        expected_tpm_ek_sha256: args.expected_tpm_ek,
    };

    let verified = verify_any_envelope_with_keys(&raw, &verifying_keys, &opts)?;
    match &verified {
        AnySignedEnvelope::Enroll(e) => println!(
            "Envelope OK: profile={} schema={} org_id={} epoch={} key_id={} p384_key_id={} pqc_key_id={} expires_at={}",
            verified.signing_profile(),
            verified.schema(),
            e.payload.org_id,
            e.payload.epoch,
            e.key_id.as_deref().unwrap_or("<none>"),
            e.p384_key_id.as_deref().unwrap_or("<none>"),
            e.pqc_key_id,
            e.payload.expires_at.to_rfc3339()
        ),
        AnySignedEnvelope::Policy(p) => println!(
            "Envelope OK: profile={} schema={} org_id={} scope={} policy_epoch={} key_id={} p384_key_id={} pqc_key_id={} expires_at={}",
            verified.signing_profile(),
            verified.schema(),
            p.payload.org_id,
            p.payload.scope,
            p.payload.policy_epoch,
            p.key_id.as_deref().unwrap_or("<none>"),
            p.p384_key_id.as_deref().unwrap_or("<none>"),
            p.pqc_key_id,
            p.payload.expires_at.to_rfc3339()
        ),
        AnySignedEnvelope::Action(a) => println!(
            "Envelope OK: profile={} schema={} org_id={} device={} seq={} action={} key_id={} p384_key_id={} pqc_key_id={} expires_at={}",
            verified.signing_profile(),
            verified.schema(),
            a.payload.org_id,
            a.payload.target_device_id,
            a.payload.action_seq,
            a.payload.action.as_str(),
            a.key_id.as_deref().unwrap_or("<none>"),
            a.p384_key_id.as_deref().unwrap_or("<none>"),
            a.pqc_key_id,
            a.payload.expires_at.to_rfc3339()
        ),
    }
    Ok(())
}

struct VerifyReceiptArgs {
    input: PathBuf,
    device_pubkey: String,
    expected_org: Option<String>,
    expected_device_id: Option<String>,
    expected_action_id: Option<String>,
    expected_seq: Option<u64>,
}

fn load_device_verifying_key(spec: &str) -> Result<DeviceVerifyingKey> {
    let p = Path::new(spec);
    if p.is_file() {
        if let Ok(vk) = load_ed25519_verifying_key(p) {
            return Ok(DeviceVerifyingKey::Ed25519(vk));
        }
        if let Ok(vk) = load_p384_verifying_key(p) {
            return Ok(DeviceVerifyingKey::P384(vk));
        }
        let text = fs::read_to_string(p).with_context(|| format!("failed to read device pubkey '{}'", p.display()))?;
        if let Ok(vk) = decode_ed25519_verifying_key_b64(&text) {
            return Ok(DeviceVerifyingKey::Ed25519(vk));
        }
        return Ok(DeviceVerifyingKey::P384(decode_p384_verifying_key_b64(&text)?));
    }
    if let Ok(vk) = decode_ed25519_verifying_key_b64(spec) {
        return Ok(DeviceVerifyingKey::Ed25519(vk));
    }
    Ok(DeviceVerifyingKey::P384(decode_p384_verifying_key_b64(spec)?))
}

fn cmd_verify_receipt(args: VerifyReceiptArgs) -> Result<()> {
    let device_vk = load_device_verifying_key(&args.device_pubkey)?;
    let raw = fs::read_to_string(&args.input)
        .with_context(|| format!("failed to read receipt '{}'", args.input.display()))?;
    let wire = parse_action_receipt_wire(&raw).context("failed to parse titanium-receipt-v1 JSON")?;
    let opts = ReceiptVerifyOptions {
        expected_org_id: args.expected_org,
        expected_device_id: args.expected_device_id,
        expected_action_id: args.expected_action_id,
        expected_action_seq: args.expected_seq,
    };
    let verified = verify_action_receipt_with_key(&wire, &device_vk, &opts)?;
    println!(
        "Receipt OK: schema={} org_id={} device_id={} action_id={} seq={} action={} status={:?} key_id={}",
        verified.schema,
        verified.org_id,
        verified.device_id,
        verified.action_id,
        verified.action_seq,
        verified.action.as_str(),
        verified.status,
        wire.device_key_id
    );
    Ok(())
}
