#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::{Context, Result};
use chrono::Utc;
use offutt_core::catalog::CatalogVerifyingKeys;
use offutt_core::crypto::{load_ed25519_verifying_key, load_mldsa87_public_key, load_p384_verifying_key};
use offutt_server::build_router;
use offutt_server::config::OffuttConfig;
use offutt_server::state::{load_and_verify_catalog_with_keys, AppState};
use tokio::net::TcpListener;
#[cfg(unix)]
use tracing::error;
use tracing::info;

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "offutt_server=info,tower_http=warn".into()),
        )
        .init();

    let config_path = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .or_else(|| std::env::var("OFFUTT_CONFIG").ok().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("/etc/offutt/offutt.toml"));

    let config = OffuttConfig::load(&config_path)?;
    let verifying_key = config
        .catalog
        .ed25519_pubkey_path
        .as_deref()
        .map(|p| {
            load_ed25519_verifying_key(p)
                .with_context(|| format!("failed to load Ed25519 public key '{}'", p.display()))
        })
        .transpose()?;
    let p384_verifying_key = config
        .catalog
        .p384_pubkey_path
        .as_deref()
        .map(|p| {
            load_p384_verifying_key(p).with_context(|| format!("failed to load P-384 public key '{}'", p.display()))
        })
        .transpose()?;
    let pqc_verifying_key = load_mldsa87_public_key(&config.catalog.ml_dsa_87_pubkey_path).with_context(|| {
        format!(
            "failed to load ML-DSA-87 public key '{}'",
            config.catalog.ml_dsa_87_pubkey_path.display()
        )
    })?;

    let verifying_keys = CatalogVerifyingKeys {
        ed25519: verifying_key,
        p384: p384_verifying_key,
        mldsa87: pqc_verifying_key,
        allowed_profiles: config.catalog.allowed_profiles.clone(),
    };

    let loaded = load_and_verify_catalog_with_keys(
        &config.catalog.path,
        &verifying_keys,
        Utc::now(),
        config.security.enforce_catalog_expiry,
    )?;

    info!(
        profile = %loaded.envelope.effective_profile(),
        epoch = loaded.catalog.epoch,
        board = %loaded.catalog.board,
        expires_at = %loaded.catalog.expires_at,
        key_id = %loaded.envelope.key_id.as_deref().unwrap_or("<none>"),
        p384_key_id = %loaded.envelope.p384_key_id.as_deref().unwrap_or("<none>"),
        pqc_key_id = %loaded.envelope.pqc_key_id,
        "verified initial Offutt catalog"
    );

    let storage = config.build_storage_backend()?;
    let state = AppState::new_with_keys(
        loaded,
        storage,
        verifying_keys,
        config.security.enforce_catalog_expiry,
        config.security.max_omaha_body_bytes,
    )
    .with_metrics_bearer_token(config.security.metrics_bearer_token.clone());

    #[cfg(unix)]
    {
        let reload_state = state.clone();
        let catalog_path = config.catalog.path.clone();
        tokio::spawn(async move {
            use tokio::signal::unix::{signal, SignalKind};
            match signal(SignalKind::hangup()) {
                Ok(mut hup) => {
                    while hup.recv().await.is_some() {
                        match reload_state.reload_catalog(&catalog_path).await {
                            Ok(epoch) => {
                                info!(epoch, "reloaded verified signed catalog on SIGHUP");
                            }
                            Err(err) => {
                                error!(error = %err, "catalog reload rejected; retaining active catalog");
                            }
                        }
                    }
                }
                Err(err) => {
                    error!(error = %err, "failed to install SIGHUP reload handler");
                }
            }
        });
    }

    let listener = TcpListener::bind(&config.server.bind_addr)
        .await
        .with_context(|| format!("failed to bind '{}'", config.server.bind_addr))?;

    info!(bind_addr = %config.server.bind_addr, "Offutt update server listening");

    let app = build_router(state);
    let serve_fut = axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(shutdown_signal());
    match tokio::time::timeout(std::time::Duration::from_secs(20), serve_fut).await {
        Ok(res) => res?,
        Err(_) => {
            tracing::warn!("graceful shutdown drain exceeded 20s timeout; exiting");
        }
    }

    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut sigterm) = signal(SignalKind::terminate()) {
            let _ = sigterm.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
