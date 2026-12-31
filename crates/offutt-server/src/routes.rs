use std::collections::BTreeMap;
use std::io::SeekFrom;
use std::net::SocketAddr;
use std::sync::atomic::Ordering;

use axum::body::{Body, Bytes};
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, State};
use axum::http::header::{
    ACCEPT_RANGES, AUTHORIZATION, CACHE_CONTROL, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_SECURITY_POLICY, CONTENT_TYPE,
    ETAG, IF_RANGE, LOCATION, RANGE, REFERRER_POLICY, RETRY_AFTER, STRICT_TRANSPORT_SECURITY, WWW_AUTHENTICATE,
    X_CONTENT_TYPE_OPTIONS, X_FRAME_OPTIONS,
};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use offutt_core::catalog::{normalize_channel_name, ReleaseEntry};
use offutt_core::omaha::{
    parse_omaha_request_with_limit, render_omaha_response, resolve_update, FreshnessAttrs, OmahaAppOutcome,
};
use offutt_core::{validate_payload_filename, OffuttError, SigningProfile, StorageBackend};
use serde::Serialize;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio_util::io::ReaderStream;
use tower_http::set_header::SetResponseHeaderLayer;

use crate::state::{find_payload_in_catalog, AppState};

#[derive(Serialize)]
struct ChannelsSummaryResponse {
    schema_version: u32,
    signing_profile: SigningProfile,
    epoch: u64,
    app_id: String,
    board: String,
    generated_at: String,
    expires_at: String,
    expired: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    key_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    p384_key_id: Option<String>,
    pqc_key_id: String,
    channels: BTreeMap<String, ChannelSummary>,
}

#[derive(Serialize)]
struct ChannelSummary {
    name: String,
    latest_version: Option<String>,
    min_allowed_version: Option<String>,
    release_count: usize,
}

#[derive(Serialize)]
struct ChannelLatestResponse {
    channel: String,
    signing_profile: SigningProfile,
    epoch: u64,
    app_id: String,
    board: String,
    expires_at: String,
    expired: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    key_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    p384_key_id: Option<String>,
    pqc_key_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    catalog_signature_ed25519: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    catalog_signature_p384: Option<String>,
    catalog_signature_ml_dsa_87: String,
    codebase_url: String,
    release: ReleaseEntry,
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    epoch: u64,
    generated_at: String,
    expires_at: String,
    loaded_at: String,
}

#[derive(Serialize)]
struct ErrorResponse {
    error: String,
}

pub fn build_router(state: AppState) -> Router {
    let omaha_limit = state.max_omaha_body_bytes;

    let update_route = Router::new()
        .route("/service/update2", post(handle_omaha_update))
        .layer(DefaultBodyLimit::max(omaha_limit));

    Router::new()
        .merge(update_route)
        .route("/api/v1/channels", get(handle_list_channels))
        .route("/api/v1/channels/{channel}/latest", get(handle_channel_latest))
        .route("/api/v1/catalog.json", get(handle_raw_catalog))
        .route("/payloads/{filename}", get(handle_payload_download))
        .route("/healthz", get(handle_healthz))
        .route("/metrics", get(handle_metrics))
        .layer(tower_http::trace::TraceLayer::new_for_http())
        .layer(SetResponseHeaderLayer::overriding(
            HeaderName::from_static("permissions-policy"),
            HeaderValue::from_static("browsing-topics=(), interest-cohort=()"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=63072000; includeSubDomains; preload"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'none'"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            X_FRAME_OPTIONS,
            HeaderValue::from_static("DENY"),
        ))
        .layer(SetResponseHeaderLayer::overriding(
            X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ))
        .with_state(state)
}

async fn handle_omaha_update(State(state): State<AppState>, body: Bytes) -> Response {
    state.metrics.omaha_requests_total.fetch_add(1, Ordering::Relaxed);

    if body.len() > state.max_omaha_body_bytes {
        return (StatusCode::PAYLOAD_TOO_LARGE, "Omaha request exceeds body size limit").into_response();
    }

    let Ok(xml_str) = std::str::from_utf8(&body) else {
        return (StatusCode::BAD_REQUEST, "Omaha request must be valid UTF-8").into_response();
    };

    let req = match parse_omaha_request_with_limit(xml_str, state.max_omaha_body_bytes) {
        Ok(req) => req,
        Err(OffuttError::PayloadTooLarge) => {
            return (StatusCode::PAYLOAD_TOO_LARGE, "Omaha request exceeds body size limit").into_response();
        }
        Err(err) => {
            return (StatusCode::BAD_REQUEST, format!("invalid Omaha XML: {err}")).into_response();
        }
    };

    let now = Utc::now();
    let loaded = state.catalog.read().await;
    if state.enforce_catalog_expiry && now > loaded.catalog.expires_at {
        return finish_response(
            Response::builder()
                .status(StatusCode::SERVICE_UNAVAILABLE)
                .header(RETRY_AFTER, "300")
                .header(CACHE_CONTROL, "no-store")
                .body(Body::from(
                    "signed catalog expired; refusing to serve potentially frozen metadata",
                )),
        );
    }

    let mut outcomes = Vec::with_capacity(req.apps.len());
    for app in &req.apps {
        let outcome = resolve_update(&loaded.catalog, app, &state.storage, now);
        match &outcome {
            OmahaAppOutcome::UpdateAvailable(_) => {
                state.metrics.omaha_updates_served_total.fetch_add(1, Ordering::Relaxed);
            }
            OmahaAppOutcome::NoUpdate { .. } | OmahaAppOutcome::UnknownApplication { .. } => {
                state.metrics.omaha_noupdate_total.fetch_add(1, Ordering::Relaxed);
            }
        }
        outcomes.push(outcome);
    }

    let freshness = FreshnessAttrs::from_envelope(&loaded.envelope, &loaded.catalog);
    match render_omaha_response(&outcomes, Some(&freshness), now) {
        Ok(xml) => finish_response(
            Response::builder()
                .status(StatusCode::OK)
                .header(CONTENT_TYPE, "application/xml; charset=utf-8")
                .header(CACHE_CONTROL, "no-store")
                .body(Body::from(xml)),
        ),
        Err(err) => {
            tracing::error!("failed to render Omaha response: {err}");
            (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
        }
    }
}

async fn handle_list_channels(State(state): State<AppState>) -> Response {
    let now = Utc::now();
    let loaded = state.catalog.read().await;
    let mut channels = BTreeMap::new();
    for (name, ch) in &loaded.catalog.channels {
        channels.insert(
            name.clone(),
            ChannelSummary {
                name: ch.name.clone(),
                latest_version: ch.latest_version.clone(),
                min_allowed_version: ch.min_allowed_version.clone(),
                release_count: ch.releases.len(),
            },
        );
    }

    let resp = ChannelsSummaryResponse {
        schema_version: loaded.catalog.schema_version,
        signing_profile: loaded.envelope.effective_profile(),
        epoch: loaded.catalog.epoch,
        app_id: loaded.catalog.app_id.clone(),
        board: loaded.catalog.board.clone(),
        generated_at: loaded.catalog.generated_at.to_rfc3339(),
        expires_at: loaded.catalog.expires_at.to_rfc3339(),
        expired: now > loaded.catalog.expires_at,
        key_id: loaded.envelope.key_id.clone(),
        p384_key_id: loaded.envelope.p384_key_id.clone(),
        pqc_key_id: loaded.envelope.pqc_key_id.clone(),
        channels,
    };

    (StatusCode::OK, [(CACHE_CONTROL, "no-cache")], Json(resp)).into_response()
}

async fn handle_channel_latest(State(state): State<AppState>, Path(channel_param): Path<String>) -> Response {
    let now = Utc::now();
    let channel_name = normalize_channel_name(&channel_param);
    let loaded = state.catalog.read().await;
    let expired = now > loaded.catalog.expires_at;
    if state.enforce_catalog_expiry && expired {
        return finish_response(
            Response::builder()
                .status(StatusCode::SERVICE_UNAVAILABLE)
                .header(RETRY_AFTER, "300")
                .header(CACHE_CONTROL, "no-store")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"error":"signed catalog expired; refusing to serve potentially frozen metadata"}"#,
                )),
        );
    }

    let Some(channel) = loaded.catalog.channels.get(&channel_name) else {
        return (
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("unknown channel '{channel_name}'"),
            }),
        )
            .into_response();
    };

    let Some(ref latest_ver) = channel.latest_version else {
        return (
            StatusCode::NOT_FOUND,
            Json(ErrorResponse {
                error: format!("channel '{channel_name}' has no published releases"),
            }),
        )
            .into_response();
    };

    let Some(release) = channel.releases.get(latest_ver) else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(ErrorResponse {
                error: "catalog inconsistency: latest version missing".into(),
            }),
        )
            .into_response();
    };

    let resp = ChannelLatestResponse {
        channel: channel.name.clone(),
        signing_profile: loaded.envelope.effective_profile(),
        epoch: loaded.catalog.epoch,
        app_id: loaded.catalog.app_id.clone(),
        board: loaded.catalog.board.clone(),
        expires_at: loaded.catalog.expires_at.to_rfc3339(),
        expired,
        key_id: loaded.envelope.key_id.clone(),
        p384_key_id: loaded.envelope.p384_key_id.clone(),
        pqc_key_id: loaded.envelope.pqc_key_id.clone(),
        catalog_signature_ed25519: loaded.envelope.signature_ed25519.clone(),
        catalog_signature_p384: loaded.envelope.signature_p384.clone(),
        catalog_signature_ml_dsa_87: loaded.envelope.signature_ml_dsa_87.clone(),
        codebase_url: state.storage.codebase_url(),
        release: release.clone(),
    };

    (StatusCode::OK, [(CACHE_CONTROL, "no-cache")], Json(resp)).into_response()
}

async fn handle_raw_catalog(State(state): State<AppState>) -> Response {
    let now = Utc::now();
    let loaded = state.catalog.read().await;
    if state.enforce_catalog_expiry && now > loaded.catalog.expires_at {
        return finish_response(
            Response::builder()
                .status(StatusCode::SERVICE_UNAVAILABLE)
                .header(RETRY_AFTER, "300")
                .header(CACHE_CONTROL, "no-store")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    r#"{"error":"signed catalog expired; refusing to serve potentially frozen metadata"}"#,
                )),
        );
    }
    (
        StatusCode::OK,
        [(CACHE_CONTROL, "no-cache")],
        Json(loaded.envelope.clone()),
    )
        .into_response()
}

async fn handle_payload_download(
    State(state): State<AppState>,
    method: Method,
    Path(filename): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(err) = validate_payload_filename(&filename) {
        return (StatusCode::BAD_REQUEST, Json(ErrorResponse { error: err.to_string() })).into_response();
    }

    let (artifact_sha256_hex, artifact_size) = {
        let now = Utc::now();
        let loaded = state.catalog.read().await;
        if state.enforce_catalog_expiry && now > loaded.catalog.expires_at {
            return finish_response(
                Response::builder()
                    .status(StatusCode::SERVICE_UNAVAILABLE)
                    .header(RETRY_AFTER, "300")
                    .header(CACHE_CONTROL, "no-store")
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        r#"{"error":"signed catalog expired; refusing to serve potentially frozen metadata"}"#,
                    )),
            );
        }
        match find_payload_in_catalog(&loaded.catalog, &filename) {
            Some(artifact) => (artifact.sha256_hex.clone(), artifact.size),
            None => {
                return (
                    StatusCode::NOT_FOUND,
                    Json(ErrorResponse {
                        error: format!("payload '{filename}' not present in signed catalog"),
                    }),
                )
                    .into_response();
            }
        }
    };

    if method != Method::HEAD {
        state.metrics.payload_downloads_total.fetch_add(1, Ordering::Relaxed);
    }

    match &state.storage {
        StorageBackend::LocalFs { .. } => {
            let storage = state.storage.clone();
            let filename_for_resolve = filename.clone();
            let path =
                match tokio::task::spawn_blocking(move || storage.resolve_local_file(&filename_for_resolve)).await {
                    Ok(Ok(p)) => p,
                    Ok(Err(_)) => {
                        return (
                            StatusCode::NOT_FOUND,
                            Json(ErrorResponse {
                                error: format!("payload '{filename}' not found on disk"),
                            }),
                        )
                            .into_response();
                    }
                    Err(err) => {
                        tracing::error!("resolve_local_file task failed: {err}");
                        return (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            Json(ErrorResponse {
                                error: "internal server error".into(),
                            }),
                        )
                            .into_response();
                    }
                };

            let mut file = match tokio::fs::File::open(&path).await {
                Ok(f) => f,
                Err(_) => {
                    return (
                        StatusCode::NOT_FOUND,
                        Json(ErrorResponse {
                            error: format!("payload '{filename}' could not be opened"),
                        }),
                    )
                        .into_response();
                }
            };

            let total_len = match file.metadata().await {
                Ok(m) if m.is_file() => m.len(),
                Ok(_) => {
                    return (
                        StatusCode::NOT_FOUND,
                        Json(ErrorResponse {
                            error: format!("payload '{filename}' is not a regular file"),
                        }),
                    )
                        .into_response();
                }
                Err(err) => {
                    tracing::error!("failed to stat payload '{}': {err}", path.display());
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(ErrorResponse {
                            error: "internal server error".into(),
                        }),
                    )
                        .into_response();
                }
            };

            if total_len != artifact_size {
                return finish_response(
                    Response::builder()
                        .status(StatusCode::SERVICE_UNAVAILABLE)
                        .header(CACHE_CONTROL, "no-store")
                        .header(CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            r#"{"error":"payload file size does not match signed catalog metadata"}"#,
                        )),
                );
            }

            let etag = format!("\"{artifact_sha256_hex}\"");

            let if_range_matches = match headers.get(IF_RANGE) {
                None => true,
                Some(val) => val.to_str().ok().map(str::trim) == Some(etag.as_str()),
            };

            if if_range_matches {
                if let Some(range_header) = headers.get(RANGE) {
                    let Ok(range_str) = range_header.to_str() else {
                        return range_not_satisfiable(total_len);
                    };
                    let Some((start, end)) = parse_byte_range(range_str, total_len) else {
                        return range_not_satisfiable(total_len);
                    };

                    if file.seek(SeekFrom::Start(start)).await.is_err() {
                        return (StatusCode::INTERNAL_SERVER_ERROR, "failed to seek payload file").into_response();
                    }

                    let slice_len = end - start + 1;
                    let limited = file.take(slice_len);
                    let stream = ReaderStream::new(limited);

                    return finish_response(
                        Response::builder()
                            .status(StatusCode::PARTIAL_CONTENT)
                            .header(CONTENT_TYPE, "application/octet-stream")
                            .header(ACCEPT_RANGES, "bytes")
                            .header(CONTENT_LENGTH, slice_len.to_string())
                            .header(CONTENT_RANGE, format!("bytes {start}-{end}/{total_len}"))
                            .header(ETAG, etag)
                            .header(CACHE_CONTROL, "public, max-age=31536000, immutable")
                            .body(Body::from_stream(stream)),
                    );
                }
            }

            let stream = ReaderStream::new(file);
            finish_response(
                Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, "application/octet-stream")
                    .header(ACCEPT_RANGES, "bytes")
                    .header(CONTENT_LENGTH, total_len.to_string())
                    .header(ETAG, etag)
                    .header(CACHE_CONTROL, "public, max-age=31536000, immutable")
                    .body(Body::from_stream(stream)),
            )
        }
        StorageBackend::S3R2 { .. } => match state.storage.resolve_s3_redirect_url(&filename, Utc::now()) {
            Ok(url) => finish_response(
                Response::builder()
                    .status(StatusCode::FOUND)
                    .header(LOCATION, url)
                    .header(CACHE_CONTROL, "no-store")
                    .body(Body::empty()),
            ),
            Err(err) => {
                tracing::error!("failed to resolve S3/R2 payload URL: {err}");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(ErrorResponse {
                        error: "internal server error".into(),
                    }),
                )
                    .into_response()
            }
        },
    }
}

fn finish_response(res: std::result::Result<Response, axum::http::Error>) -> Response {
    res.unwrap_or_else(|err| {
        tracing::error!("failed to construct HTTP response: {err}");
        (StatusCode::INTERNAL_SERVER_ERROR, "internal server error").into_response()
    })
}

fn range_not_satisfiable(total_len: u64) -> Response {
    finish_response(
        Response::builder()
            .status(StatusCode::RANGE_NOT_SATISFIABLE)
            .header(CONTENT_RANGE, format!("bytes */{total_len}"))
            .body(Body::empty()),
    )
}

fn parse_byte_range(header: &str, total_len: u64) -> Option<(u64, u64)> {
    if total_len == 0 {
        return None;
    }
    let trimmed = header.trim();
    if trimmed.len() < 6 || !trimmed[..6].eq_ignore_ascii_case("bytes=") {
        return None;
    }
    let spec = &trimmed[6..];
    if spec.contains(',') {
        // Multi-range requests are unsupported for OTA binary streams.
        return None;
    }
    let (start_str, end_str) = spec.split_once('-')?;
    let start_str = start_str.trim();
    let end_str = end_str.trim();

    if start_str.is_empty() {
        // Suffix byte range: bytes=-N
        if end_str.is_empty() || !end_str.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let suffix: u64 = end_str.parse().ok()?;
        if suffix == 0 {
            return None;
        }
        let start = total_len.saturating_sub(suffix);
        return Some((start, total_len - 1));
    }

    if !start_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let start: u64 = start_str.parse().ok()?;
    if start >= total_len {
        return None;
    }

    let end = if end_str.is_empty() {
        total_len - 1
    } else {
        if !end_str.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let parsed_end: u64 = end_str.parse().ok()?;
        if parsed_end < start {
            return None;
        }
        parsed_end.min(total_len - 1)
    };

    Some((start, end))
}

async fn handle_healthz(State(state): State<AppState>) -> Response {
    let now = Utc::now();
    let loaded = state.catalog.read().await;
    let expired = state.enforce_catalog_expiry && now > loaded.catalog.expires_at;
    let status_code = if expired {
        StatusCode::SERVICE_UNAVAILABLE
    } else {
        StatusCode::OK
    };
    let body = HealthResponse {
        status: if expired { "expired" } else { "healthy" },
        epoch: loaded.catalog.epoch,
        generated_at: loaded.catalog.generated_at.to_rfc3339(),
        expires_at: loaded.catalog.expires_at.to_rfc3339(),
        loaded_at: loaded.loaded_at.to_rfc3339(),
    };
    (status_code, [(CACHE_CONTROL, "no-store")], Json(body)).into_response()
}

fn verify_metrics_bearer(headers: &HeaderMap, expected: &str) -> bool {
    let Some(raw) = headers.get(AUTHORIZATION).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let trimmed = raw.trim();
    if trimmed.len() < 7 || !trimmed[..7].eq_ignore_ascii_case("bearer ") {
        return false;
    }
    let candidate = trimmed[7..].trim();
    let expected_hash = Sha256::digest(expected.as_bytes());
    let candidate_hash = Sha256::digest(candidate.as_bytes());
    bool::from(expected_hash.ct_eq(&candidate_hash))
}

fn has_proxy_forwarding_headers(headers: &HeaderMap) -> bool {
    ["forwarded", "x-forwarded-for", "x-real-ip", "cf-connecting-ip"]
        .iter()
        .any(|name| headers.contains_key(*name))
}

async fn handle_metrics(
    State(state): State<AppState>,
    peer: Option<axum::extract::Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
) -> Response {
    if let Some(ref expected_token) = state.metrics_bearer_token {
        if !verify_metrics_bearer(&headers, expected_token) {
            return finish_response(
                Response::builder()
                    .status(StatusCode::UNAUTHORIZED)
                    .header(WWW_AUTHENTICATE, "Bearer realm=\"offutt-metrics\"")
                    .header(CACHE_CONTROL, "no-store")
                    .body(Body::from("Bearer authentication required for /metrics")),
            );
        }
    } else {
        let is_loopback = peer.is_some_and(|axum::extract::Extension(ci)| ci.0.ip().is_loopback());
        if !is_loopback || has_proxy_forwarding_headers(&headers) {
            return finish_response(
                Response::builder()
                    .status(StatusCode::FORBIDDEN)
                    .header(CACHE_CONTROL, "no-store")
                    .body(Body::from(
                        "metrics_bearer_token required for non-loopback or proxied /metrics access",
                    )),
            );
        }
    }
    let now = Utc::now();
    let loaded = state.catalog.read().await;
    let valid = i32::from(!(state.enforce_catalog_expiry && now > loaded.catalog.expires_at));
    let m = &state.metrics;

    let text = format!(
        "# HELP offutt_omaha_requests_total Total Omaha v3 update requests received.\n\
         # TYPE offutt_omaha_requests_total counter\n\
         offutt_omaha_requests_total {}\n\
         # HELP offutt_omaha_updates_served_total Total update directives issued.\n\
         # TYPE offutt_omaha_updates_served_total counter\n\
         offutt_omaha_updates_served_total {}\n\
         # HELP offutt_omaha_noupdate_total Total noupdate/unknownapp responses.\n\
         # TYPE offutt_omaha_noupdate_total counter\n\
         offutt_omaha_noupdate_total {}\n\
         # HELP offutt_payload_downloads_total Total payload download requests served.\n\
         # TYPE offutt_payload_downloads_total counter\n\
         offutt_payload_downloads_total {}\n\
         # HELP offutt_catalog_reloads_total Total successful catalog reloads.\n\
         # TYPE offutt_catalog_reloads_total counter\n\
         offutt_catalog_reloads_total {}\n\
         # HELP offutt_catalog_reload_errors_total Total failed catalog reloads.\n\
         # TYPE offutt_catalog_reload_errors_total counter\n\
         offutt_catalog_reload_errors_total {}\n\
         # HELP offutt_catalog_epoch Currently active signed catalog epoch.\n\
         # TYPE offutt_catalog_epoch gauge\n\
         offutt_catalog_epoch {}\n\
         # HELP offutt_catalog_valid Whether the active catalog is within its validity window (1=valid, 0=expired).\n\
         # TYPE offutt_catalog_valid gauge\n\
         offutt_catalog_valid {}\n",
        m.omaha_requests_total.load(Ordering::Relaxed),
        m.omaha_updates_served_total.load(Ordering::Relaxed),
        m.omaha_noupdate_total.load(Ordering::Relaxed),
        m.payload_downloads_total.load(Ordering::Relaxed),
        m.catalog_reloads_total.load(Ordering::Relaxed),
        m.catalog_reload_errors_total.load(Ordering::Relaxed),
        loaded.catalog.epoch,
        valid,
    );

    finish_response(
        Response::builder()
            .status(StatusCode::OK)
            .header(CONTENT_TYPE, "text/plain; version=0.0.4; charset=utf-8")
            .header(CACHE_CONTROL, "no-store")
            .body(Body::from(text)),
    )
}
