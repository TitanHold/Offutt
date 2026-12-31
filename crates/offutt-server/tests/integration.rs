use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static FIXTURE_SEQ: AtomicU64 = AtomicU64::new(0);

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use chrono::{Duration, Utc};
use http_body_util::BodyExt;
use offutt_core::catalog::{
    sign_catalog, sign_catalog_with_profile, Catalog, CatalogSigningKeys, CatalogVerifyingKeys, ChannelState,
    PayloadArtifact, ReleaseEntry, SignedCatalogEnvelope, DEFAULT_APP_ID, DEFAULT_BOARD,
};
use offutt_core::crypto::{
    generate_ed25519_keypair, generate_mldsa87_keypair, generate_p384_keypair, generate_rsa_keypair, sha256_file,
    sha256_prefix, sign_bound_payload_ed25519, sign_bound_payload_mldsa87, sign_bound_payload_p384,
    sign_rsa_sha256_digest_b64, PayloadBinding,
};
use offutt_core::StorageBackend;
use offutt_server::state::LoadedCatalog;
use offutt_server::{build_router, AppState};
use rsa::pkcs8::{EncodePublicKey, LineEnding};
use tower::ServiceExt;

struct TestFixture {
    temp_dir: PathBuf,
    app_state: AppState,
}

impl Drop for TestFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.temp_dir);
    }
}

fn build_fixture(expired: bool) -> TestFixture {
    let uniq = format!(
        "offutt-int-test-{}-{}-{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or(0),
        FIXTURE_SEQ.fetch_add(1, Ordering::Relaxed)
    );
    let temp_dir = std::env::temp_dir().join(uniq);
    let payloads_dir = temp_dir.join("payloads");
    fs::create_dir_all(&payloads_dir).unwrap();

    let (ed_sk, ed_vk) = generate_ed25519_keypair();
    let (pqc_pk, pqc_sk) = generate_mldsa87_keypair().unwrap();
    let (rsa_sk, rsa_pk) = generate_rsa_keypair(4096).unwrap();
    let rsa_pub_pem = rsa_pk.to_public_key_pem(LineEnding::LF).unwrap();

    let full_name = "titaniumos-2026.12.05.0-full.bin";
    let full_path = payloads_dir.join(full_name);
    let full_bytes = b"CrAU\x00\x02\x00\x00TITANIUMOS_FULL_PAYLOAD_TEST_BYTES_0123456789ABCDEF";
    {
        let mut f = File::create(&full_path).unwrap();
        f.write_all(full_bytes).unwrap();
    }
    let full_digest = sha256_file(&full_path).unwrap();
    let full_binding = PayloadBinding::new(DEFAULT_APP_ID, DEFAULT_BOARD, "stable", "2026.12.05.0", None);
    let full_meta_digest = sha256_prefix(&full_path, 16).unwrap();
    let full_artifact = PayloadArtifact {
        filename: full_name.into(),
        size: full_digest.size,
        sha256_b64: full_digest.sha256_b64.clone(),
        sha256_hex: full_digest.sha256_hex.clone(),
        sha512_b64: full_digest.sha512_b64.clone(),
        sha512_hex: full_digest.sha512_hex.clone(),
        metadata_size: 16,
        metadata_signature_rsa: sign_rsa_sha256_digest_b64(&rsa_sk, &full_meta_digest).unwrap(),
        payload_signature_ed25519: Some(sign_bound_payload_ed25519(&ed_sk, &full_digest, &full_binding).unwrap()),
        payload_signature_p384: None,
        payload_signature_ml_dsa_87: sign_bound_payload_mldsa87(&pqc_sk, &full_digest, &full_binding).unwrap(),
        is_delta: false,
        source_version: None,
    };

    let delta_name = "titaniumos-2026.12.04.0-to-2026.12.05.0-delta.bin";
    let delta_path = payloads_dir.join(delta_name);
    let delta_bytes = b"CrAU\x00\x02\x00\x00TITANIUMOS_DELTA_BYTES";
    {
        let mut f = File::create(&delta_path).unwrap();
        f.write_all(delta_bytes).unwrap();
    }
    let delta_digest = sha256_file(&delta_path).unwrap();
    let delta_binding = PayloadBinding::new(
        DEFAULT_APP_ID,
        DEFAULT_BOARD,
        "stable",
        "2026.12.05.0",
        Some("2026.12.04.0"),
    );
    let delta_meta_digest = sha256_prefix(&delta_path, 12).unwrap();
    let delta_artifact = PayloadArtifact {
        filename: delta_name.into(),
        size: delta_digest.size,
        sha256_b64: delta_digest.sha256_b64.clone(),
        sha256_hex: delta_digest.sha256_hex.clone(),
        sha512_b64: delta_digest.sha512_b64.clone(),
        sha512_hex: delta_digest.sha512_hex.clone(),
        metadata_size: 12,
        metadata_signature_rsa: sign_rsa_sha256_digest_b64(&rsa_sk, &delta_meta_digest).unwrap(),
        payload_signature_ed25519: Some(sign_bound_payload_ed25519(&ed_sk, &delta_digest, &delta_binding).unwrap()),
        payload_signature_p384: None,
        payload_signature_ml_dsa_87: sign_bound_payload_mldsa87(&pqc_sk, &delta_digest, &delta_binding).unwrap(),
        is_delta: true,
        source_version: Some("2026.12.04.0".into()),
    };

    let now = Utc::now();
    let (generated_at, expires_at) = if expired {
        (now - Duration::hours(48), now - Duration::hours(1))
    } else {
        (now - Duration::hours(1), now + Duration::hours(48))
    };

    let mut catalog = Catalog::empty(
        DEFAULT_APP_ID.into(),
        DEFAULT_BOARD.into(),
        rsa_pub_pem,
        generated_at,
        expires_at,
    );
    catalog.epoch = 4;

    let mut deltas = BTreeMap::new();
    deltas.insert("2026.12.04.0".into(), delta_artifact);
    let mut releases = BTreeMap::new();
    releases.insert(
        "2026.12.05.0".into(),
        ReleaseEntry {
            version: "2026.12.05.0".into(),
            published_at: generated_at,
            rollout_percentage: 100,
            max_days_to_scatter: 7,
            deadline: None,
            full_payload: full_artifact,
            delta_payloads: deltas,
            release_notes_url: Some("https://titaniumos.org/offutt".into()),
        },
    );
    catalog.channels.insert(
        "stable".into(),
        ChannelState {
            name: "stable".into(),
            latest_version: Some("2026.12.05.0".into()),
            min_allowed_version: Some("2026.12.01.0".into()),
            releases,
        },
    );

    let envelope: SignedCatalogEnvelope = sign_catalog(&catalog, &ed_sk, &pqc_sk, &pqc_pk).unwrap();
    let loaded = LoadedCatalog {
        envelope,
        catalog,
        loaded_at: now,
    };
    let storage = StorageBackend::LocalFs {
        root_dir: payloads_dir,
        public_base_url: "https://offutt.ca".into(),
    };
    let app_state = AppState::new(loaded, storage, ed_vk, pqc_pk, true, 64 * 1024);

    TestFixture { temp_dir, app_state }
}

#[tokio::test]
async fn omaha_serves_delta_full_noupdate_and_security_headers() {
    let fixture = build_fixture(false);
    let app = build_router(fixture.app_state.clone());

    // 1. Delta request
    let delta_req_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<request protocol="3.0" updater="ChromeOSUpdateEngine">
  <os version="Indy" platform="ChromeOS"/>
  <app appid="{717A4105-A3D6-46E2-9E41-717A41050001}" version="2026.12.04.0" track="stable-channel" board="amd64-titanium" delta_okay="true">
    <updatecheck/>
  </app>
</request>"#;

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/service/update2")
                .body(Body::from(delta_req_xml))
                .unwrap(),
        )
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get("x-content-type-options").unwrap().to_str().unwrap(),
        "nosniff"
    );
    assert_eq!(resp.headers().get("x-frame-options").unwrap().to_str().unwrap(), "DENY");
    assert_eq!(
        resp.headers().get("referrer-policy").unwrap().to_str().unwrap(),
        "no-referrer"
    );
    assert_eq!(
        resp.headers().get("content-security-policy").unwrap().to_str().unwrap(),
        "default-src 'none'"
    );
    let body = String::from_utf8(resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(body.contains("status=\"ok\""));
    assert!(body.contains("IsDeltaPayload=\"true\""));
    assert!(body.contains("OffuttSha512="));
    assert!(body.contains("OffuttSignatureEd25519="));
    assert!(body.contains("OffuttSignatureMlDsa87="));
    assert!(body.contains("titaniumos-2026.12.04.0-to-2026.12.05.0-delta.bin"));
    assert!(body.contains("https://offutt.ca/payloads/"));
    assert!(body.contains("OffuttFreshnessMlDsa87=\""));
    // update_engine decodes <package hash_sha256> with base::HexStringToBytes,
    // so it must be exactly 64 lowercase hex characters (not Base64).
    let hash_attr = body
        .split("hash_sha256=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("hash_sha256 attribute present");
    assert_eq!(hash_attr.len(), 64, "hash_sha256 must be hex: {hash_attr}");
    assert!(
        hash_attr
            .chars()
            .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)),
        "hash_sha256 must be lowercase hex: {hash_attr}"
    );
    let fp_attr = body
        .split("fp=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("fp attribute present");
    assert_eq!(fp_attr, format!("1.{hash_attr}"));

    // 2. Full update fallback (no delta_okay)
    let full_req_xml = delta_req_xml.replace("delta_okay=\"true\"", "delta_okay=\"false\"");
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/service/update2")
                .body(Body::from(full_req_xml))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = String::from_utf8(resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(body.contains("IsDeltaPayload=\"false\""));
    assert!(body.contains("titaniumos-2026.12.05.0-full.bin"));

    // 3. Up-to-date -> noupdate
    let current_req_xml = delta_req_xml.replace("2026.12.04.0", "2026.12.05.0");
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/service/update2")
                .body(Body::from(current_req_xml))
                .unwrap(),
        )
        .await
        .unwrap();
    let body = String::from_utf8(resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(body.contains("status=\"noupdate\""));
    // Every <updatecheck>, including noupdate, carries the offline-signed
    // freshness statement so a frozen server can't hide newer releases forever.
    for attr in [
        "OffuttEpoch=\"",
        "OffuttExpires=\"",
        "OffuttFreshnessEd25519=\"",
        "OffuttFreshnessMlDsa87=\"",
    ] {
        assert!(body.contains(attr), "noupdate missing {attr}: {body}");
    }

    // 4. Unknown appid
    let unknown_req_xml = delta_req_xml.replace(DEFAULT_APP_ID, "{DEADBEEF-0000-0000-0000-000000000000}");
    let resp = app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/service/update2")
                .body(Body::from(unknown_req_xml))
                .unwrap(),
        )
        .await
        .unwrap();
    let body = String::from_utf8(resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(body.contains("error-unknownApplication"));
}

#[tokio::test]
async fn expired_catalog_returns_503() {
    let fixture = build_fixture(true);
    let app = build_router(fixture.app_state.clone());

    let req_xml = r#"<request protocol="3.0"><app appid="{717A4105-A3D6-46E2-9E41-717A41050001}" version="2026.12.04.0"><updatecheck/></app></request>"#;
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/service/update2")
                .body(Body::from(req_xml))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);

    let health_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/healthz")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(health_resp.status(), StatusCode::SERVICE_UNAVAILABLE);

    let latest_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/channels/stable/latest")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(latest_resp.status(), StatusCode::SERVICE_UNAVAILABLE);

    let cat_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/catalog.json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cat_resp.status(), StatusCode::SERVICE_UNAVAILABLE);

    let payload_resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/payloads/titaniumos-2026.12.05.0-full.bin")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(payload_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        payload_resp
            .headers()
            .get(header::CACHE_CONTROL)
            .unwrap()
            .to_str()
            .unwrap(),
        "no-store"
    );
}

#[tokio::test]
async fn metrics_bearer_token_blocks_unauthenticated_requests_when_configured() {
    let fixture = build_fixture(false);
    let gated_state = fixture
        .app_state
        .clone()
        .with_metrics_bearer_token(Some("secret-prom-token".into()));
    let app = build_router(gated_state);

    let unauth = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    let wrong = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/metrics")
                .header(header::AUTHORIZATION, "Bearer wrong-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);

    let ok = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/metrics")
                .header(header::AUTHORIZATION, "Bearer secret-prom-token")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);
}

#[tokio::test]
async fn metrics_without_token_allows_loopback_only() {
    use axum::extract::ConnectInfo;
    use std::net::SocketAddr;

    let fixture = build_fixture(false);
    let app = build_router(fixture.app_state.clone());

    // Missing ConnectInfo fails closed (403)
    let unknown_peer = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/metrics")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unknown_peer.status(), StatusCode::FORBIDDEN);

    // Non-loopback peer is rejected (403)
    let mut remote_req = Request::builder()
        .method("GET")
        .uri("/metrics")
        .body(Body::empty())
        .unwrap();
    remote_req
        .extensions_mut()
        .insert(ConnectInfo::<SocketAddr>("203.0.113.10:54321".parse().unwrap()));
    let remote_resp = app.clone().oneshot(remote_req).await.unwrap();
    assert_eq!(remote_resp.status(), StatusCode::FORBIDDEN);

    // Loopback peer with proxy forwarding header is rejected (403)
    let mut proxied_req = Request::builder()
        .method("GET")
        .uri("/metrics")
        .header("x-forwarded-for", "203.0.113.99")
        .body(Body::empty())
        .unwrap();
    proxied_req
        .extensions_mut()
        .insert(ConnectInfo::<SocketAddr>("127.0.0.1:54321".parse().unwrap()));
    let proxied_resp = app.clone().oneshot(proxied_req).await.unwrap();
    assert_eq!(proxied_resp.status(), StatusCode::FORBIDDEN);

    // Loopback peer is allowed (200)
    let mut local_req = Request::builder()
        .method("GET")
        .uri("/metrics")
        .body(Body::empty())
        .unwrap();
    local_req
        .extensions_mut()
        .insert(ConnectInfo::<SocketAddr>("127.0.0.1:54321".parse().unwrap()));
    let local_resp = app.oneshot(local_req).await.unwrap();
    assert_eq!(local_resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn payload_range_serving_json_apis_and_traversal_blocking() {
    let fixture = build_fixture(false);
    let app = build_router(fixture.app_state.clone());

    // Range request on payload
    let range_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/payloads/titaniumos-2026.12.05.0-full.bin")
                .header(header::RANGE, "bytes=0-7")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(range_resp.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        range_resp
            .headers()
            .get(header::CACHE_CONTROL)
            .unwrap()
            .to_str()
            .unwrap(),
        "public, max-age=31536000, immutable"
    );
    let etag = range_resp
        .headers()
        .get(header::ETAG)
        .expect("etag present")
        .to_str()
        .unwrap()
        .to_string();
    let slice = range_resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(slice.as_ref(), b"CrAU\x00\x02\x00\x00");

    // Matching If-Range serves 206 Partial Content
    let if_range_hit = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/payloads/titaniumos-2026.12.05.0-full.bin")
                .header(header::RANGE, "bytes=0-3")
                .header(header::IF_RANGE, &etag)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(if_range_hit.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(
        if_range_hit.into_body().collect().await.unwrap().to_bytes().as_ref(),
        b"CrAU"
    );

    // Mismatched If-Range falls back to 200 OK full body
    let if_range_miss = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/payloads/titaniumos-2026.12.05.0-full.bin")
                .header(header::RANGE, "bytes=0-3")
                .header(header::IF_RANGE, "\"0000\"")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(if_range_miss.status(), StatusCode::OK);
    assert!(if_range_miss.into_body().collect().await.unwrap().to_bytes().len() > 8);

    // Signed '+' in Range header must be rejected (RFC 9110 DIGIT ABNF)
    let plus_range = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/payloads/titaniumos-2026.12.05.0-full.bin")
                .header(header::RANGE, "bytes=+0-+7")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(plus_range.status(), StatusCode::RANGE_NOT_SATISFIABLE);

    // Truncated local file on disk must return 503 with Cache-Control: no-store
    let trunc_fixture = build_fixture(false);
    let StorageBackend::LocalFs { ref root_dir, .. } = trunc_fixture.app_state.storage else {
        panic!("expected LocalFs storage");
    };
    fs::write(root_dir.join("titaniumos-2026.12.05.0-full.bin"), b"SHORT").unwrap();
    let trunc_resp = build_router(trunc_fixture.app_state.clone())
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/payloads/titaniumos-2026.12.05.0-full.bin")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(trunc_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        trunc_resp
            .headers()
            .get(header::CACHE_CONTROL)
            .unwrap()
            .to_str()
            .unwrap(),
        "no-store"
    );

    // Traversal / unsafe filename
    let bad_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/payloads/..passwd")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_resp.status(), StatusCode::BAD_REQUEST);

    // Uncataloged filename
    let missing_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/payloads/nonexistent.bin")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing_resp.status(), StatusCode::NOT_FOUND);

    // Channel APIs + catalog.json
    let ch_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/channels/stable-channel/latest")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ch_resp.status(), StatusCode::OK);
    let ch_json: serde_json::Value =
        serde_json::from_slice(&ch_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(ch_json["epoch"], 4);
    assert_eq!(ch_json["release"]["version"], "2026.12.05.0");
    assert!(ch_json["pqc_key_id"].as_str().is_some());
    assert!(ch_json["catalog_signature_ml_dsa_87"].as_str().is_some());

    let raw_cat = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/catalog.json")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(raw_cat.status(), StatusCode::OK);
}

#[tokio::test]
async fn omaha_and_json_endpoints_serve_p384_hybrid_and_pure_mldsa87_profiles() {
    let uniq = format!(
        "offutt-int-profiles-{}-{}",
        std::process::id(),
        FIXTURE_SEQ.fetch_add(1, Ordering::Relaxed)
    );
    let temp_dir = std::env::temp_dir().join(uniq);
    let payloads_dir = temp_dir.join("payloads");
    fs::create_dir_all(&payloads_dir).unwrap();

    let (p384_sk, p384_vk) = generate_p384_keypair();
    let (pqc_pk, pqc_sk) = generate_mldsa87_keypair().unwrap();
    let (rsa_sk, rsa_pk) = generate_rsa_keypair(4096).unwrap();
    let rsa_pub_pem = rsa_pk.to_public_key_pem(LineEnding::LF).unwrap();

    let full_name = "titaniumos-2026.12.05.0-full.bin";
    let full_path = payloads_dir.join(full_name);
    fs::write(&full_path, b"CrAU\x00\x02\x00\x00TITANIUMOS_P384_PURE_TEST").unwrap();
    let digest = sha256_file(&full_path).unwrap();
    let binding = PayloadBinding::new(DEFAULT_APP_ID, DEFAULT_BOARD, "stable", "2026.12.05.0", None);
    let meta_digest = sha256_prefix(&full_path, 16).unwrap();

    let now = Utc::now();
    let make_cat = |ed: Option<String>, p384: Option<String>| {
        let mut catalog = Catalog::empty(
            DEFAULT_APP_ID.into(),
            DEFAULT_BOARD.into(),
            rsa_pub_pem.clone(),
            now - Duration::hours(1),
            now + Duration::hours(24),
        );
        let mut releases = BTreeMap::new();
        releases.insert(
            "2026.12.05.0".into(),
            ReleaseEntry {
                version: "2026.12.05.0".into(),
                published_at: now,
                rollout_percentage: 100,
                max_days_to_scatter: 7,
                deadline: None,
                full_payload: PayloadArtifact {
                    filename: full_name.into(),
                    size: digest.size,
                    sha256_b64: digest.sha256_b64.clone(),
                    sha256_hex: digest.sha256_hex.clone(),
                    sha512_b64: digest.sha512_b64.clone(),
                    sha512_hex: digest.sha512_hex.clone(),
                    metadata_size: 16,
                    metadata_signature_rsa: sign_rsa_sha256_digest_b64(&rsa_sk, &meta_digest).unwrap(),
                    payload_signature_ed25519: ed,
                    payload_signature_p384: p384,
                    payload_signature_ml_dsa_87: sign_bound_payload_mldsa87(&pqc_sk, &digest, &binding).unwrap(),
                    is_delta: false,
                    source_version: None,
                },
                delta_payloads: BTreeMap::new(),
                release_notes_url: None,
            },
        );
        catalog.channels.insert(
            "stable".into(),
            ChannelState {
                name: "stable".into(),
                latest_version: Some("2026.12.05.0".into()),
                min_allowed_version: None,
                releases,
            },
        );
        catalog
    };

    // 1. HybridP384MlDsa87 server
    let p384_cat = make_cat(
        None,
        Some(sign_bound_payload_p384(&p384_sk, &digest, &binding).unwrap()),
    );
    let p384_env = sign_catalog_with_profile(
        &p384_cat,
        CatalogSigningKeys::HybridP384MlDsa87 {
            p384: &p384_sk,
            mldsa87_priv: &pqc_sk,
            mldsa87_pub: &pqc_pk,
        },
    )
    .unwrap();
    let p384_state = AppState::new_with_keys(
        LoadedCatalog {
            envelope: p384_env,
            catalog: p384_cat,
            loaded_at: now,
        },
        StorageBackend::LocalFs {
            root_dir: payloads_dir.clone(),
            public_base_url: "https://offutt.ca".into(),
        },
        CatalogVerifyingKeys::hybrid_p384(p384_vk, pqc_pk.clone()),
        true,
        64 * 1024,
    );
    let p384_app = build_router(p384_state);

    let req_xml = r#"<?xml version="1.0" encoding="UTF-8"?><request protocol="3.0"><app appid="{717A4105-A3D6-46E2-9E41-717A41050001}" version="2026.12.04.0" track="stable-channel" board="amd64-titanium"><updatecheck/></app></request>"#;
    let resp = p384_app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/service/update2")
                .body(Body::from(req_xml))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let xml = String::from_utf8(resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(xml.contains("OffuttProfile=\"ecdsa-p384+mldsa87\""));
    assert!(xml.contains("OffuttFreshnessP384=\""));
    assert!(xml.contains("OffuttSignatureP384=\""));
    assert!(!xml.contains("Ed25519"));

    let ch_resp = p384_app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/api/v1/channels/stable/latest")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let ch_json: serde_json::Value =
        serde_json::from_slice(&ch_resp.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(ch_json["signing_profile"], "hybrid_p384_mldsa87");
    assert!(ch_json["p384_key_id"].as_str().is_some());
    assert!(ch_json["catalog_signature_p384"].as_str().is_some());
    assert!(ch_json.get("catalog_signature_ed25519").is_none());

    // 2. PureMlDsa87 server
    let pure_cat = make_cat(None, None);
    let pure_env = sign_catalog_with_profile(
        &pure_cat,
        CatalogSigningKeys::PureMlDsa87 {
            mldsa87_priv: &pqc_sk,
            mldsa87_pub: &pqc_pk,
        },
    )
    .unwrap();
    let pure_state = AppState::new_with_keys(
        LoadedCatalog {
            envelope: pure_env,
            catalog: pure_cat,
            loaded_at: now,
        },
        StorageBackend::LocalFs {
            root_dir: payloads_dir,
            public_base_url: "https://offutt.ca".into(),
        },
        CatalogVerifyingKeys::pure_mldsa87(pqc_pk),
        true,
        64 * 1024,
    );
    let pure_app = build_router(pure_state);
    let resp = pure_app
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/service/update2")
                .body(Body::from(req_xml))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let xml = String::from_utf8(resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(xml.contains("OffuttProfile=\"mldsa87\""));
    assert!(xml.contains("OffuttFreshnessMlDsa87=\""));
    assert!(xml.contains("OffuttSignatureMlDsa87=\""));
    assert!(!xml.contains("Ed25519"));
    assert!(!xml.contains("P384"));

    let _ = fs::remove_dir_all(&temp_dir);
}
