# Offutt Update Protocol Specification

Offutt implements an Omaha v3-compatible HTTPS update endpoint alongside a TUF-inspired signed catalog envelope for TitaniumOS (`amd64-titanium`).

## Canonical Identifiers

| Parameter | Value |
| :--- | :--- |
| Board | `amd64-titanium` |
| Omaha App ID | `{717A4105-A3D6-46E2-9E41-717A41050001}` |
| Update Endpoint | `https://offutt.ca/service/update2` |
| Channels / Tracks | `stable` (`stable-channel`), `beta` (`beta-channel`), `alpha` (`alpha-channel`), `canary` (`canary-channel`) |
| Release Versioning | `YYYY.MM.DD.RR` (also parses 3-part `MAJOR.MINOR.PATCH`) |
| Device Payload Key | `/usr/share/update_engine/update-payload-key.pub.pem` (RSA-4096 SPKI) |
| Device Catalog Keys | `/usr/share/update_engine/offutt-ed25519.pub` (Ed25519 SPKI) & `/usr/share/update_engine/offutt-mldsa87.pub` (FIPS 204 ML-DSA-87) |

## Cryptographic Trust Chain

Offutt separates online serving from offline release authority using hybrid classical + post-quantum cryptography (`schema_version = 2`):

1. **Hybrid Ed25519 + ML-DSA-87 Catalog Envelope (`SignedCatalogEnvelope`)**:
   - The `Catalog` struct uses deterministic `BTreeMap` fields and is serialized as canonical pretty JSON into `catalog_json`.
   - `signature_ed25519` is an Ed25519 signature over the exact UTF-8 bytes of `catalog_json`, tagged by `key_id` (first 8 bytes of SHA-256 of the raw Ed25519 public key in lowercase hex).
   - `signature_ml_dsa_87` is a NIST FIPS 204 ML-DSA-87 (Security Category 5) signature with domain-separated context `offutt-catalog-v2` over `catalog_json`, tagged by `pqc_key_id` (first 8 bytes of SHA-256 of the raw ML-DSA-87 public key).
   - `offutt-server` requires **both** `signature_ed25519` and `signature_ml_dsa_87` to pass at startup and on every `SIGHUP` catalog reload, refuses any catalog whose `epoch` regresses below the active epoch, and refuses expired catalogs (`expires_at`, anti-freeze protection).
   - If the active catalog expires at runtime, `POST /service/update2` returns `503 Service Unavailable` rather than serving stale metadata.
2. **RSA-4096 Payload Metadata (`MetadataSignatureRsa`)**:
   - ChromiumOS `update_engine` requires `MetadataSignatureRsa` (PKCS#1 v1.5 SHA-256 over the first `MetadataSize` bytes of the `CrAU` payload) verified against `/usr/share/update_engine/update-payload-key.pub.pem`.
3. **Hybrid Ed25519 + ML-DSA-87 Payload Binding & SHA-512 Digests**:
   - Each `PayloadArtifact` records streaming `SHA-256` and `SHA-512` digests (`sha256_hex`/`sha256_b64`, `sha512_hex`/`sha512_b64`).
   - `payload_signature_ed25519` signs the domain-separated digest `b"offutt-payload-v1:" || SHA256(file) || len_le_u64`.
   - `payload_signature_ml_dsa_87` signs the domain-separated PQC payload digest under FIPS 204 context `offutt-payload-pqc-v1` (binding `SHA512(file)` and file length) for O(1)-memory streaming verification via `offutt-ctl verify-payload`.
4. **Anti-Rollback Protection**:
   - `resolve_update` refuses to serve any target release below `channel.min_allowed_version`, never proposes a version `<= client_version`, and skips delta payloads sourced below `min_allowed_version`.

## Omaha v3 Request (`POST /service/update2`)

- Max body size: `65536` bytes (`413 Payload Too Large` above limit).
- XML parser explicitly rejects `<!DOCTYPE` and `<!ENTITY` declarations and bounds nesting depth (`<= 32`).
- Required attributes: `<request protocol="3.0">`, `<app appid="..." version="...">`, and `<updatecheck/>`.
- Optional attributes: `track` (defaults to `stable`), `board` (checked against `catalog.board` when present), `delta_okay` (`true`/`1`), `cohort` (used solely for stateless deterministic `SHA256(version:cohort) % 100` staged rollout bucketing).

### Privacy Guarantees

Offutt **never** stores, logs, or correlates client IP addresses, `machine-id`, `userid`, hardware serial numbers, or RLZ tokens. Metrics exposed on `/metrics` are strictly aggregate counters.

## Omaha v3 Response

When an update is available, `<action>` includes both ChromiumOS `update_engine` fields and Offutt PQC verification attributes (`OffuttSha512`, `OffuttSignatureEd25519`, `OffuttSignatureMlDsa87`):

```xml
<?xml version="1.0" encoding="UTF-8"?>
<response protocol="3.0" server="offutt">
  <daystart elapsed_days="7278" elapsed_seconds="43200"/>
  <app appid="{717A4105-A3D6-46E2-9E41-717A41050001}" status="ok">
    <updatecheck status="ok">
      <urls>
        <url codebase="https://offutt.ca/payloads/"/>
      </urls>
      <manifest version="2026.12.05.0">
        <packages>
          <package name="titaniumos-2026.12.05.0-full.bin" hash_sha256="..." size="1073741824" required="true"/>
        </packages>
        <actions>
          <action event="postinstall" ChromeOSVersion="2026.12.05.0" sha256="..." MetadataSize="65536" MetadataSignatureRsa="..." IsDeltaPayload="false" MaxDaysToScatter="7" DisablePayloadBackoff="false" OffuttSha512="..." OffuttSignatureEd25519="..." OffuttSignatureMlDsa87="..."/>
        </actions>
      </manifest>
    </updatecheck>
  </app>
</response>
```

**Encoding note:** `<package hash_sha256>` is the payload SHA-256 as **lowercase hex**, because ChromiumOS `update_engine` decodes it with `base::HexStringToBytes` and rejects anything else with `kOmahaResponseInvalid`. `<action sha256>` and the `Offutt*` attributes are **Base64**.

## HTTP JSON & Artifact Endpoints

- `GET /api/v1/channels` — Channel summary, `latest_version`, `min_allowed_version`, catalog `epoch`, `key_id`, `pqc_key_id`, and `expires_at`.
- `GET /api/v1/channels/{channel}/latest` — Latest release artifact metadata (including `sha512_hex`, `payload_signature_ml_dsa_87`) and dual catalog signatures (`catalog_signature_ed25519`, `catalog_signature_ml_dsa_87`, `key_id`, `pqc_key_id`).
- `GET /api/v1/catalog.json` — Raw schema v2 `SignedCatalogEnvelope` for independent auditors and mirrors.
- `GET /payloads/{filename}` — Content-verified payload download with `ETag`, `Cache-Control: immutable`, and HTTP `Range` byte-serving (or `302 Found` to Cloudflare R2 / AWS S3 SigV4 presigned URLs).
- `GET /healthz` — Liveness & catalog expiry status (`200` healthy / `503` expired).
- `GET /metrics` — Prometheus exposition metrics (aggregate counters only).
