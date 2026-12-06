# Offutt Update Protocol Specification

Offutt implements an Omaha v3-compatible HTTPS update endpoint alongside a TUF-inspired signed catalog envelope for TitaniumOS (`amd64-titanium`).

## Canonical Identifiers

| Parameter | Value |
| :--- | :--- |
| Board | `amd64-titanium` |
| Omaha App ID | `{717A4105-A3D6-46E2-9E41-717A41050001}` |
| Update Endpoint | `https://offutt.titaniumos.org/service/update2` |
| Channels / Tracks | `stable` (`stable-channel`), `beta` (`beta-channel`), `alpha` (`alpha-channel`), `canary` (`canary-channel`) |
| Release Versioning | `YYYY.MM.DD.RR` (also parses 3-part `MAJOR.MINOR.PATCH`) |
| Device Payload Key | `/usr/share/update_engine/update-payload-key.pub.pem` (RSA-4096 SPKI) |
| Device Catalog Key | `/usr/share/update_engine/offutt-ed25519.pub` (Ed25519 SPKI) |

## Cryptographic Trust Chain

Offutt separates online serving from offline release authority:

1. **Ed25519 Catalog Envelope (`SignedCatalogEnvelope`)**:
   - The `Catalog` struct uses deterministic `BTreeMap` fields and is serialized as canonical pretty JSON into `catalog_json`.
   - `signature_ed25519` is an Ed25519 signature over the exact UTF-8 bytes of `catalog_json`, tagged by `key_id` (first 8 bytes of SHA-256 of the raw Ed25519 public key in lowercase hex).
   - `offutt-server` refuses to start or reload any catalog whose Ed25519 signature fails, whose `epoch` regresses below the active epoch, or whose `expires_at` timestamp has passed (anti-freeze protection).
   - If the active catalog expires at runtime, `POST /service/update2` returns `503 Service Unavailable` rather than serving stale metadata.
2. **RSA-4096 Payload Metadata (`MetadataSignatureRsa`)**:
   - ChromiumOS `update_engine` requires `MetadataSignatureRsa` (PKCS#1 v1.5 SHA-256 over the first `MetadataSize` bytes of the `CrAU` payload) verified against `/usr/share/update_engine/update-payload-key.pub.pem`.
3. **Ed25519 Payload Binding (`payload_signature_ed25519`)**:
   - Independently signs the domain-separated digest `b"offutt-payload-v1:" || SHA256(file) || len_le_u64` for streaming O(1)-memory verification via `offutt-ctl verify-payload`.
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

When an update is available:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<response protocol="3.0" server="offutt">
  <daystart elapsed_days="7278" elapsed_seconds="43200"/>
  <app appid="{717A4105-A3D6-46E2-9E41-717A41050001}" status="ok">
    <updatecheck status="ok">
      <urls>
        <url codebase="https://offutt.titaniumos.org/payloads/"/>
      </urls>
      <manifest version="2026.12.05.0">
        <packages>
          <package name="titaniumos-2026.12.05.0-full.bin" hash_sha256="..." size="1073741824" required="true"/>
        </packages>
        <actions>
          <action event="postinstall" ChromeOSVersion="2026.12.05.0" sha256="..." MetadataSize="65536" MetadataSignatureRsa="..." IsDeltaPayload="false" MaxDaysToScatter="7" DisablePayloadBackoff="false"/>
        </actions>
      </manifest>
    </updatecheck>
  </app>
</response>
```

## HTTP JSON & Artifact Endpoints

- `GET /api/v1/channels` — Channel summary, `latest_version`, `min_allowed_version`, catalog `epoch`, and `expires_at`.
- `GET /api/v1/channels/{channel}/latest` — Latest release artifact metadata and catalog Ed25519 signature.
- `GET /api/v1/catalog.json` — Raw `SignedCatalogEnvelope` for independent auditors and mirrors.
- `GET /payloads/{filename}` — Content-verified payload download with `ETag`, `Cache-Control: immutable`, and HTTP `Range` byte-serving (or `302 Found` to Cloudflare R2 / AWS S3 SigV4 presigned URLs).
- `GET /healthz` — Liveness & catalog expiry status (`200` healthy / `503` expired).
- `GET /metrics` — Prometheus exposition metrics (aggregate counters only).
