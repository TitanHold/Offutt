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
| Device Catalog Keys | `/usr/share/update_engine/offutt-mldsa87.pub` (FIPS 204 ML-DSA-87, required) + profile classical key (`/usr/share/update_engine/offutt-p384.pub` ECDSA P-384 SPKI or legacy `/usr/share/update_engine/offutt-ed25519.pub` Ed25519 SPKI) |

## Signing & Verification Profiles (`SigningProfile`)

In alignment with the Dec 30, 2026 USG Follow-Up Joint Statement on Post-Quantum Cryptography and NIST Dec 2026 algorithm transition timelines, Offutt supports three explicit signing/verification profiles:

| Profile (`signing_profile`) | Omaha `OffuttProfile` | Classical Bridge | PQC Anchor | Deployment Window |
| :--- | :--- | :--- | :--- | :--- |
| `hybrid_ed25519_mldsa87` *(omitted default)* | `ed25519+mldsa87` | `Ed25519` | `ML-DSA-87` | Legacy v1/v2 backward compatibility (deprecated for new deployments after Dec 31, 2027) |
| `hybrid_p384_mldsa87` | `ecdsa-p384+mldsa87` | `ECDSA P-384` + `SHA-384` | `ML-DSA-87` | CNSA-aligned interim hybrid (zero `< 384`-bit curves) |
| `pure_mldsa87` | `mldsa87` | *None* | `ML-DSA-87` | Post-2027 strict pure-PQC mode (zero classical signatures) |

### Canonical P-384 Encodings
- **P-384 Signatures (`signature_p384`, `freshness_signature_p384`, `payload_signature_p384`, `signature_p384_b64`, `device_signature_p384_b64`):** Fixed **96-byte raw IEEE P1363** `r(48 BE) || s(48 BE)` encoded with standard padded Base64.
- **P-384 Public Keys:**
  - Disk key files (`offutt-p384.pub` / `offutt-p384.key`, `org-p384.pub` / `org-p384.key`): **SPKI PEM** (`-----BEGIN PUBLIC KEY-----`) and **PKCS#8 PEM** (`-----BEGIN PRIVATE KEY-----`) with Unix LF line endings.
  - JSON trust anchors (`EnrollTrustAnchors`): **97-byte uncompressed SEC1 point** `0x04 || X(48) || Y(48)` encoded with standard padded Base64.
- **P-384 Key ID (`p384_key_id`):** First 8 bytes of `SHA-256(sec1_uncompressed_97B)` encoded as 16 lowercase hexadecimal characters.

## Cryptographic Trust Chain

Offutt separates online serving from offline release authority using hybrid classical + post-quantum (or strict pure-PQC) cryptography (`schema_version = 3`):

1. **Profile-Aware Catalog Envelope (`SignedCatalogEnvelope`)**:
   - The `Catalog` struct uses deterministic `BTreeMap` fields and is serialized as canonical pretty JSON into `catalog_json`.
   - `signature_ml_dsa_87` (always required) is a NIST FIPS 204 ML-DSA-87 (Security Category 5) signature with domain-separated context `offutt-catalog-v2` over `catalog_json`, tagged by `pqc_key_id` (first 8 bytes of SHA-256 of the raw ML-DSA-87 public key).
   - For hybrid profiles, `signature_p384` (tagged by `p384_key_id`) or legacy `signature_ed25519` (tagged by `key_id`) also signs the exact UTF-8 bytes of `catalog_json`. For `pure_mldsa87`, classical signature fields MUST be absent.
   - `offutt-server` requires all signatures mandated by the active profile (and `allowed_profiles` policy) to pass at startup and on every `SIGHUP` catalog reload, refuses any catalog whose `epoch` regresses below the active epoch, and refuses expired catalogs (`expires_at`, anti-freeze protection).
   - If the active catalog expires at runtime, `POST /service/update2` returns `503 Service Unavailable` rather than serving stale metadata.
2. **RSA-4096 Payload Metadata (`MetadataSignatureRsa`)**:
   - ChromiumOS `update_engine` requires `MetadataSignatureRsa` (PKCS#1 v1.5 SHA-256 over the first `MetadataSize` bytes of the `CrAU` payload) verified against `/usr/share/update_engine/update-payload-key.pub.pem`.
3. **Profile-Aware Payload Binding & SHA-512 Digests**:
   - Each `PayloadArtifact` records streaming `SHA-256` and `SHA-512` digests (`sha256_hex`/`sha256_b64`, `sha512_hex`/`sha512_b64`).
   - Catalog payloads use **v2 bound signatures**, so a compromised server cannot re-label an old payload as a newer release, another channel, or another board:
     - Classical bridge (`payload_signature_p384` in `hybrid_p384_mldsa87`, or legacy `payload_signature_ed25519` in `hybrid_ed25519_mldsa87`) signs `b"offutt-payload-v2:" || SHA256(file) || len_le_u64 || fields`.
     - `payload_signature_ml_dsa_87` (always required) signs `b"offutt-payload-pqc-v2:" || SHA256(file) || SHA512(file) || len_le_u64 || fields` under FIPS 204 context `offutt-payload-pqc-v2`.
     - `fields` is, in order, `app_id`, `board`, `channel`, `version`, `source_version`, each encoded as `len_le_u16 || utf8` (at most 255 bytes). Canonical forms: `app_id` upper-case with braces, `board` lower-case, `channel` lower-case without the `-channel` suffix, `source_version` empty for full payloads.
   - `offutt-ctl sign-payload` still produces **v1** detached signatures (`b"offutt-payload-v1:" || SHA256(file) || len_le_u64`, and context `offutt-payload-pqc-v1` over SHA-512) for artifacts that are not served over Omaha, such as signed disk images.
4. **Offline-Signed Freshness Statement (anti-freeze)**:
   - The envelope also carries `freshness_signature_ml_dsa_87` (FIPS 204 context `offutt-freshness-v1`, always required) and profile-specific `freshness_signature_p384` / legacy `freshness_signature_ed25519` over `b"offutt-freshness-v1:" || field(app_id) || field(board) || epoch_le_u64 || expires_at_unix_le_i64`, signed offline with the catalog keys.
   - Every `<updatecheck>`, including `status="noupdate"`, carries `OffuttEpoch`, `OffuttExpires` (Unix seconds), `OffuttFreshnessMlDsa87`, and (when applicable) `OffuttProfile` and `OffuttFreshnessP384` / `OffuttFreshnessEd25519`. TitaniumOS `update_engine` verifies the active profile's signatures, requires `OffuttExpires` to be in the future, and requires `OffuttEpoch` to be at least the highest epoch it has seen.
   - Limit: a network attacker can still block update checks entirely. The device cannot tell that apart from being offline; freshness only stops a server from replaying old "no update" answers or old catalogs once they expire.
   - `offutt-ctl refresh-catalog` re-signs the catalog with `epoch + 1` and a new expiry without changing releases.
5. **Anti-Rollback Protection**:
   - `resolve_update` refuses to serve any target release below `channel.min_allowed_version`, never proposes a version `<= client_version`, and skips delta payloads sourced below `min_allowed_version`.

## Omaha v3 Request (`POST /service/update2`)

- Max body size: `65536` bytes (`413 Payload Too Large` above limit).
- XML parser explicitly rejects `<!DOCTYPE` and `<!ENTITY` declarations and bounds nesting depth (`<= 32`).
- Required attributes: `<request protocol="3.0">`, `<app appid="..." version="...">`, and `<updatecheck/>`.
- Optional attributes: `track` (defaults to `stable`), `board` (checked against `catalog.board` when present), `delta_okay` (`true`/`1`), `cohort` (used solely for stateless deterministic multiply-high `SHA256(version:cohort)` staged rollout bucketing over `0..100`).

### Privacy Guarantees

Offutt **never** stores, logs, or correlates client IP addresses, `machine-id`, `userid`, hardware serial numbers, or RLZ tokens. Metrics exposed on `/metrics` are strictly aggregate counters.

## Omaha v3 Response

When an update is available, `<action>` includes both ChromiumOS `update_engine` fields and Offutt PQC verification attributes (`OffuttSha512`, `OffuttSignatureMlDsa87`, and profile classical attribute `OffuttSignatureP384` or legacy `OffuttSignatureEd25519`):

```xml
<?xml version="1.0" encoding="UTF-8"?>
<response protocol="3.0" server="offutt">
  <daystart elapsed_days="7278" elapsed_seconds="43200"/>
  <app appid="{717A4105-A3D6-46E2-9E41-717A41050001}" status="ok">
    <updatecheck status="ok" OffuttEpoch="42" OffuttExpires="1765497600" OffuttProfile="ecdsa-p384+mldsa87" OffuttFreshnessP384="..." OffuttFreshnessMlDsa87="...">
      <urls>
        <url codebase="https://offutt.ca/payloads/"/>
      </urls>
      <manifest version="2026.12.05.0">
        <packages>
          <package name="titaniumos-2026.12.05.0-full.bin" hash_sha256="..." fp="1...." size="1073741824" required="true"/>
        </packages>
        <actions>
          <action event="postinstall" ChromeOSVersion="2026.12.05.0" sha256="..." MetadataSize="65536" MetadataSignatureRsa="..." IsDeltaPayload="false" MaxDaysToScatter="7" DisablePayloadBackoff="false" OffuttSha512="..." OffuttSignatureP384="..." OffuttSignatureMlDsa87="..."/>
        </actions>
      </manifest>
    </updatecheck>
  </app>
</response>
```

**Encoding note:** `<package hash_sha256>` is the payload SHA-256 as **lowercase hex**, because ChromiumOS `update_engine` decodes it with `base::HexStringToBytes` and rejects anything else with `kOmahaResponseInvalid`. `<package fp="1.<sha256_hex>">` is emitted alongside it so ChromiumOS `update_engine` (`OmahaRequestAction::CheckForRepeatedFpValues`) does not reject an empty `fp` matching an empty initial `last_fp` (`kRepeatedFpFromOmahaError`). `<action sha256>` and the `Offutt*` signature/digest attributes are **Base64**.

## HTTP JSON & Artifact Endpoints

- `GET /api/v1/channels` — Channel summary, `signing_profile`, `latest_version`, `min_allowed_version`, catalog `epoch`, `pqc_key_id`, `p384_key_id` / `key_id`, and `expires_at`.
- `GET /api/v1/channels/{channel}/latest` — Latest release artifact metadata (including `sha512_hex`, `payload_signature_ml_dsa_87`, `payload_signature_p384` / `payload_signature_ed25519`) and catalog signatures (`signing_profile`, `catalog_signature_ml_dsa_87`, `catalog_signature_p384` / `catalog_signature_ed25519`, `pqc_key_id`, `p384_key_id` / `key_id`).
- `GET /api/v1/catalog.json` — Raw schema v3 `SignedCatalogEnvelope` for independent auditors and mirrors.
- `GET /payloads/{filename}` — Content-verified payload download with `ETag`, `Cache-Control: immutable`, and HTTP `Range` byte-serving (or `302 Found` to Cloudflare R2 / AWS S3 SigV4 presigned URLs).
- `GET /healthz` — Liveness & catalog expiry status (`200` healthy / `503` expired).
- `GET /metrics` — Prometheus exposition metrics (aggregate counters only; requires `Authorization: Bearer <token>` when `metrics_bearer_token` is configured, or strict non-proxied loopback access otherwise).
