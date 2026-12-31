# Offutt Deployment Guide

This guide covers air-gapped key generation, publishing releases with `offutt-ctl`, and hosting `offutt-server` with either local storage or Cloudflare R2 / AWS S3.

## 1. Generate Signing Keys (Air-Gapped Host)

Keep private keys (`offutt-p384.key`, `offutt-mldsa87.key`, `update-payload-key.pem`, and legacy `offutt-ed25519.key` if used) offline on a dedicated signing machine:

```bash
# Default generates all keys; pass --profile hybrid-p384-mldsa87 or pure-mldsa87 for zero <384-bit keys
offutt-ctl keygen --out-dir ./offutt-keys --rsa-bits 4096 --profile hybrid-p384-mldsa87
```

Deploy only the public keys:
- Copy `offutt-p384.pub` (or legacy `offutt-ed25519.pub` for `hybrid-ed25519-mldsa87`, omitted for `pure-mldsa87`) and `offutt-mldsa87.pub` to `/etc/offutt/` on the server and `/usr/share/update_engine/` in the TitaniumOS image.
- Copy `update-payload-key.pub.pem` to `/usr/share/update_engine/update-payload-key.pub.pem` in the TitaniumOS image.

## 2. Initialize & Publish a Release

```bash
offutt-ctl init-catalog \
  --app-id '{717A4105-A3D6-46E2-9E41-717A41050001}' \
  --board amd64-titanium \
  --profile hybrid-p384-mldsa87 \
  --p384-key ./offutt-keys/offutt-p384.key \
  --mldsa87-key ./offutt-keys/offutt-mldsa87.key \
  --mldsa87-pubkey ./offutt-keys/offutt-mldsa87.pub \
  --rsa-pubkey ./offutt-keys/update-payload-key.pub.pem \
  --out ./catalog.json \
  --ttl-hours 168

offutt-ctl publish \
  --catalog ./catalog.json \
  --channel stable \
  --version 2026.12.05.0 \
  --file ./titaniumos-2026.12.05.0-full.bin \
  --metadata-size 65536 \
  --rsa-key ./offutt-keys/update-payload-key.pem \
  --p384-key ./offutt-keys/offutt-p384.key \
  --mldsa87-key ./offutt-keys/offutt-mldsa87.key \
  --mldsa87-pubkey ./offutt-keys/offutt-mldsa87.pub \
  --storage-dir /var/lib/offutt/payloads \
  --ttl-hours 168
```

For post-2027 strict pure-PQC catalogs (`--profile pure-mldsa87`), omit `--p384-key` / `--ed25519-key` on `init-catalog`, `publish`, `refresh-catalog`, `sign-payload`, `verify-catalog`, and `verify-payload`.

`--metadata-size` is optional for ChromiumOS `CrAU` payloads: `offutt-ctl` reads the metadata size from the payload header and refuses a value that disagrees with it. Non-`CrAU` files must pass `--metadata-size` explicitly. RSA payload keys must be at least 4096 bits.

Verify locally before pushing `catalog.json` to the online server:

```bash
offutt-ctl verify-catalog \
  --catalog ./catalog.json \
  --p384-pubkey ./offutt-keys/offutt-p384.pub \
  --mldsa87-pubkey ./offutt-keys/offutt-mldsa87.pub \
  --profile hybrid-p384-mldsa87
offutt-ctl inspect --catalog ./catalog.json
```

`publish` signs each payload with **v2 bound signatures** that cover the catalog's app ID and board, the channel, the target version and (for deltas) the source version. To check a published payload against the identity a device will verify, pass the same channel and version to `verify-payload`:

```bash
offutt-ctl verify-payload \
  --file /var/lib/offutt/payloads/titaniumos-2026.12.05.0-full.bin \
  --rsa-pubkey ./offutt-keys/update-payload-key.pub.pem \
  --p384-pubkey ./offutt-keys/offutt-p384.pub \
  --mldsa87-pubkey ./offutt-keys/offutt-mldsa87.pub \
  --metadata-sig '<metadata_signature_rsa>' \
  --p384-sig '<payload_signature_p384>' \
  --mldsa87-sig '<payload_signature_ml_dsa_87>' \
  --channel stable --version 2026.12.05.0
```

Without `--channel`/`--version`, `verify-payload` checks the v1 detached signatures that `sign-payload` produces (for example the signed disk image).

### Keeping the catalog fresh

Devices refuse any Omaha response whose offline-signed freshness statement has expired, so the catalog must be re-signed before `expires_at` even when there is no new release. On the offline signing host:

```bash
offutt-ctl refresh-catalog \
  --catalog ./catalog.json \
  --p384-key ./offutt-keys/offutt-p384.key \
  --mldsa87-key ./offutt-keys/offutt-mldsa87.key \
  --mldsa87-pubkey ./offutt-keys/offutt-mldsa87.pub \
  --ttl-hours 168
```

This bumps `epoch` by one and sets a new `expires_at`, then push `catalog.json` and send `SIGHUP` as usual. Refresh well before expiry (for a 168-hour TTL, every 3 to 5 days) so devices never see an expired statement.

## 3. Running `offutt-server`

Copy `config/offutt.example.toml` to `/etc/offutt/offutt.toml`, ensure `ml_dsa_87_pubkey_path` points to `/etc/offutt/offutt-mldsa87.pub` (and set `p384_pubkey_path` / `ed25519_pubkey_path` + optional `allowed_profiles` matching your profile), configure `[storage]`, and run:

### Systemd (Bare-Metal / VM)

```bash
sudo install -m 0755 target/release/offutt-server /usr/local/bin/offutt-server
sudo cp deploy/offutt-server.service /etc/systemd/system/offutt-server.service
sudo systemctl daemon-reload
sudo systemctl enable --now offutt-server
```

To reload an updated `catalog.json` atomically without dropping connections:

```bash
sudo systemctl reload offutt-server
```

### Container

```bash
docker build -t offutt-server:latest .
docker run -d --name offutt \
  -p 8080:8080 \
  -e OFFUTT_BIND_ADDR=0.0.0.0:8080 \
  -v /etc/offutt:/etc/offutt:ro \
  -v /var/lib/offutt:/var/lib/offutt:ro \
  offutt-server:latest
```

## 4. Cloudflare R2 / S3 Storage

Configure `[storage]` in `/etc/offutt/offutt.toml`:

```toml
[storage]
backend = "s3"
s3_endpoint = "https://<account-id>.r2.cloudflarestorage.com"
s3_bucket = "titaniumos-updates"
s3_region = "auto"
s3_key_prefix = "amd64-titanium"
# Option A (recommended): serve the bucket under the pinned update origin,
# e.g. a Cloudflare R2 custom-domain route or Worker on offutt.ca/payloads/*.
s3_public_base_url = "https://offutt.ca/payloads"
# Option B: omit s3_public_base_url and set OFFUTT_S3_ACCESS_KEY_ID / OFFUTT_S3_SECRET_ACCESS_KEY
# to issue short-lived AWS SigV4 presigned 302 redirects from /payloads/{filename}.
s3_presign_ttl_secs = 900
```

### Payload URLs must stay on `https://offutt.ca/`

TitaniumOS patch `0002-update-engine-offutt-pinning.patch` rejects any Omaha payload URL that does not start with `https://offutt.ca/`. That rules out a separate download host:

- **Option A** must use a base URL under `https://offutt.ca/`, such as `https://offutt.ca/payloads` routed to the R2 bucket. A different host such as `https://dl.offutt.ca` makes every device reject the update.
- **Option B** keeps the advertised URL on `https://offutt.ca/payloads/`, but update_engine then follows the `302` to `*.r2.cloudflarestorage.com` (or S3). Integrity still holds, because the SHA-256 and SHA-512 hashes and the RSA, Ed25519 and ML-DSA-87 signatures are checked after download. However, devices then talk directly to the storage provider, which reveals their IP addresses to a third party and makes downloads depend on that host. Prefer Option A, or local storage, for production.

## 5. Cloudflare Worker + R2 Edge (`cloudflare-worker/`)

For serverless hosting on `https://offutt.ca` alongside static Cloudflare Pages (without replacing `/`):

1. Create the R2 bucket `offutt-updates`.
2. Deploy `cloudflare-worker/` (`offutt-edge`):
   ```bash
   cd cloudflare-worker
   bun test
   bun x wrangler deploy
   ```
   Routes bind only `/service/update2`, `/healthz`, `/api/v1/*`, and `/payloads/*`, leaving the root static site untouched.
3. Upload the offline-signed catalog envelope (`catalog.json`) and payload binaries (`payloads/<filename>`) into the `offutt-updates` R2 bucket. Until `catalog.json` is present (or when expired), `/healthz`, `/service/update2`, `/api/v1/catalog.json`, and `/payloads/*` fail closed with HTTP `503` and `Retry-After: 300`.

## 6. Post-Quantum TLS 1.3 Reverse Proxy (`https://offutt.ca`)

Terminate TLS on Nginx (OpenSSL 3.5+ / BoringSSL), Caddy, or Cloudflare Edge in front of `127.0.0.1:8080` with **TLS 1.3** and hybrid post-quantum key agreement (`X25519MLKEM768` with `secp384r1` classical fallback only; omit standalone `X25519` and `prime256v1`) so update polling resists "Harvest Now, Decrypt Later" metadata traffic analysis:

```nginx
ssl_protocols TLSv1.3;
ssl_ecdh_curve X25519MLKEM768:secp384r1;
ssl_prefer_server_ciphers off;

location = /metrics {
    deny all;
}
```
