# Offutt Deployment Guide

This guide covers air-gapped key generation, publishing releases with `offutt-ctl`, and hosting `offutt-server` with either local storage or Cloudflare R2 / AWS S3.

## 1. Generate Signing Keys (Air-Gapped Host)

Keep private keys (`offutt-ed25519.key`, `offutt-mldsa87.key`, `update-payload-key.pem`) offline on a dedicated signing machine:

```bash
offutt-ctl keygen --out-dir ./offutt-keys --rsa-bits 4096
```

Deploy only the public keys:
- Copy `offutt-ed25519.pub` and `offutt-mldsa87.pub` to `/etc/offutt/` on the server and `/usr/share/update_engine/` in the TitaniumOS image.
- Copy `update-payload-key.pub.pem` to `/usr/share/update_engine/update-payload-key.pub.pem` in the TitaniumOS image.

## 2. Initialize & Publish a Release

```bash
offutt-ctl init-catalog \
  --app-id '{717A4105-A3D6-46E2-9E41-717A41050001}' \
  --board amd64-titanium \
  --ed25519-key ./offutt-keys/offutt-ed25519.key \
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
  --ed25519-key ./offutt-keys/offutt-ed25519.key \
  --mldsa87-key ./offutt-keys/offutt-mldsa87.key \
  --mldsa87-pubkey ./offutt-keys/offutt-mldsa87.pub \
  --storage-dir /var/lib/offutt/payloads \
  --ttl-hours 168
```

`--metadata-size` is optional for ChromiumOS `CrAU` payloads: `offutt-ctl` reads the metadata size from the payload header and refuses a value that disagrees with it. Non-`CrAU` files must pass `--metadata-size` explicitly. RSA payload keys must be at least 4096 bits.

Verify locally before pushing `catalog.json` to the online server:

```bash
offutt-ctl verify-catalog \
  --catalog ./catalog.json \
  --pubkey ./offutt-keys/offutt-ed25519.pub \
  --mldsa87-pubkey ./offutt-keys/offutt-mldsa87.pub
offutt-ctl inspect --catalog ./catalog.json
```

## 3. Running `offutt-server`

Copy `config/offutt.example.toml` to `/etc/offutt/offutt.toml`, ensure both `ed25519_pubkey_path` and `ml_dsa_87_pubkey_path` point to `/etc/offutt/offutt-ed25519.pub` and `/etc/offutt/offutt-mldsa87.pub`, configure `[storage]`, and run:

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
  -v /etc/offutt:/etc/offutt:ro \
  -v /var/lib/offutt:/var/lib/offutt \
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
# Option A: public CDN domain for direct Omaha codebase URLs
s3_public_base_url = "https://dl.offutt.ca"
# Option B: omit s3_public_base_url and set OFFUTT_S3_ACCESS_KEY_ID / OFFUTT_S3_SECRET_ACCESS_KEY
# to issue short-lived AWS SigV4 presigned 302 redirects from /payloads/{filename}.
s3_presign_ttl_secs = 900
```

## 5. Post-Quantum TLS 1.3 Reverse Proxy (`https://offutt.ca`)

Terminate TLS on Nginx (OpenSSL 3.5+ / BoringSSL), Caddy, or Cloudflare Edge in front of `127.0.0.1:8080` with **TLS 1.3** and hybrid post-quantum key agreement (`X25519MLKEM768`) enabled so update polling resists "Harvest Now, Decrypt Later" metadata traffic analysis:

```nginx
ssl_protocols TLSv1.3 TLSv1.2;
ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;
ssl_prefer_server_ciphers off;
```
