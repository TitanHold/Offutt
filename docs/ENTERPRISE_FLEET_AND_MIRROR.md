# Offutt Enterprise Fleet & Local Synology Mirror Specification (Planned)

> **Status: Planned Design — Pre-Implementation Specification.** This document extends [`PROTOCOL.md`](PROTOCOL.md) with offline hybrid PQC signing commands for TitaniumOS enterprise management, the stateless HTTPS Offutt mirror layout for **Synology Web Station** and **Windows Server IIS + DFSR** (`Tier A`), and the optional pure-Rust `crates/offutt-fleet` service REST contract (`Tier B`: Synology Container Manager container or native Windows Service, API-identical to the Cloudflare Worker backend).

---

## 1. Domain-Separated Offline Signing Envelopes (`offutt-ctl`)

All enterprise trust objects support Offutt's three signing/verification profiles (`hybrid_p384_mldsa87`, post-2027 `pure_mldsa87`, and legacy backward-compatible `hybrid_ed25519_mldsa87`). `key_id` (Ed25519), `p384_key_id` (first 8 bytes of SHA-256 over the 97-byte uncompressed SEC1 P-384 public key), and `pqc_key_id` (first 8 bytes of SHA-256 over the raw ML-DSA-87 public key) are encoded as 16 lowercase hex chars, ensuring neither Cloudflare nor a Synology NAS can forge policy, enrollment, or lifecycle actions.

| Object Type | Context / Domain Separator | Signed Canonical Bytes | Key Fields Bound |
| :--- | :--- | :--- | :--- |
| **Enrollment Bundle** | `titanium-enroll-v1` | `b"titanium-enroll-v1:" \|\| canonical_json_bytes` | `org_id`, `backend_mode`, `epoch`, `expires_at`, `endpoints`, `trust_anchors`, `device_pin` |
| **Policy Bundle** | `titanium-policy-v1` | `b"titanium-policy-v1:" \|\| canonical_json_bytes` | `org_id`, `scope`, `policy_epoch`, `expires_at`, `auth`, `network_onc`, `browser_policy`, `usbguard_allowlist_rules`, `offutt`, `telemetry` |
| **Bounded Action** | `titanium-action-v1` | `b"titanium-action-v1:" \|\| canonical_json_bytes` | `org_id`, `action_id`, `target_device_id`, `tpm_ek_sha256`, `action_seq`, `action`, `params`, `expires_at` |

### Implemented `offutt-ctl` Subcommands
```bash
# Generate offline organization authority keys (separate from OS OTA keys if desired)
# Supports --profile all (default), hybrid-p384-mldsa87, pure-mldsa87, or hybrid-ed25519-mldsa87
offutt-ctl ent-keygen --out-dir ./org-keys --profile hybrid-p384-mldsa87

# Sign enrollment manifest (titanium-enroll-v1)
offutt-ctl sign-enroll --in enroll.json --out enroll.signed.json --keys ./org-keys --profile hybrid-p384-mldsa87

# Sign policy bundle (titanium-policy-v1) with monotonic epoch & TTL
offutt-ctl sign-policy --in policy.json --out policy.signed.json --epoch 42 --ttl-hours 168 --keys ./org-keys --profile hybrid-p384-mldsa87

# Sign single bounded lifecycle action (titanium-action-v1)
offutt-ctl sign-action \
  --org corp.example \
  --device-id d-7f3a91c0 \
  --tpm-ek-sha256 <hex> \
  --seq 19 \
  --action REVOKE_AUTH_LEASE \
  --ttl-minutes 60 \
  --keys ./org-keys \
  --profile hybrid-p384-mldsa87 \
  --out act-19.signed.json

# Offline verification (fails if required profile signature(s) fail, profile disallowed, or expired)
offutt-ctl verify-envelope --in policy.signed.json --keys ./org-keys --profile hybrid-p384-mldsa87

# Verify device-signed titanium-receipt-v1 action completion receipt (ECDSA P-384 or legacy Ed25519)
offutt-ctl verify-receipt \
  --in act-19.receipt.json \
  --device-pubkey ./device-p384.pub \
  --expected-org corp.example \
  --expected-device-id d-7f3a91c0 \
  --expected-action-id act-20261228-00019 \
  --expected-seq 19
```

> **Action Enum Allowlist:** `sign-action` and `titanium-entd` strictly accept only `FORCE_OTA_CHECK`, `LOCK_SESSION`, `REVOKE_AUTH_LEASE`, `REBOOT_SCHEDULED`, and `REMOTE_WIPE`. Arbitrary shell/script payloads are rejected at schema parse time.

---

## 2. Stateless HTTPS Offutt Mirror — Synology Web Station & Windows Server IIS + DFSR (`Tier A`)

For organizations operating a **Synology DSM 7.2+ NAS** without containers or **Windows Server (2022/2025) IIS + DFSR** without extra services (`Tier A`), HTTPS static hosting serves an identical flat directory tree using the pinned org TLS CA (`/volume1/web/titaniumos/` on Synology, or `C:\inetpub\titaniumos\` replicated via DFSR on Windows Server; offline signing runs identically via native Linux/Windows `offutt-ctl`):

```text
/volume1/web/titaniumos/
├── offutt/
│   ├── api/v1/catalog.json              # Verbatim upstream SignedCatalogEnvelope (schema v3)
│   ├── api/v1/channels.json             # Optional static channel summary
│   └── payloads/
│       ├── titaniumos-<ver>-full.bin
│       └── titaniumos-<prev>-to-<ver>-delta.bin
├── policies/
│   ├── default.signed.json              # Org default titanium-policy-v1
│   ├── groups/<group-slug>.signed.json  # Group/OU overlays
│   └── devices/<device-id>.signed.json  # Optional device-specific override
└── actions/
    └── <device-id>.signed.json          # Latest signed titanium-action-v1 queue array
```

### Mirror Synchronization & Integrity Rules
1. A scheduled DSM Task Scheduler job (or operator sync script) pulls `https://offutt.ca/api/v1/catalog.json` and referenced payloads into `/volume1/web/titaniumos/offutt/`.
2. After download, the sync job runs `offutt-ctl verify-catalog` and `offutt-ctl verify-payload` before atomically renaming files into `payloads/` and updating `catalog.json`.
3. Even if the Synology mirror is compromised or serves tampered bytes, TitaniumOS `update_engine` independently rejects any catalog or payload failing offline `Ed25519 + ML-DSA-87 + RSA-4096 + SHA-256 + SHA-512` verification or `offutt-freshness-v1` epoch/expiry checks.
4. For Omaha XML compatibility (`POST /service/update2`), `PATCH-OTA-MIRROR` allows `update_engine` to fetch `catalog.json` + `payloads/<filename>` directly over HTTPS `GET` (with `Range` byte serving natively handled by DSM nginx) when `offutt.mirror_url` is set by signed `titanium-policy-v1`.

---

## 3. Unified `/v1/*` Fleet Control-Plane API (`Tier B` & Cloudflare Worker)

Both the **Cloudflare `titanium-fleet-ingest` Worker** (`D1 + Analytics Engine + R2`) and the optional **pure-Rust `crates/offutt-fleet` binary** (`Axum + SQLite`, `< 30 MB` RSS target — deployed either in **Synology Container Manager** or as a **native Windows Service** on Windows Server 2022/2025) implement the exact same REST contract:

| Endpoint | Method | Auth | Request / Response Summary |
| :--- | :--- | :--- | :--- |
| `/v1/enroll` | `POST` | Enrollment token + TPM EK/AIK quote + PKCS#10 CSR | Verifies TPM 2.0 attestation quote, registers device record, returns signed `chapsd` client certificate (`ECDSA P-384`) via Cloudflare Client CA, Synology PKI CA, or **AD CS Enterprise CA**, `device_id`, and initial `titanium-policy-v1` envelope |
| `/v1/policy/{device_id}` | `GET` | `chapsd` mTLS (+ Access Service Token on Cloudflare) | Returns `304 Not Modified` (ETag = `policy_epoch`) or JSON containing layered signed `titanium-policy-v1` envelopes matching device, AD OU/group, and org scopes |
| `/v1/telemetry/heartbeat` | `POST` | `chapsd` mTLS + device sig | Accepts privacy-bounded heartbeat matching active telemetry tier (`health_only`, `security_audit`, `full_fleet`); strictly rejects prohibited PII keys |
| `/v1/telemetry/events` | `POST` | `chapsd` mTLS + device sig | Batch upload of structured security/audit events; on `Tier B` forwards formatted `RFC 5424` syslog lines (`[titanium@59999 ...]`) to local DSM Log Center `TCP/6514` (Synology) or writes to Windows Event Log channel `TitaniumOS-Enterprise` (Windows Server) |
| `/v1/actions/{device_id}` | `GET` | `chapsd` mTLS (+ Access Service Token on Cloudflare) | Returns pending offline-signed `titanium-action-v1` envelopes with `action_seq > acked_seq` and `now < expires_at` |
| `/v1/actions/{action_id}/ack` | `POST` | `chapsd` mTLS + device sig | Records signed `titanium-receipt-v1` execution receipt (`status`: `executed` / `deferred` / `failed`, `action_seq`, `completed_at`, verified offline via `offutt-ctl verify-receipt`) |
| `/v1/healthz` | `GET` | Unauthenticated / LAN | Liveness check (`200 OK`, schema version, active DB status; zero device PII) |

### Storage & Telemetry Mapping Parity

| Logical Store | Cloudflare Backend | Synology `Tier B` (`offutt-fleet` Container) | Windows Server `Tier B` (`offutt-fleet` Service) |
| :--- | :--- | :--- | :--- |
| Device registry, policy metadata, action queue, receipts | Cloudflare D1 (SQLite) | Local WAL-mode SQLite (`/data/offutt-fleet.db`) | Local WAL-mode SQLite (`%ProgramData%\OffuttFleet\offutt-fleet.db`) |
| Time-series heartbeats & fleet metrics | Workers Analytics Engine (`titanium_heartbeats`) | SQLite rolled-up summary table + DSM Log Center `6514` | SQLite summary table + Windows Event Log (`TitaniumOS-Enterprise`) |
| Compressed long-term audit archives | Cloudflare R2 (`audit-logs/*.jsonl.gz`) | DSM Btrfs share (`/data/audit-logs/*.jsonl.gz`) + Log Center snapshots | Local NTFS archive + WEF / Sentinel / Splunk / Wazuh / SCOM ingestion |
| Identity provider & CA bridging | Cloudflare Access (`OIDC + PKCE` + Service Auth + Client CA) | Synology SSO Server (`OIDC`) / `LDAPS 636` + Synology PKI CA | AD FS (`OIDC`) / AD DS `LDAPS 636` + **AD CS Enterprise CA** |
