# Security Policy — Offutt

## Threat Model & Cryptographic Assumptions

Offutt assumes the **online HTTP serving host and CDN/object store may become compromised** without compromising image integrity, and hardens release signatures against future cryptographically relevant quantum computers (CRQCs):

- **Offline Signing Keys**: Neither `offutt-server` nor any public mirror requires access to `offutt-ed25519.key`, `offutt-mldsa87.key`, or `update-payload-key.pem`.
- **Hybrid Classical + Post-Quantum Signatures (`schema_version = 3`)**:
  - `SignedCatalogEnvelope` and every `PayloadArtifact` carry **mandatory dual signatures**: classical Ed25519 + NIST FIPS 204 **ML-DSA-87** (Category 5, ~256-bit security) verified via pure-Rust `fips204`. Neither classical-only nor PQC-only forgery suffices.
  - Streaming **SHA-512** (256-bit preimage/collision margin against Grover's algorithm) accompanies SHA-256 on every full and delta payload.
  - `update_engine` on TitaniumOS devices verifies `MetadataSignatureRsa` (RSA-4096), the streamed SHA-256 payload digest (`hash_sha256`), and the hybrid Ed25519 + ML-DSA-87 v2 bound signatures (where ML-DSA-87 signs both the SHA-256 and SHA-512 payload digests) against keys embedded inside the dm-verity-protected root filesystem (`/usr/share/update_engine/`).
  - Signed catalog envelopes enforce explicit `expires_at` anti-freeze deadlines and monotonic `epoch` checks.
  - Payload signatures (v2) bind each payload to its app ID, board, channel, target version and delta source version, so the online server cannot re-label an old payload as a newer release.
  - An offline-signed freshness statement (`epoch`, `expires_at`) rides on every Omaha response, including "noupdate", so TitaniumOS devices can reject stale or replayed answers without trusting the online server. A network attacker can still block update checks; that is indistinguishable from being offline.
- **No Client Telemetry**: `offutt-server` does not retain IP addresses, machine IDs, user IDs, or persistent cookies.

## Reporting Vulnerabilities

Please report security issues privately via GitHub Private Vulnerability Reporting on [`TitanHold/Offutt`](https://github.com/TitanHold/Offutt/security/advisories/new) or [`TitanHold/TitaniumOS`](https://github.com/TitanHold/TitaniumOS/security/advisories/new), or by email to **security@titanhold.ca**. Do not open public issues for unpatched vulnerabilities affecting signature verification, path safety, or downgrade prevention.
