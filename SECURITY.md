# Security Policy — Offutt

## Threat Model & Cryptographic Assumptions

Offutt assumes the **online HTTP serving host and CDN/object store may become compromised** without compromising image integrity, and hardens release signatures against future cryptographically relevant quantum computers (CRQCs):

- **Offline Signing Keys**: Neither `offutt-server` nor any public mirror requires access to `offutt-ed25519.key`, `offutt-mldsa87.key`, or `update-payload-key.pem`.
- **Hybrid Classical + Post-Quantum Signatures (`schema_version = 2`)**:
  - `SignedCatalogEnvelope` and every `PayloadArtifact` carry **mandatory dual signatures**: classical Ed25519 + NIST FIPS 204 **ML-DSA-87** (Category 5, ~256-bit security) verified via pure-Rust `fips204`. Neither classical-only nor PQC-only forgery suffices.
  - Streaming **SHA-512** (256-bit preimage/collision margin against Grover's algorithm) accompanies SHA-256 on every full and delta payload.
  - `update_engine` on TitaniumOS devices verifies `MetadataSignatureRsa` (RSA-4096) and hashes over every `CrAU` payload against keys embedded inside the dm-verity-protected root filesystem (`/usr/share/update_engine/`).
  - Signed catalog envelopes enforce explicit `expires_at` anti-freeze deadlines and monotonic `epoch` checks.
- **No Client Telemetry**: `offutt-server` does not retain IP addresses, machine IDs, user IDs, or persistent cookies.

## Reporting Vulnerabilities

Please report security issues privately to Andrew D. Paolucci via GitHub Security Advisories on `adpaolucci/Offutt` or `adpaolucci/TitaniumOS`. Do not open public issues for unpatched vulnerabilities affecting signature verification, path safety, or downgrade prevention.
