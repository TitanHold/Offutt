# Security Policy — Offutt

## Threat Model & Cryptographic Assumptions

Offutt assumes the **online HTTP serving host and CDN/object store may become compromised** without compromising image integrity:

- **Offline Signing Keys**: Neither `offutt-server` nor any public mirror requires access to `offutt-ed25519.key` or `update-payload-key.pem`.
- **Two-Layer Signatures**:
  - `update_engine` on TitaniumOS devices verifies `MetadataSignatureRsa` (RSA-4096) and SHA-256 hashes over every `CrAU` payload against keys embedded inside the dm-verity-protected root filesystem (`/usr/share/update_engine/`).
  - Signed catalog envelopes (`SignedCatalogEnvelope`) use Ed25519 with explicit `expires_at` anti-freeze deadlines and monotonic `epoch` checks.
- **No Client Telemetry**: `offutt-server` does not retain IP addresses, machine IDs, user IDs, or persistent cookies.

## Reporting Vulnerabilities

Please report security issues privately to Andrew D. Paolucci via GitHub Security Advisories on `adpaolucci/Offutt` or `adpaolucci/TitaniumOS`. Do not open public issues for unpatched vulnerabilities affecting signature verification, path safety, or downgrade prevention.
