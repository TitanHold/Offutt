# Offutt

> [!WARNING]
> **Status: Alpha — Active Development, Not Ready for Public Use.** `Offutt` is in an early Alpha stage and under active development; APIs, interfaces, and formats may change without notice and it is not yet ready for production or public use. Beta builds are planned for Q1 2027.

**Offutt** is the zero-telemetry, Omaha v3-compatible update server and cryptographic release distribution toolkit for **[TitaniumOS](https://github.com/TitanHold/TitaniumOS)** ([titaniumos.org](https://titaniumos.org)).

## Architecture

- **`crates/offutt-core`**: Deterministic signed catalog model (`SignedCatalogEnvelope` schema v3), multi-profile cryptographic primitives (**ECDSA P-384 + FIPS 204 ML-DSA-87**, post-2027 pure **ML-DSA-87**, and legacy **Ed25519 + ML-DSA-87**) + RSA-4096, streaming SHA-256 & **SHA-512** verification, anti-freeze expiration & monotonic epoch validation, Omaha v3 XML parser/renderer, and local/S3/R2 SigV4 storage abstraction.
- **`crates/offutt-server`**: Pure-Rust Axum/Tokio HTTP server exposing `POST /service/update2` (Omaha v3), `GET /api/v1/channels`, `GET /api/v1/channels/{channel}/latest`, `GET /api/v1/catalog.json`, `GET /payloads/{filename}` (with full HTTP `Range` byte serving and immutable cache headers), `GET /healthz`, and privacy-safe `GET /metrics`. Supports atomic `SIGHUP` catalog reload with profile-enforced verification (`allowed_profiles`).
- **`crates/offutt-ctl`**: Air-gapped release CLI for key generation (`ECDSA P-384`, `ML-DSA-87`, `RSA-4096`, legacy `Ed25519`) across `--profile` modes, catalog initialization, full/delta payload signing, atomic catalog publishing, offline verification, enterprise envelope signing/verification (`titanium-enroll-v1`, `titanium-policy-v1`, `titanium-action-v1`), and `titanium-receipt-v1` verification.

## Quickstart

```bash
cargo test --workspace
cargo build --release --bin offutt-server --bin offutt-ctl
```

*Toolchain note:* This workspace intentionally pins Rust Edition `2021` and MSRV `1.85` (`Cargo.toml`) for conservative server and air-gapped build-host compatibility.

See [docs/PROTOCOL.md](docs/PROTOCOL.md) for the Omaha v3 & catalog trust chain specification, [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) for production deployment instructions, [docs/ENTERPRISE_FLEET_AND_MIRROR.md](docs/ENTERPRISE_FLEET_AND_MIRROR.md) for the planned offline PQC enterprise signing, Synology Web Station / Windows IIS+DFSR mirror, and optional `offutt-fleet` container/Windows Service REST API specification, and [docs/RUST_HARDENING_AND_VERIFICATION.md](docs/RUST_HARDENING_AND_VERIFICATION.md) for the workspace `unsafe_code = "forbid"`, `cargo-deny`/`cargo-vet`, `proptest`, `cargo-nextest`, `cargo-mutants`, Miri, and Kani verification standards.

## License

Apache-2.0 — see [LICENSE](LICENSE).
