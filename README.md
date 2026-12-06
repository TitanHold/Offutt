# Offutt

**Offutt** is the zero-telemetry, Omaha v3-compatible update server and cryptographic release distribution toolkit for **[TitaniumOS](https://github.com/adpaolucci/TitaniumOS)** ([titaniumos.org](https://titaniumos.org)).

## Architecture

- **`crates/offutt-core`**: Deterministic signed catalog model (`SignedCatalogEnvelope`), Ed25519 + RSA-4096 cryptographic primitives, streaming SHA-256 verification, anti-freeze expiration & monotonic epoch validation, Omaha v3 XML parser/renderer, and local/S3/R2 SigV4 storage abstraction.
- **`crates/offutt-server`**: Pure-Rust Axum/Tokio HTTP server exposing `POST /service/update2` (Omaha v3), `GET /api/v1/channels`, `GET /api/v1/channels/{channel}/latest`, `GET /api/v1/catalog.json`, `GET /payloads/{filename}` (with full HTTP `Range` byte serving and immutable cache headers), `GET /healthz`, and privacy-safe `GET /metrics`. Supports atomic `SIGHUP` catalog reload.
- **`crates/offutt-ctl`**: Air-gapped release CLI for key generation, catalog initialization, full/delta payload signing, atomic catalog publishing, and offline verification.

## Quickstart

```bash
cargo test --workspace
cargo build --release --bin offutt-server --bin offutt-ctl
```

See [docs/PROTOCOL.md](docs/PROTOCOL.md) for the Omaha v3 & catalog trust chain specification and [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) for production deployment instructions.

## License

MIT License — see [LICENSE](LICENSE).