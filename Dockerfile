# syntax=docker/dockerfile:1

FROM rust:1.100-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d AS builder
WORKDIR /build

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

RUN cargo build --release --locked --bin offutt-server --bin offutt-ctl

FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS runtime
# Keep Debian security-track packages (ca-certificates, tzdata) unpinned on top of
# the digest-pinned bookworm-slim base so rebuilds pick up current CA/tz data.
# hadolint ignore=DL3008
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates tzdata \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 offutt \
    && useradd --system --uid 10001 --gid 10001 --home-dir /var/lib/offutt --shell /usr/sbin/nologin offutt \
    && mkdir -p /etc/offutt /var/lib/offutt/payloads \
    && chown -R 10001:10001 /var/lib/offutt

COPY --from=builder /build/target/release/offutt-server /usr/local/bin/offutt-server
COPY --from=builder /build/target/release/offutt-ctl /usr/local/bin/offutt-ctl
COPY config/offutt.example.toml /etc/offutt/offutt.toml

USER 10001:10001
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s \
  CMD ["/bin/bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/8080 && printf 'GET /healthz HTTP/1.1\\r\\nHost: 127.0.0.1\\r\\nConnection: close\\r\\n\\r\\n' >&3 && IFS= read -r status <&3 && [[ \"$status\" =~ ^HTTP/1\\.[01][[:space:]]+200([[:space:]]|$) ]]"]

ENTRYPOINT ["/usr/local/bin/offutt-server", "/etc/offutt/offutt.toml"]
