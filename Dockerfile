# syntax=docker/dockerfile:1

FROM rust:1.100-bookworm AS builder
WORKDIR /build

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

RUN cargo build --release --locked --bin offutt-server --bin offutt-ctl

FROM debian:bookworm-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates tzdata \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system offutt \
    && useradd --system --gid offutt --home-dir /var/lib/offutt --shell /usr/sbin/nologin offutt \
    && mkdir -p /etc/offutt /var/lib/offutt/payloads \
    && chown -R offutt:offutt /var/lib/offutt

COPY --from=builder /build/target/release/offutt-server /usr/local/bin/offutt-server
COPY --from=builder /build/target/release/offutt-ctl /usr/local/bin/offutt-ctl
COPY config/offutt.example.toml /etc/offutt/offutt.toml

USER offutt
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s \
  CMD ["/bin/bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/8080 && printf 'GET /healthz HTTP/1.1\\r\\nHost: 127.0.0.1\\r\\nConnection: close\\r\\n\\r\\n' >&3 && IFS= read -r status <&3 && [[ \"$status\" =~ ^HTTP/1\\.[01][[:space:]]+200([[:space:]]|$) ]]"]

ENTRYPOINT ["/usr/local/bin/offutt-server", "/etc/offutt/offutt.toml"]
