# Multi-stage hardened container image for glpi-agent-rs (Podman & Docker compatible).
# Builder uses a pinned Rust release matching Cargo.toml (edition 2024).
# Runtime uses distroless non-root (UID/GID 65532) with zero shell bloat.

FROM docker.io/library/rust:1.99.1-slim-bookworm AS builder

WORKDIR /src

# Cache dependency compilation separately from source changes.
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src && printf 'fn main() {}\n' > src/main.rs \
    && cargo build --release --locked \
    && rm -rf src

COPY src ./src
RUN touch src/main.rs src/lib.rs \
    && cargo build --release --locked \
    && strip target/release/glpi-agent-rs

FROM gcr.io/distroless/cc-debian12:nonroot

LABEL org.opencontainers.image.title="glpi-agent-rs" \
      org.opencontainers.image.description="Pure-Rust GLPI agent with real-time WebSocket telemetry and on-demand read-only diagnostics" \
      org.opencontainers.image.source="https://github.com/0xNath/glpi-agent-rs" \
      org.opencontainers.image.licenses="GPL-3.0-or-later"

COPY --from=builder --chmod=0555 /src/target/release/glpi-agent-rs /usr/local/bin/glpi-agent-rs

USER 65532:65532

# Read-only root filesystem friendly: mount /etc/glpi-agent-rs/config.toml:ro
# (or configure exclusively via GLPI_AGENT_* environment variables) and mount
# an optional tmpfs/volume at /var/lib/glpi-agent-rs when offline spooling is enabled.
ENTRYPOINT ["/usr/local/bin/glpi-agent-rs"]
CMD ["--config", "/etc/glpi-agent-rs/config.toml", "--daemon"]
