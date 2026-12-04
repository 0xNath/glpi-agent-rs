# glpi-agent-rs

[![CI](https://github.com/0xNath/glpi-agent-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/0xNath/glpi-agent-rs/actions/workflows/ci.yml)
[![GLPI 11 | 12](https://img.shields.io/badge/GLPI-11%20%7C%2012-blue)](https://glpi-project.org)
[![Rust 2024](https://img.shields.io/badge/Rust-2024-orange)](https://www.rust-lang.org)
[![License: GPL-3.0-or-later](https://img.shields.io/badge/License-GPL--3.0--or--later-blue)](LICENSE)

A dual-mode, pure-Rust (`#![forbid(unsafe_code)]`) agent supporting **native GLPI JSON
inventory + WebSocket telemetry** AND **native `ferrum-itsm` (`v0.3.0+`) CMDB telemetry
ingestion (`POST /api/v1/cmdb/ingest`)**. It collects **Linux `/sys/block` storage hardware,
`/proc/mounts` capacity/inode pressure, `/proc/net/{tcp,udp}` sockets, and container runtime
metadata**, runs a **proactive X.509 certificate & threshold watchdog**, enforces **startup
TLS/mTLS & SPKI pin policies**, streams **incremental `inventory.delta` drift events**,
exports **HMAC-SHA256 signed `glpi-cmdb-drift` snapshots**, and maintains a **resilient
bidirectional WebSocket link** with offline spooling, live telemetry, Prometheus `/metrics`,
and strictly allowlisted read-only diagnostics.

Integrated with GLPI, [ferrum-itsm](https://github.com/0xNath/ferrum-itsm),
[glpi-realtime](https://github.com/0xNath/glpi-realtime), glpi-cmdb-drift, glpi-runbooks,
glpi-warroom, glpi-siem-bridge, glpi-hive, and glpi-wallboard.

## Security Model

**No remote shell, ever.** The server can only invoke a closed, allowlisted set of typed,
read-only probes (`inventory_now`, `telemetry_snapshot`, `drift_check`, `service_check`,
`health_summary`, `listening_ports`, `service_status`, `network_interfaces`,
`top_processes`).

- Zero shell execution: `/sys/block`, `/proc/mounts`, `/proc/net/{tcp,tcp6,udp,udp6}`,
  `/proc/net/fib_trie`, `/proc/net/if_inet6`, `/proc/1/cgroup`, `/proc/<pid>/*`, and local
  PEM X.509 certificates are parsed in pure Rust.
- Startup transport security policy (`[tls]`) validates CA/mTLS client cert+key pairs,
  SHA-256 SPKI pin allowlists, minimum TLS 1.3 flag, and rejects non-loopback `ws://` or
  `http://` unless `tls.allow_insecure_dev = true`.
- `service_check` and `service_status` validate names against `^[a-zA-Z0-9._@-]{1,64}$`
  and enforce the local `[services].allowed` allowlist.
- `top_processes` automatically redacts sensitive CLI flags (`--password`, `--token`,
  `--secret`, `--api-key`, `SECRET=`, `Bearer`, URL credentials).
- Incoming probes are rate-limited by a token bucket and emit a structured `probe_audit`
  event on every execution or rejection.

## Usage

```sh
cargo build --release
glpi-agent-rs --print-inventory                      # GLPI native inventory JSON
glpi-agent-rs --config config.toml --print-cmdb-snapshot  # signed glpi-cmdb-drift snapshot
glpi-agent-rs --config config.toml --print-ferrum-payload # native Ferrum ITSM CMDB JSON
glpi-agent-rs --config config.toml --check           # validate configuration
glpi-agent-rs --config config.toml --inventory-once  # send one inventory to GLPI over HTTPS
glpi-agent-rs --config config.toml --push-ferrum-once     # push one signed payload to Ferrum
glpi-agent-rs --config config.toml --daemon          # GLPI + WS + Ferrum CMDB + /metrics
```

Configuration: TOML file (see [deploy/config.example.toml](deploy/config.example.toml) and
[deploy/glpi-agent-rs.service](deploy/glpi-agent-rs.service)) overridden by
`GLPI_AGENT_<SECTION>__<KEY>` environment variables, e.g. `GLPI_AGENT_AGENT__TOKEN`,
`GLPI_AGENT_CMDB_DRIFT__SIGNING_SECRET`, or `GLPI_AGENT_FERRUM__HMAC_SECRET`. TLS
(`https://`, `wss://`) is required except for loopback.

## Packaging & Deployment

- **Debian / Ubuntu (`.deb`)**: download `glpi-agent-rs_<version>_<arch>.deb` from
  [GitHub Releases](https://github.com/0xNath/glpi-agent-rs/releases) (verified against
  `SHA256SUMS`), or build reproducibly from source with `./deploy/build-deb.sh`. Installs
  `/usr/bin/glpi-agent-rs`, hardened `/lib/systemd/system/glpi-agent-rs.service`, and
  `/etc/glpi-agent-rs/config.toml` (`0640`, preserved across upgrades via
  `DEBIAN/conffiles`).
- **Podman / Docker container**: multi-stage distroless [Containerfile](Containerfile)
  running as non-root (`65532:65532`), read-only filesystem friendly, zero shell bloat.
- **Full guide**: see [docs/deployment.md](docs/deployment.md) for `.deb` installation,
  hardened `systemd` setup, rootless Podman commands, and the mTLS/watchdog production
  checklist.

Docs: [deployment](docs/deployment.md), [architecture](docs/architecture.md),
[security](docs/security.md), [protocol](docs/protocol.md),
[integrations](docs/integrations.md), [roadmap](docs/roadmap.md).

## Development

```sh
cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
```

License: GPL-3.0-or-later.
