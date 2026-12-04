# glpi-agent-rs

[![CI](https://github.com/0xNath/glpi-agent-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/0xNath/glpi-agent-rs/actions/workflows/ci.yml)
[![GLPI 11 | 12](https://img.shields.io/badge/GLPI-11%20%7C%2012-blue)](https://glpi-project.org)
[![Rust 2024](https://img.shields.io/badge/Rust-2024-orange)](https://www.rust-lang.org)
[![License: GPL-3.0-or-later](https://img.shields.io/badge/License-GPL--3.0--or--later-blue)](LICENSE)

A pure-Rust (`#![forbid(unsafe_code)]`) clone of GLPI-Agent. It sends **native GLPI JSON
inventory**, streams **incremental `inventory.delta` drift events**, exports **HMAC-SHA256
signed `glpi-cmdb-drift` snapshots**, and maintains a **resilient bidirectional WebSocket
link** with offline spooling, live telemetry, and strictly allowlisted read-only diagnostics.

Integrated with GLPI, [glpi-realtime](https://github.com/0xNath/glpi-realtime),
glpi-cmdb-drift, glpi-siem-bridge, glpi-hive, and glpi-wallboard.

## Security Model

**No remote shell, ever.** The server can only invoke a closed, allowlisted set of typed,
read-only probes (`inventory_now`, `telemetry_snapshot`, `drift_check`, `service_check`,
`health_summary`, `listening_ports`, `service_status`, `network_interfaces`,
`top_processes`).

- Zero shell execution: `/proc/net/tcp`, `/proc/net/tcp6`, `/proc/net/fib_trie`,
  `/proc/net/if_inet6`, and `/proc/<pid>/*` are parsed in pure Rust.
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
glpi-agent-rs --config config.toml --check           # validate configuration
glpi-agent-rs --config config.toml --inventory-once  # send one inventory over HTTPS
glpi-agent-rs --config config.toml --daemon          # inventory + WS link + /metrics
```

Configuration: TOML file (see [deploy/config.example.toml](deploy/config.example.toml) and
[deploy/glpi-agent-rs.service](deploy/glpi-agent-rs.service)) overridden by
`GLPI_AGENT_<SECTION>__<KEY>` environment variables, e.g. `GLPI_AGENT_AGENT__TOKEN` or
`GLPI_AGENT_CMDB_DRIFT__SIGNING_SECRET`. TLS (`https://`, `wss://`) is required except for
loopback.

Docs: [architecture](docs/architecture.md), [security](docs/security.md),
[protocol](docs/protocol.md), [integrations](docs/integrations.md),
[roadmap](docs/roadmap.md).

## Development

```sh
cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
```

License: GPL-3.0-or-later.
