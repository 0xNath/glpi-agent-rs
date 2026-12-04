# glpi-agent-rs

[![CI](https://github.com/0xNath/glpi-agent-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/0xNath/glpi-agent-rs/actions/workflows/ci.yml)
[![GLPI 11 | 12](https://img.shields.io/badge/GLPI-11%20%7C%2012-blue)](https://glpi-project.org)
[![Rust 2024](https://img.shields.io/badge/Rust-2024-orange)](https://www.rust-lang.org)
[![License: GPL-3.0-or-later](https://img.shields.io/badge/License-GPL--3.0--or--later-blue)](LICENSE)

A modern Rust clone of GLPI-Agent. It sends **native GLPI JSON inventory** and keeps a
**bidirectional WebSocket link** for live telemetry and on-demand diagnostics, integrated
with GLPI, [glpi-realtime](https://github.com/0xNath/glpi-realtime), glpi-hive,
glpi-cmdb-drift and glpi-wallboard.

**No remote shell, ever.** The server can only ask for four typed, read-only probes:
`inventory_now`, `telemetry_snapshot`, `drift_check`, and `service_check` (restricted to
an allowlist the local admin configures).

## Usage

```sh
cargo build --release
glpi-agent-rs --print-inventory                 # inventory JSON on stdout
glpi-agent-rs --config config.toml --check      # validate configuration
glpi-agent-rs --config config.toml --inventory-once
glpi-agent-rs --config config.toml --daemon     # periodic inventory + WebSocket link
```

Configuration: TOML file (see [deploy/examples/config.toml.example](deploy/examples/config.toml.example))
overridden by `GLPI_AGENT_<SECTION>__<KEY>` environment variables, e.g.
`GLPI_AGENT_AGENT__TOKEN`. TLS (`https://`, `wss://`) is required except for loopback.

Docs: [architecture](docs/architecture.md), [security](docs/security.md),
[protocol](docs/protocol.md), [integrations](docs/integrations.md),
[roadmap](docs/roadmap.md).

## Development

```sh
cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
```

License: GPL-3.0-or-later.
