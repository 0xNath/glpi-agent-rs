# Changelog

## 0.2.0

- **Incremental inventory diffing (`src/diff.rs`)**: deterministic SHA-256 host snapshot
  fingerprint and field-level diff across hardware, OS, software packages, IPs, listening
  ports, allowlisted services, and resource thresholds; emits compact `inventory.delta`
  WebSocket events immediately when drift occurs.
- **Signed `glpi-cmdb-drift` snapshot export (`src/cmdb_snapshot.rs`)**: canonical
  `AgentRsAdapter`-compatible JSON snapshots signed with pure-Rust RFC 2104 HMAC-SHA256
  (`X-Agent-Signature`) and anti-replay timestamp (`X-Agent-Timestamp`), plus
  `--print-cmdb-snapshot` CLI mode.
- **Extended read-only live probes (`src/probes.rs`)**: added `health_summary`,
  `listening_ports` (pure-Rust `/proc/net/tcp` & `/proc/net/tcp6` parser),
  `service_status` (strict `^[a-zA-Z0-9._@-]{1,64}$` validation + local allowlist),
  `network_interfaces` (MAC, operstate, MTU, IPv4/IPv6), and `top_processes` (bounded
  top-N with automatic CLI secret redaction), guarded by a token-bucket rate limiter and
  structured `probe_audit` events.
- **Resilient reconnect & offline spool (`src/spool.rs`)**: bounded in-memory or
  disk-backed JSONL spool (`max_bytes` cap, oldest-first eviction, FIFO flush on
  reconnect) with full-jitter exponential backoff.
- **Observability & deployment**: added Prometheus text exposition metrics renderer and
  optional loopback `/metrics` endpoint (`src/metrics.rs`), hardened
  `deploy/glpi-agent-rs.service`, and `deploy/config.example.toml`.

## 0.1.0

- First release: pure-Rust Linux collector, GLPI native JSON inventory client (retry with
  backoff), WebSocket protocol v1 (register, telemetry, alert, reply, pong), typed
  read-only commands (`inventory_now`, `telemetry_snapshot`, `drift_check`,
  `service_check` on an allowlist), `figment` configuration, hardened systemd unit.
