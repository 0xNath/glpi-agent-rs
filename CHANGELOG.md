# Changelog

## [0.4.0]

- **Dual-Mode Native `ferrum-itsm` (`v0.3.0+`) CMDB Telemetry Ingestion (`src/ferrum.rs`)**:
  - Added `[ferrum]` configuration section (`enabled`, `ingest_url`, `hmac_secret`,
    `entity_path`, `send_interval_secs`, `tags`), validated by `tls_policy.rs` (rejects
    non-loopback `http://` unless `tls.allow_insecure_dev = true`, redacts `hmac_secret`).
  - Builds canonical `FerrumTelemetryPayload` directly from existing pure-Rust collectors
    (hardware, OS, `/sys/block` + `/proc/mounts` storage summary, `/proc/net/{tcp,udp}`
    listening ports, container runtime detector, PEM cert watchdog alerts, custom tags,
    and RFC 3339 UTC `observed_at`).
  - Signs every `POST /api/v1/cmdb/ingest` request with byte-for-byte compatible
    `X-Ferrum-Agent-Signature` (lowercase hex `HMAC-SHA256(secret, "{timestamp}.{body}")`)
    and `X-Ferrum-Agent-Timestamp` (UTC Unix epoch seconds, ±300 s anti-replay window).
  - Added `--print-ferrum-payload` and `--push-ferrum-once` CLI modes, plus periodic
    background pushing in `--daemon` mode (alongside or instead of GLPI mode) reusing
    `OfflineSpool` with fresh re-signing on FIFO recovery.
  - Added Prometheus counters `glpi_agent_ferrum_sent_total`,
    `glpi_agent_ferrum_errors_total`, and `glpi_agent_ferrum_spooled_total`.
- **End-to-End Ferrum Wire Compatibility Tests (`tests/ferrum_protocol.rs`)**:
  - Verifies canonical 15-field JSON schema, byte-for-byte HMAC-SHA256 signature &
    anti-replay verification, TLS policy enforcement, dual-mode simultaneous GLPI+Ferrum
    configuration, and mock HTTP round-trips (200/202 OK and 401/403/500 spool + FIFO flush).

## [0.3.1]

- **Hardened multi-stage `Containerfile` (`.containerignore`, `Containerfile`)**:
  - Rootless distroless container build for `glpi-agent-rs` with minimal runtime surface.
- **Reproducible Debian package builder (`deploy/build-deb.sh`)**:
  - Builds `amd64` and `arm64` `.deb` packages bundling the binary, hardened systemd unit,
    and example configuration.
- **Deployment documentation (`docs/deployment.md`, `README.md`)**:
  - End-to-end deployment guide covering systemd, `.deb` packages, and container setups.
- **Automated release pipeline (`.github/workflows/release.yml`, `.github/workflows/ci.yml`)**:
  - Tag-triggered release workflow building `x86_64` and `aarch64` tarballs, `.deb`
    packages, and `SHA256SUMS`, and publishing GitHub Releases automatically, with
    SHA-pinned GitHub Actions.

## 0.3.0

- **Rich hardware, storage & container runtime collectors (`src/collectors/storage.rs`,
  `src/collectors/runtime.rs`)**:
  - Pure-Rust Linux `/sys/block` and `/proc/mounts` collector extracting disk devices
    (model, size bytes, rotational/SSD/NVMe/virtual classification) and mount capacity /
    inode pressure indicators with zero external shell commands.
  - Pure-Rust `/proc/net/udp` & `/proc/net/udp6` listening socket parsers integrated into
    `listening_ports`.
  - Read-only container runtime presence detector (Podman/Docker/containerd/CRI-O sockets
    and `/proc/1/cgroup`) automatically enriching `glpi-cmdb-drift` snapshots with
    `container.*` tags.
- **Proactive local certificate & threshold watchdog (`src/watchdog.rs`)**:
  - Pure-Rust PEM/DER X.509 `notAfter` parser (`#![forbid(unsafe_code)]`) and host
    load/memory/disk threshold evaluator with per-alert cooldown deduplication and
    immediate severity escalation.
  - Emits structured `alert.cert_expiring` (`warning` <= 30d, `critical` <= 7d,
    `expired` <= 0d, recommending `tls_cert_rotation`) and `alert.resource_pressure`
    WebSocket events for `glpi-runbooks`, `glpi-warroom`, `glpi-realtime`, and
    `glpi-siem-bridge`.
- **Transport security policy & mTLS validator (`src/tls_policy.rs`)**:
  - Startup validation for `[tls]` (`ca_cert_path`, paired `client_cert_path` /
    `client_key_path` with key-family mismatch detection, SHA-256 SPKI pin allowlist,
    `min_tls_1_3` flag, and strict rejection of non-loopback `ws://` / `http://` unless
    `allow_insecure_dev = true`).
- **Extended Prometheus metrics (`src/metrics.rs`)**:
  - Added `glpi_agent_ws_rtt_ms_bucket` (plus `_sum`/`_count`) WebSocket heartbeat RTT
    histogram, `glpi_agent_watchdog_alerts_total{kind,severity}`,
    `glpi_agent_spool_depth_bytes`, and `glpi_agent_diff_events_total`.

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
