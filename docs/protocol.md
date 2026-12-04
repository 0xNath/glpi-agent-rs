# Protocol (v1)

JSON text frames over WebSocket, each with `"type"` and `"v": 1`. Frames with another
`v` are ignored.

## Agent to server

| type | fields |
|---|---|
| `register` | `device_id`, `token`, `version`, `capabilities[]` (sent first) |
| `telemetry` | `device_id`, `sample` (`timestamp`, `load1/5/15`, `mem_total_kb`, `mem_used_percent`, `uptime_secs`, `net_rx_bytes`, `net_tx_bytes`, `alerts{load_high,memory_high,disk_low}`) |
| `alert` | `device_id`, `alerts`, `sample` (after a telemetry that breaches a threshold) |
| `inventory.delta` | `delta` (`event`, `device_id`, `timestamp`, `previous_hash`, `current_hash`, `changes[]` with `category`, `field`, `op`, `old`, `new`) |
| `alert.cert_expiring` | `alert` (`timestamp`, `device_id`, `severity` [`warning` <= 30d, `critical` <= 7d, `expired` <= 0d], `cert_path`, optional `subject_cn`, `not_after_unix`, `days_remaining`, `recommended_runbook`: `"tls_cert_rotation"`) |
| `alert.resource_pressure` | `alert` (`timestamp`, `device_id`, `severity` [`warning`, `critical`], `resource` [`load`, `memory`, `disk`, `inodes`], `value`, `threshold`, `detail`) |
| `probe_audit` | `event` (`timestamp`, `request_id`, `device_id`, `probe`, `outcome`, `duration_ms`, optional `error`) |
| `reply` | `id`, `kind`, `ok`, `result` or `error` |
| `pong` | answer to `ping` |

Telemetry starts after `welcome`, every `telemetry.interval_secs`. When the connection
drops, outbound telemetry, alert, `inventory.delta`, and `probe_audit` frames are queued in
the bounded offline spool (`max_bytes`) and flushed oldest-first (FIFO) after the next
`welcome`.

## Server to agent

| type | fields |
|---|---|
| `welcome` | none |
| `ping` | none |
| `command` | `id`, `kind`, optional `service` (`service_check`, `service_status`), `baseline` (`drift_check`), `limit` and `sort_by` (`top_processes`) |

## Commands (Allowlisted Read-Only Probes)

All incoming commands are checked against the closed allowlist and a per-session token
bucket rate limiter. Every command emits a `probe_audit` event.

| kind | result |
|---|---|
| `inventory_now` | `{inventory, hash}` |
| `telemetry_snapshot` | `{sample}` |
| `drift_check` | `{hash, drifted}` (`drifted` is null without `baseline`) |
| `service_check` | `{service, running}`; errors `invalid_service_name` / `service_not_allowed` |
| `health_summary` | `{health}` (`load1/5/15`, `mem_*`, `disk_free_percent`, `uptime_secs`, `alerts`) |
| `listening_ports` | `{ports[]}` (`protocol`, `local_addr`, `port`, `uid`, `inode`) parsed from `/proc/net/{tcp,tcp6,udp,udp6}` |
| `service_status` | `{service: {name, running, state, pids}}`; validates `^[a-zA-Z0-9._@-]{1,64}$` and allowlist |
| `network_interfaces` | `{interfaces[]}` (`name`, `mac`, `operstate`, `mtu`, `ipv4[]`, `ipv6[]`) |
| `top_processes` | `{processes[]}` (`pid`, `name`, `state`, `rss_kb`, `cpu_ticks`, `cmdline` with secrets redacted) |

Error codes: `unsupported_command`, `rate_limited`, `missing_service`,
`invalid_service_name`, `service_not_allowed`.

## Signed `glpi-cmdb-drift` Snapshot Headers

Exported `AgentRsAdapter` snapshots are signed with HMAC-SHA256 over
`"{timestamp}.{canonical_json}"`:

- `X-Agent-Signature: sha256=<64-char lowercase hex>`
- `X-Agent-Timestamp: <unix epoch seconds>` (anti-replay window, default 300 s)

## Native `ferrum-itsm` CMDB Ingestion (`POST /api/v1/cmdb/ingest`)

When `[ferrum] enabled = true` (or via `--push-ferrum-once`), the agent pushes canonical
`FerrumTelemetryPayload` JSON directly to `ferrum-itsm` (`v0.3.0+`) alongside or instead of
GLPI mode:

- **Headers**:
  - `Content-Type: application/json`
  - `X-Ferrum-Agent-Timestamp: <unix epoch seconds>` (UTC ASCII integer, ±300 s window)
  - `X-Ferrum-Agent-Signature: <64-char lowercase hex>` computed as
    `HMAC-SHA256(secret, "{timestamp}.{raw_http_body}")`
  - `X-Ferrum-Entity-Path: <entity_path>` (optional, sent when configured)
- **Canonical Payload Fields**: `agent_id`, `hostname`, `fqdn`, `serial`, `os_name`,
  `os_version`, `cpu_cores`, `memory_mb`, `ip_addresses`, `listening_ports`,
  `storage_summary`, `container_runtime`, `cert_alerts`, `tags`, `observed_at` (RFC 3339 UTC).
- **Offline Resilience**: In `--daemon` mode, failed pushes (network errors, 401/403, 5xx)
  are persisted in `OfflineSpool` (`<spool.dir>/ferrum/spool.jsonl`) and flushed FIFO upon
  recovery with fresh `X-Ferrum-Agent-Timestamp` / `X-Ferrum-Agent-Signature` headers.
