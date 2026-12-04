# Protocol (v1)

JSON text frames over WebSocket, each with `"type"` and `"v": 1`. Frames with another
`v` are ignored.

## Agent to server

| type | fields |
|---|---|
| `register` | `device_id`, `token`, `version`, `capabilities[]` (sent first) |
| `telemetry` | `device_id`, `sample` (`timestamp`, `load1/5/15`, `mem_total_kb`, `mem_used_percent`, `uptime_secs`, `net_rx_bytes`, `net_tx_bytes`, `alerts{load_high,memory_high}`) |
| `alert` | `device_id`, `alerts`, `sample` (after a telemetry that breaches a threshold) |
| `reply` | `id`, `kind`, `ok`, `result` or `error` |
| `pong` | answer to `ping` |

Telemetry starts after `welcome`, every `telemetry.interval_secs`.

## Server to agent

| type | fields |
|---|---|
| `welcome` | none |
| `ping` | none |
| `command` | `id`, `kind`, optional `service` (service_check), `baseline` (drift_check) |

## Commands

| kind | result |
|---|---|
| `inventory_now` | `{inventory, hash}` |
| `telemetry_snapshot` | `{sample}` |
| `drift_check` | `{hash, drifted}` (`drifted` is null without `baseline`) |
| `service_check` | `{service, running}`; error `service_not_allowed` if not allowlisted |

Any other kind: `ok: false`, `error: "unsupported_command"`.
