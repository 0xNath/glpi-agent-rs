# Changelog

## 0.1.0

- First release: pure-Rust Linux collector, GLPI native JSON inventory client (retry with
  backoff), WebSocket protocol v1 (register, telemetry, alert, reply, pong), typed
  read-only commands (`inventory_now`, `telemetry_snapshot`, `drift_check`,
  `service_check` on an allowlist), `figment` configuration, hardened systemd unit.
