# Security

- **No arbitrary execution.** The server can send only `inventory_now`,
  `telemetry_snapshot`, `drift_check` and `service_check`. Any other `kind` gets
  `unsupported_command`. The agent spawns no process; probes read `/proc` and `/sys`.
- **`service_check`** only accepts names in `services.allowed` (admin's local config) and
  only tests whether a process of that exact name runs. Others get `service_not_allowed`.
- **Secrets.** The agent token is a `Secret`: `Debug` prints `<redacted>`; it is never
  logged. It is sent in the `register` frame and as a bearer token to GLPI.
- **TLS by default.** `https://` and `wss://` are required; plain `http://`/`ws://` are
  accepted only for `localhost`, `127.0.0.1` and `::1`.
- **Process.** `#![forbid(unsafe_code)]`; see `deploy/examples/glpi-agent-rs.service` for
  a hardened systemd unit (unprivileged, read-only filesystem, no capabilities).
- Report vulnerabilities privately to the maintainer via GitHub security advisories.
