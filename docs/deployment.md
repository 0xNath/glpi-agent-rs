# Production Deployment Guide

This guide covers deploying `glpi-agent-rs` on Linux hosts using the Debian `.deb`
package, the hardened `systemd` service unit, or a rootless Podman/Docker container,
followed by a production checklist for mTLS, SPKI pinning, and the proactive watchdog.

## 1. Debian / Ubuntu `.deb` Installation

### Installing a release package

Download the `.deb` for your architecture (`amd64` or `arm64`) and `SHA256SUMS` from
the GitHub Releases page, verify the checksum, and install:

```sh
sha256sum -c --ignore-missing SHA256SUMS
sudo apt install ./glpi-agent-rs_<version>_amd64.deb
```

The package installs:

| Path | Mode | Purpose |
| --- | --- | --- |
| `/usr/bin/glpi-agent-rs` | `0755` | Stripped release binary |
| `/lib/systemd/system/glpi-agent-rs.service` | `0644` | Hardened `systemd` unit (`DynamicUser=yes`) |
| `/etc/glpi-agent-rs/config.toml` | `0640` | Default configuration (marked in `DEBIAN/conffiles` so upgrades preserve local edits) |

### Building a reproducible `.deb` from source

No external packager (`fpm`, `cargo-deb`) is required—only standard `dpkg-deb`:

```sh
cargo build --release --locked
./deploy/build-deb.sh target/release/glpi-agent-rs amd64 dist
dpkg-deb --info dist/glpi-agent-rs_*_amd64.deb
dpkg-deb --contents dist/glpi-agent-rs_*_amd64.deb
```

Timestamps are normalized via `SOURCE_DATE_EPOCH` (defaulting to the `HEAD` commit
timestamp) and archive ownership is pinned to `root:root` via
`dpkg-deb --build --root-owner-group`.

## 2. Hardened `systemd` Service Setup

The packaged unit (`/lib/systemd/system/glpi-agent-rs.service`, source in
[deploy/glpi-agent-rs.service](../deploy/glpi-agent-rs.service)) runs with:

- `DynamicUser=yes` — ephemeral unprivileged UID/GID, no static system account required
- `StateDirectory=glpi-agent-rs` (`0700`) — persistent offline spool at `/var/lib/glpi-agent-rs`
- `ConfigurationDirectory=glpi-agent-rs` — managed read access to `/etc/glpi-agent-rs`
- `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `PrivateDevices=yes`
- `NoNewPrivileges=yes`, `CapabilityBoundingSet=`, `AmbientCapabilities=`
- `MemoryDenyWriteExecute=yes`, `LockPersonality=yes`, `RestrictNamespaces=yes`
- `RestrictAddressFamilies=AF_INET AF_INET6`, `SystemCallFilter=@system-service`

Configure, validate, and enable the service:

```sh
sudo editor /etc/glpi-agent-rs/config.toml
sudo glpi-agent-rs --config /etc/glpi-agent-rs/config.toml --check
sudo systemctl daemon-reload
sudo systemctl enable --now glpi-agent-rs.service
sudo systemctl status glpi-agent-rs.service
```

### Keeping secrets out of `config.toml`

Prefer injecting `GLPI_AGENT_AGENT__TOKEN` and `GLPI_AGENT_CMDB_DRIFT__SIGNING_SECRET`
via a `systemd` drop-in (`EnvironmentFile=` with `0600` permissions) or
`LoadCredential=` rather than storing raw tokens in `config.toml`:

```sh
sudo systemctl edit glpi-agent-rs.service
```

```ini
[Service]
EnvironmentFile=/etc/glpi-agent-rs/secrets.env
```

Ensure `/etc/glpi-agent-rs/secrets.env` is `root:root` `0600` (read by `systemd` before
dropping privileges to the dynamic user).

## 3. Rootless Podman (or Docker) Deployment

Build the hardened multi-stage image from [Containerfile](../Containerfile):

```sh
podman build -f Containerfile -t glpi-agent-rs:local .
```

The runtime image is `gcr.io/distroless/cc-debian12:nonroot` (`USER 65532:65532`) with no
shell, no package manager, and no OpenSSL C dependency (TLS uses pure-Rust `rustls`).

Run rootless with a read-only root filesystem, dropped capabilities, and a read-only
config mount:

```sh
podman run -d \
  --name glpi-agent-rs \
  --read-only \
  --cap-drop=ALL \
  --security-opt=no-new-privileges:true \
  --user 65532:65532 \
  -v /path/to/config.toml:/etc/glpi-agent-rs/config.toml:ro,Z \
  --tmpfs /var/lib/glpi-agent-rs:rw,noexec,nosuid,size=16m \
  -e GLPI_AGENT_AGENT__TOKEN="your-agent-token" \
  -e GLPI_AGENT_CMDB_DRIFT__SIGNING_SECRET="your-hmac-secret" \
  glpi-agent-rs:local
```

Validate configuration inside the container before starting the daemon:

```sh
podman run --rm \
  --read-only \
  --cap-drop=ALL \
  --security-opt=no-new-privileges:true \
  -v /path/to/config.toml:/etc/glpi-agent-rs/config.toml:ro,Z \
  glpi-agent-rs:local --config /etc/glpi-agent-rs/config.toml --check
```

If exposing the optional Prometheus `/metrics` endpoint, bind it strictly to loopback
(`-p 127.0.0.1:9199:9199`) and configure `[metrics] listen_addr = "127.0.0.1:9199"`.

## 4. Production Checklist (mTLS, SPKI Pinning & Watchdog)

Before rolling `glpi-agent-rs` out across a fleet, verify each item below:

- **Transport security (`[tls]`)**
  - Keep `allow_insecure_dev = false` (default); non-loopback `http://` and `ws://` URLs
    are rejected at startup.
  - Keep `min_tls_1_3 = true` unless an upstream proxy strictly requires TLS 1.2.
  - For internal PKIs, set `ca_cert_path` to your enterprise root/intermediate PEM bundle.
  - For mutual TLS (mTLS), configure both `client_cert_path` and `client_key_path` (the
    startup validator rejects half-configured pairs or mismatched RSA/EC/Ed25519 key
    families). Keep the private key `0600` (or `0640` with tight group ownership).
  - For high-assurance links, add primary + backup SHA-256 SPKI hashes to `spki_pins`
    (`"sha256:<64-hex>"` or `"sha256/<base64>"`) so certificate rotation never causes a
    lockout.
- **Proactive X.509 & threshold watchdog (`[watchdog]` and `[thresholds]`)**
  - Enable `[watchdog] enabled = true` and list local PEM certificates (including the
    agent's own mTLS `client_cert_path` and host service certs) in `cert_paths`.
  - Review `warn_days = 30`, `critical_days = 7`, `interval_secs = 300`, and
    `cooldown_secs = 3600` against your rotation SLA.
  - Tune `[thresholds]` (`load1_max`, `mem_used_percent_max`, `disk_free_percent_min`) per
    host class so `alert.resource_pressure` stays actionable.
- **Least-privilege probes & CMDB drift signing**
  - Keep `[services].allowed` minimal (only the exact service names operators need to
    inspect).
  - Keep `[probes]` rate limiting enabled (`rate_limit_burst`, `rate_limit_per_sec`,
    `top_processes_max`).
  - Set `GLPI_AGENT_CMDB_DRIFT__SIGNING_SECRET` (minimum 32 random bytes) so every
    `glpi-cmdb-drift` snapshot is HMAC-SHA256 signed.
  - Run `glpi-agent-rs --config /etc/glpi-agent-rs/config.toml --check` in configuration
    management (Ansible/Salt/Puppet) before reloading the service.
