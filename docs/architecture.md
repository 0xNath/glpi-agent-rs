# Architecture

```
collector.rs  /proc, /sys, /etc/os-release -> InventoryDocument, TelemetrySample
inventory.rs  POST native JSON inventory to GLPI (retry, exponential backoff)
protocol.rs   wire types (v1) + the closed set of read-only command handlers
ws.rs         WebSocket client: register, telemetry/alert push, commands, reconnect
config.rs     figment: defaults < TOML < GLPI_AGENT_<SECTION>__<KEY> env
main.rs       CLI: --config --check --print-inventory --inventory-once --daemon
```

In daemon mode two tasks run: a periodic inventory POST to GLPI and the WebSocket link
to the real-time server. The link reconnects with exponential backoff (1 s to 60 s, plus
up to 25 % jitter); the backoff resets once the server has sent `welcome`.

`InventoryDocument::drift_hash()` is a SHA-256 over the serialised inventory content.
It contains no timestamps, so it changes only when the machine's configuration does.
