# Integrations

- **GLPI 11 / 12**: `--inventory-once` and daemon mode POST the native JSON inventory
  (`action: "inventory"`, `itemtype: "Computer"`) to `glpi.inventory_url`
  (`/front/inventory.php`), with `User-Agent: glpi-agent-rs/<version>`.
- **glpi-realtime**: the WebSocket endpoint at `realtime.ws_url` receives telemetry and
  alerts, and may issue the typed commands from [protocol.md](protocol.md).
- **glpi-hive**: can fan commands out to agents and collect replies.
- **glpi-cmdb-drift**: compare `drift_check` hashes (or send them as `baseline`) to find
  configuration drift of a CI.
- **glpi-wallboard**: display `telemetry` samples and `alert` frames live.

The server side of the `register`/`command` exchange for these projects is to be defined
in each project; this repository fixes only the agent side of protocol v1.
