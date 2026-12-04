//! Wire protocol (`v: 1`), JSON text frames tagged by `type`.
//!
//! Agent -> server: `register`, `telemetry`, `alert`, `reply`, `pong`.
//! Server -> agent: `welcome`, `command`, `ping`.
//!
//! Commands are a closed set of read-only probes; there is no way to run a shell command.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::collector::{self, AlertFlags, TelemetrySample};
use crate::config::Config;

pub const PROTOCOL_VERSION: u8 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Outgoing {
    Register {
        v: u8,
        device_id: String,
        token: String,
        version: String,
        capabilities: Vec<String>,
    },
    Telemetry {
        v: u8,
        device_id: String,
        sample: TelemetrySample,
    },
    Alert {
        v: u8,
        device_id: String,
        alerts: AlertFlags,
        sample: TelemetrySample,
    },
    Reply {
        v: u8,
        id: String,
        kind: String,
        ok: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        result: Option<Value>,
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    Pong {
        v: u8,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Incoming {
    Welcome {
        v: u8,
    },
    Command {
        v: u8,
        id: String,
        kind: String,
        /// For `service_check`: the allowlisted name.
        #[serde(default)]
        service: Option<String>,
        /// For `drift_check`: the hash to compare with.
        #[serde(default)]
        baseline: Option<String>,
    },
    Ping {
        v: u8,
    },
}

pub const CAPABILITIES: [&str; 4] = [
    "inventory_now",
    "telemetry_snapshot",
    "drift_check",
    "service_check",
];

impl Incoming {
    /// Parses a text frame; rejects other protocol versions.
    pub fn parse(text: &str) -> Result<Self, String> {
        let value: Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
        if value.get("v").and_then(Value::as_u64) != Some(PROTOCOL_VERSION as u64) {
            return Err("unsupported protocol version".into());
        }
        serde_json::from_value(value).map_err(|e| e.to_string())
    }
}

pub fn register(config: &Config) -> Outgoing {
    Outgoing::Register {
        v: PROTOCOL_VERSION,
        device_id: config.agent.device_id.clone(),
        token: config.agent.token.expose().to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        capabilities: CAPABILITIES.iter().map(|s| s.to_string()).collect(),
    }
}

pub fn reply_ok(id: &str, kind: &str, result: Value) -> Outgoing {
    Outgoing::Reply {
        v: PROTOCOL_VERSION,
        id: id.to_string(),
        kind: kind.to_string(),
        ok: true,
        result: Some(result),
        error: None,
    }
}

pub fn reply_err(id: &str, kind: &str, error: &str) -> Outgoing {
    Outgoing::Reply {
        v: PROTOCOL_VERSION,
        id: id.to_string(),
        kind: kind.to_string(),
        ok: false,
        result: None,
        error: Some(error.to_string()),
    }
}

/// Answers a command. Only the four built-in probes exist; anything else is refused.
pub fn handle_command(
    config: &Config,
    id: &str,
    kind: &str,
    service: Option<&str>,
    baseline: Option<&str>,
) -> Outgoing {
    match kind {
        "inventory_now" => {
            let doc = collector::collect_inventory(&config.agent.device_id);
            reply_ok(
                id,
                kind,
                json!({ "inventory": doc, "hash": doc.drift_hash() }),
            )
        }
        "telemetry_snapshot" => {
            let sample = collector::collect_telemetry(&config.thresholds);
            reply_ok(id, kind, json!({ "sample": sample }))
        }
        "drift_check" => {
            let hash = collector::collect_inventory(&config.agent.device_id).drift_hash();
            let drifted = baseline.map(|b| b != hash);
            reply_ok(id, kind, json!({ "hash": hash, "drifted": drifted }))
        }
        "service_check" => match service {
            Some(name) if config.services.allowed.iter().any(|a| a == name) => reply_ok(
                id,
                kind,
                json!({ "service": name, "running": collector::process_running(name) }),
            ),
            Some(_) => reply_err(id, kind, "service_not_allowed"),
            None => reply_err(id, kind, "missing_service"),
        },
        _ => reply_err(id, kind, "unsupported_command"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_rules() {
        assert!(Incoming::parse(r#"{"type":"welcome","v":1}"#).is_ok());
        assert!(Incoming::parse(r#"{"type":"welcome","v":2}"#).is_err());
        assert!(Incoming::parse(r#"{"type":"nope","v":1}"#).is_err());
        let c = Incoming::parse(r#"{"type":"command","v":1,"id":"1","kind":"drift_check"}"#);
        assert!(matches!(c, Ok(Incoming::Command { .. })));
    }

    #[test]
    fn unknown_and_shell_like_commands_refused() {
        let cfg = Config::default();
        for kind in ["exec", "shell", "rm -rf /"] {
            let r = handle_command(&cfg, "1", kind, None, None);
            assert!(matches!(r, Outgoing::Reply { ok: false, .. }));
        }
    }

    #[test]
    fn register_has_no_unknown_capability() {
        if let Outgoing::Register { capabilities, .. } = register(&Config::default()) {
            assert_eq!(capabilities.len(), 4);
        } else {
            panic!();
        }
    }
}
