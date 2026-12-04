//! Wire protocol (`v: 1`), JSON text frames tagged by `type`.
//!
//! Agent -> server: `register`, `telemetry`, `alert`, `inventory.delta`, `probe_audit`,
//! `reply`, `pong`.
//! Server -> agent: `welcome`, `command`, `ping`.
//!
//! Commands are a closed set of read-only probes; there is no way to run a shell command.

use std::time::Instant;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::collector::{self, AlertFlags, TelemetrySample};
use crate::config::Config;
use crate::diff::InventoryDelta;
use crate::probes::{self, ALLOWED_PROBES, ProbeAuditEvent, ProbeOutcome, TokenBucket};
use crate::watchdog::{CertExpiringAlert, ResourcePressureAlert};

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
    #[serde(rename = "inventory.delta")]
    InventoryDelta {
        v: u8,
        delta: InventoryDelta,
    },
    #[serde(rename = "alert.cert_expiring")]
    AlertCertExpiring {
        v: u8,
        alert: CertExpiringAlert,
    },
    #[serde(rename = "alert.resource_pressure")]
    AlertResourcePressure {
        v: u8,
        alert: ResourcePressureAlert,
    },
    ProbeAudit {
        v: u8,
        event: ProbeAuditEvent,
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
        /// For `service_check` and `service_status`: the allowlisted name.
        #[serde(default)]
        service: Option<String>,
        /// For `drift_check`: the hash to compare with.
        #[serde(default)]
        baseline: Option<String>,
        /// For `top_processes`: maximum number of processes to return.
        #[serde(default)]
        limit: Option<usize>,
        /// For `top_processes`: `"rss"` (default) or `"cpu"`.
        #[serde(default)]
        sort_by: Option<String>,
    },
    Ping {
        v: u8,
    },
}

pub const CAPABILITIES: [&str; 9] = ALLOWED_PROBES;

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

/// Answers a command without rate limiting (convenience wrapper).
pub fn handle_command(
    config: &Config,
    id: &str,
    kind: &str,
    service: Option<&str>,
    baseline: Option<&str>,
) -> Outgoing {
    let (reply, _) =
        handle_command_with_audit(config, id, kind, service, baseline, None, None, None);
    reply
}

/// Answers a command with strict allowlist, optional token-bucket rate limiting,
/// and structured audit event generation.
#[allow(clippy::too_many_arguments)]
pub fn handle_command_with_audit(
    config: &Config,
    id: &str,
    kind: &str,
    service: Option<&str>,
    baseline: Option<&str>,
    limit: Option<usize>,
    sort_by: Option<&str>,
    limiter: Option<&mut TokenBucket>,
) -> (Outgoing, ProbeAuditEvent) {
    let started = Instant::now();

    if let Some(bucket) = limiter
        && !bucket.try_acquire()
    {
        let err = "rate_limited";
        let audit = build_audit(
            config,
            id,
            kind,
            ProbeOutcome::RateLimited,
            started,
            Some(err),
        );
        return (reply_err(id, kind, err), audit);
    }

    let reply = match kind {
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
            Some(name) if !probes::validate_service_name(name) => {
                reply_err(id, kind, "invalid_service_name")
            }
            Some(name) if config.services.allowed.iter().any(|a| a == name) => reply_ok(
                id,
                kind,
                json!({ "service": name, "running": collector::process_running(name) }),
            ),
            Some(_) => reply_err(id, kind, "service_not_allowed"),
            None => reply_err(id, kind, "missing_service"),
        },
        "health_summary" => {
            let summary = probes::collect_health_summary(config);
            reply_ok(id, kind, json!({ "health": summary }))
        }
        "listening_ports" => {
            let ports = probes::collect_listening_ports();
            reply_ok(id, kind, json!({ "ports": ports }))
        }
        "service_status" => match service {
            Some(name) if !probes::validate_service_name(name) => {
                reply_err(id, kind, "invalid_service_name")
            }
            Some(name) if config.services.allowed.iter().any(|a| a == name) => {
                let status = probes::collect_service_status(name);
                reply_ok(id, kind, json!({ "service": status }))
            }
            Some(_) => reply_err(id, kind, "service_not_allowed"),
            None => reply_err(id, kind, "missing_service"),
        },
        "network_interfaces" => {
            let interfaces = probes::collect_network_interfaces();
            reply_ok(id, kind, json!({ "interfaces": interfaces }))
        }
        "top_processes" => {
            let sort_by_cpu = sort_by
                .map(|s| s.eq_ignore_ascii_case("cpu"))
                .unwrap_or(false);
            let processes = probes::collect_top_processes(
                limit.unwrap_or(10),
                sort_by_cpu,
                config.probes.top_processes_max,
            );
            reply_ok(id, kind, json!({ "processes": processes }))
        }
        _ => reply_err(id, kind, "unsupported_command"),
    };

    let (outcome, error_msg) = match &reply {
        Outgoing::Reply { ok: true, .. } => (ProbeOutcome::Allowed, None),
        Outgoing::Reply {
            ok: false, error, ..
        } => (ProbeOutcome::Rejected, error.as_deref()),
        _ => (ProbeOutcome::Rejected, Some("unexpected_reply")),
    };

    let audit = build_audit(config, id, kind, outcome, started, error_msg);
    (reply, audit)
}

fn build_audit(
    config: &Config,
    id: &str,
    kind: &str,
    outcome: ProbeOutcome,
    started: Instant,
    error: Option<&str>,
) -> ProbeAuditEvent {
    let event = ProbeAuditEvent {
        timestamp: probes::now_unix_secs(),
        request_id: id.to_string(),
        device_id: config.agent.device_id.clone(),
        probe: kind.to_string(),
        outcome,
        duration_ms: started.elapsed().as_millis() as u64,
        error: error.map(String::from),
    };
    tracing::info!(
        target: "probe_audit",
        request_id = %event.request_id,
        device_id = %event.device_id,
        probe = %event.probe,
        outcome = ?event.outcome,
        duration_ms = event.duration_ms,
        error = ?event.error,
        "remote probe audited"
    );
    event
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
        let p = Incoming::parse(
            r#"{"type":"command","v":1,"id":"2","kind":"top_processes","limit":5,"sort_by":"cpu"}"#,
        );
        assert!(matches!(
            p,
            Ok(Incoming::Command {
                limit: Some(5),
                sort_by: Some(_),
                ..
            })
        ));
    }

    #[test]
    fn unknown_and_shell_like_commands_refused() {
        let cfg = Config::default();
        for kind in ["exec", "shell", "rm -rf /", "sh -c id", "../probe"] {
            let (r, audit) =
                handle_command_with_audit(&cfg, "1", kind, None, None, None, None, None);
            assert!(matches!(r, Outgoing::Reply { ok: false, .. }));
            assert_eq!(audit.outcome, ProbeOutcome::Rejected);
            assert_eq!(audit.error.as_deref(), Some("unsupported_command"));
        }
    }

    #[test]
    fn rate_limiter_blocks_excess_probes() {
        let cfg = Config::default();
        let mut bucket = TokenBucket::new(1, 0.01);
        let (r1, a1) = handle_command_with_audit(
            &cfg,
            "1",
            "health_summary",
            None,
            None,
            None,
            None,
            Some(&mut bucket),
        );
        assert!(matches!(r1, Outgoing::Reply { ok: true, .. }));
        assert_eq!(a1.outcome, ProbeOutcome::Allowed);

        let (r2, a2) = handle_command_with_audit(
            &cfg,
            "2",
            "health_summary",
            None,
            None,
            None,
            None,
            Some(&mut bucket),
        );
        assert!(matches!(r2, Outgoing::Reply { ok: false, .. }));
        assert_eq!(a2.outcome, ProbeOutcome::RateLimited);
        assert_eq!(a2.error.as_deref(), Some("rate_limited"));
    }

    #[test]
    fn service_status_enforces_regex_and_allowlist() {
        let mut cfg = Config::default();
        cfg.services.allowed = vec!["sshd".into()];

        let (r_bad, _) = handle_command_with_audit(
            &cfg,
            "1",
            "service_status",
            Some("sshd;id"),
            None,
            None,
            None,
            None,
        );
        assert!(matches!(
            r_bad,
            Outgoing::Reply {
                ok: false,
                error: Some(ref e),
                ..
            } if e == "invalid_service_name"
        ));

        let (r_denied, _) = handle_command_with_audit(
            &cfg,
            "2",
            "service_status",
            Some("nginx"),
            None,
            None,
            None,
            None,
        );
        assert!(matches!(
            r_denied,
            Outgoing::Reply {
                ok: false,
                error: Some(ref e),
                ..
            } if e == "service_not_allowed"
        ));

        let (r_ok, audit) = handle_command_with_audit(
            &cfg,
            "3",
            "service_status",
            Some("sshd"),
            None,
            None,
            None,
            None,
        );
        assert!(matches!(r_ok, Outgoing::Reply { ok: true, .. }));
        assert_eq!(audit.outcome, ProbeOutcome::Allowed);
    }

    #[test]
    fn register_advertises_all_allowlisted_capabilities() {
        if let Outgoing::Register { capabilities, .. } = register(&Config::default()) {
            assert_eq!(capabilities.len(), ALLOWED_PROBES.len());
            assert!(capabilities.contains(&"health_summary".to_string()));
            assert!(capabilities.contains(&"listening_ports".to_string()));
            assert!(capabilities.contains(&"service_status".to_string()));
            assert!(capabilities.contains(&"network_interfaces".to_string()));
            assert!(capabilities.contains(&"top_processes".to_string()));
        } else {
            panic!();
        }
    }
}
