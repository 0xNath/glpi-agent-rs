//! Incremental inventory diffing: deterministic SHA-256 fingerprint and field-level
//! `inventory.delta` generation for `glpi-cmdb-drift`, `glpi-realtime`, and `glpi-siem-bridge`.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::collector::{self, AlertFlags, InventoryDocument};
use crate::config::Config;
use crate::probes::{self, ListeningPort, ServiceStatus};

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ChangeCategory {
    Hardware,
    Os,
    Software,
    Network,
    Ports,
    Services,
    Threshold,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ChangeOp {
    Added,
    Removed,
    Changed,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FieldChange {
    pub category: ChangeCategory,
    pub field: String,
    pub op: ChangeOp,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new: Option<Value>,
}

/// Compact `inventory.delta` event emitted when host configuration or thresholds drift.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct InventoryDelta {
    pub event: String,
    pub device_id: String,
    pub timestamp: u64,
    pub previous_hash: String,
    pub current_hash: String,
    pub changes: Vec<FieldChange>,
}

impl InventoryDelta {
    pub fn is_empty(&self) -> bool {
        self.changes.is_empty()
    }
}

/// Complete point-in-time host snapshot used for incremental diffing and CMDB export.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HostSnapshot {
    pub inventory: InventoryDocument,
    pub ips: Vec<String>,
    pub listening_ports: Vec<ListeningPort>,
    pub services: Vec<ServiceStatus>,
    #[serde(default)]
    pub alerts: AlertFlags,
}

impl HostSnapshot {
    /// Collects a full host snapshot using pure-Rust Linux collectors.
    pub fn collect(config: &Config) -> Self {
        let inventory = collector::collect_inventory(&config.agent.device_id);
        let ips = probes::collect_host_ips();
        let listening_ports = probes::collect_listening_ports();
        let mut services: Vec<ServiceStatus> = config
            .services
            .allowed
            .iter()
            .filter(|name| probes::validate_service_name(name))
            .map(|name| probes::collect_service_status(name))
            .collect();
        services.sort_by(|a, b| a.name.cmp(&b.name));
        let health = probes::collect_health_summary(config);
        Self {
            inventory,
            ips,
            listening_ports,
            services,
            alerts: health.alerts,
        }
    }

    /// Deterministic SHA-256 fingerprint over configuration state (excludes volatile PIDs/inodes).
    pub fn fingerprint(&self) -> String {
        let port_keys: BTreeSet<(&str, &str, u16)> = self
            .listening_ports
            .iter()
            .map(|p| (p.protocol.as_str(), p.local_addr.as_str(), p.port))
            .collect();
        let svc_keys: BTreeMap<&str, (&str, bool)> = self
            .services
            .iter()
            .map(|s| (s.name.as_str(), (s.state.as_str(), s.running)))
            .collect();
        let mut ips = self.ips.clone();
        ips.sort();
        ips.dedup();

        let canonical = serde_json::to_vec(&(
            &self.inventory.deviceid,
            &self.inventory.itemtype,
            &self.inventory.content,
            &ips,
            &port_keys,
            &svc_keys,
        ))
        .unwrap_or_default();
        hex::encode(Sha256::digest(canonical))
    }
}

/// Computes a deterministic field-level diff between two `HostSnapshot`s.
pub fn compute_diff(previous: &HostSnapshot, current: &HostSnapshot) -> InventoryDelta {
    let mut changes = Vec::new();
    let prev_c = &previous.inventory.content;
    let curr_c = &current.inventory.content;

    // 1. Hardware
    if prev_c.hardware.name != curr_c.hardware.name {
        changes.push(FieldChange {
            category: ChangeCategory::Hardware,
            field: "hardware.name".into(),
            op: ChangeOp::Changed,
            old: Some(json!(prev_c.hardware.name)),
            new: Some(json!(curr_c.hardware.name)),
        });
    }
    if prev_c.hardware.memory != curr_c.hardware.memory {
        changes.push(FieldChange {
            category: ChangeCategory::Hardware,
            field: "hardware.memory".into(),
            op: ChangeOp::Changed,
            old: Some(json!(prev_c.hardware.memory)),
            new: Some(json!(curr_c.hardware.memory)),
        });
    }
    if prev_c.cpus != curr_c.cpus {
        changes.push(FieldChange {
            category: ChangeCategory::Hardware,
            field: "cpus".into(),
            op: ChangeOp::Changed,
            old: Some(json!(prev_c.cpus)),
            new: Some(json!(curr_c.cpus)),
        });
    }
    if prev_c.drives != curr_c.drives {
        changes.push(FieldChange {
            category: ChangeCategory::Hardware,
            field: "drives".into(),
            op: ChangeOp::Changed,
            old: Some(json!(prev_c.drives)),
            new: Some(json!(curr_c.drives)),
        });
    }

    // 2. Operating System
    if prev_c.operatingsystem.name != curr_c.operatingsystem.name {
        changes.push(FieldChange {
            category: ChangeCategory::Os,
            field: "os.name".into(),
            op: ChangeOp::Changed,
            old: Some(json!(prev_c.operatingsystem.name)),
            new: Some(json!(curr_c.operatingsystem.name)),
        });
    }
    if prev_c.operatingsystem.version != curr_c.operatingsystem.version {
        changes.push(FieldChange {
            category: ChangeCategory::Os,
            field: "os.version".into(),
            op: ChangeOp::Changed,
            old: Some(json!(prev_c.operatingsystem.version)),
            new: Some(json!(curr_c.operatingsystem.version)),
        });
    }
    if prev_c.operatingsystem.kernel_version != curr_c.operatingsystem.kernel_version {
        changes.push(FieldChange {
            category: ChangeCategory::Os,
            field: "os.kernel_version".into(),
            op: ChangeOp::Changed,
            old: Some(json!(prev_c.operatingsystem.kernel_version)),
            new: Some(json!(curr_c.operatingsystem.kernel_version)),
        });
    }

    // 3. Software packages
    let prev_sw: BTreeMap<&str, &str> = prev_c
        .softwares
        .iter()
        .map(|s| (s.name.as_str(), s.version.as_str()))
        .collect();
    let curr_sw: BTreeMap<&str, &str> = curr_c
        .softwares
        .iter()
        .map(|s| (s.name.as_str(), s.version.as_str()))
        .collect();
    for (name, ver) in &curr_sw {
        match prev_sw.get(name) {
            None => changes.push(FieldChange {
                category: ChangeCategory::Software,
                field: format!("package.{name}"),
                op: ChangeOp::Added,
                old: None,
                new: Some(json!(ver)),
            }),
            Some(old_ver) if old_ver != ver => changes.push(FieldChange {
                category: ChangeCategory::Software,
                field: format!("package.{name}"),
                op: ChangeOp::Changed,
                old: Some(json!(old_ver)),
                new: Some(json!(ver)),
            }),
            _ => {}
        }
    }
    for (name, old_ver) in &prev_sw {
        if !curr_sw.contains_key(name) {
            changes.push(FieldChange {
                category: ChangeCategory::Software,
                field: format!("package.{name}"),
                op: ChangeOp::Removed,
                old: Some(json!(old_ver)),
                new: None,
            });
        }
    }

    // 4. IPs and network interfaces
    let prev_ips: BTreeSet<&str> = previous.ips.iter().map(String::as_str).collect();
    let curr_ips: BTreeSet<&str> = current.ips.iter().map(String::as_str).collect();
    for ip in curr_ips.difference(&prev_ips) {
        changes.push(FieldChange {
            category: ChangeCategory::Network,
            field: "ip".into(),
            op: ChangeOp::Added,
            old: None,
            new: Some(json!(ip)),
        });
    }
    for ip in prev_ips.difference(&curr_ips) {
        changes.push(FieldChange {
            category: ChangeCategory::Network,
            field: "ip".into(),
            op: ChangeOp::Removed,
            old: Some(json!(ip)),
            new: None,
        });
    }

    // 5. Listening ports
    let prev_ports: BTreeSet<(&str, &str, u16)> = previous
        .listening_ports
        .iter()
        .map(|p| (p.protocol.as_str(), p.local_addr.as_str(), p.port))
        .collect();
    let curr_ports: BTreeSet<(&str, &str, u16)> = current
        .listening_ports
        .iter()
        .map(|p| (p.protocol.as_str(), p.local_addr.as_str(), p.port))
        .collect();
    for (proto, addr, port) in curr_ports.difference(&prev_ports) {
        changes.push(FieldChange {
            category: ChangeCategory::Ports,
            field: format!("{proto}:{addr}:{port}"),
            op: ChangeOp::Added,
            old: None,
            new: Some(json!({ "protocol": proto, "local_addr": addr, "port": port })),
        });
    }
    for (proto, addr, port) in prev_ports.difference(&curr_ports) {
        changes.push(FieldChange {
            category: ChangeCategory::Ports,
            field: format!("{proto}:{addr}:{port}"),
            op: ChangeOp::Removed,
            old: Some(json!({ "protocol": proto, "local_addr": addr, "port": port })),
            new: None,
        });
    }

    // 6. Services
    let prev_svc: BTreeMap<&str, &ServiceStatus> = previous
        .services
        .iter()
        .map(|s| (s.name.as_str(), s))
        .collect();
    let curr_svc: BTreeMap<&str, &ServiceStatus> = current
        .services
        .iter()
        .map(|s| (s.name.as_str(), s))
        .collect();
    for (name, svc) in &curr_svc {
        match prev_svc.get(name) {
            None => changes.push(FieldChange {
                category: ChangeCategory::Services,
                field: format!("service.{name}"),
                op: ChangeOp::Added,
                old: None,
                new: Some(json!(svc.state)),
            }),
            Some(old_svc) if old_svc.state != svc.state || old_svc.running != svc.running => {
                changes.push(FieldChange {
                    category: ChangeCategory::Services,
                    field: format!("service.{name}"),
                    op: ChangeOp::Changed,
                    old: Some(json!(old_svc.state)),
                    new: Some(json!(svc.state)),
                });
            }
            _ => {}
        }
    }
    for (name, old_svc) in &prev_svc {
        if !curr_svc.contains_key(name) {
            changes.push(FieldChange {
                category: ChangeCategory::Services,
                field: format!("service.{name}"),
                op: ChangeOp::Removed,
                old: Some(json!(old_svc.state)),
                new: None,
            });
        }
    }

    // 7. Resource thresholds (RAM, disk, load)
    if previous.alerts.memory_high != current.alerts.memory_high {
        changes.push(FieldChange {
            category: ChangeCategory::Threshold,
            field: "threshold.memory_high".into(),
            op: ChangeOp::Changed,
            old: Some(json!(previous.alerts.memory_high)),
            new: Some(json!(current.alerts.memory_high)),
        });
    }
    if previous.alerts.disk_low != current.alerts.disk_low {
        changes.push(FieldChange {
            category: ChangeCategory::Threshold,
            field: "threshold.disk_low".into(),
            op: ChangeOp::Changed,
            old: Some(json!(previous.alerts.disk_low)),
            new: Some(json!(current.alerts.disk_low)),
        });
    }
    if previous.alerts.load_high != current.alerts.load_high {
        changes.push(FieldChange {
            category: ChangeCategory::Threshold,
            field: "threshold.load_high".into(),
            op: ChangeOp::Changed,
            old: Some(json!(previous.alerts.load_high)),
            new: Some(json!(current.alerts.load_high)),
        });
    }

    InventoryDelta {
        event: "inventory.delta".into(),
        device_id: current.inventory.deviceid.clone(),
        timestamp: probes::now_unix_secs(),
        previous_hash: previous.fingerprint(),
        current_hash: current.fingerprint(),
        changes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collector::{Content, Hardware, OperatingSystem, Software};

    fn base_snapshot() -> HostSnapshot {
        HostSnapshot {
            inventory: InventoryDocument {
                action: "inventory".into(),
                deviceid: "srv-01".into(),
                itemtype: "Computer".into(),
                content: Content {
                    hardware: Hardware {
                        name: "srv-01".into(),
                        memory: 16384,
                    },
                    operatingsystem: OperatingSystem {
                        name: "Debian".into(),
                        version: "12".into(),
                        kernel_name: "linux".into(),
                        kernel_version: "6.1.0".into(),
                    },
                    cpus: vec![],
                    memories: vec![],
                    networks: vec![],
                    drives: vec![],
                    softwares: vec![Software {
                        name: "openssl".into(),
                        version: "3.0.11".into(),
                    }],
                    versionclient: "glpi-agent-rs_v0.2.0".into(),
                },
            },
            ips: vec!["10.0.0.10".into()],
            listening_ports: vec![ListeningPort {
                protocol: "tcp".into(),
                local_addr: "0.0.0.0".into(),
                port: 22,
                uid: 0,
                inode: 100,
            }],
            services: vec![ServiceStatus {
                name: "sshd".into(),
                running: true,
                state: "active".into(),
                pids: vec![1001],
            }],
            alerts: AlertFlags::default(),
        }
    }

    #[test]
    fn identical_snapshots_produce_empty_delta_and_same_fingerprint() {
        let a = base_snapshot();
        let mut b = a.clone();
        // Volatile PID/inode change must not trigger false drift.
        b.listening_ports[0].inode = 999;
        b.services[0].pids = vec![2002];

        assert_eq!(a.fingerprint(), b.fingerprint());
        let delta = compute_diff(&a, &b);
        assert!(delta.is_empty());
        assert_eq!(delta.event, "inventory.delta");
    }

    #[test]
    fn detects_port_package_ip_service_and_threshold_drift() {
        let a = base_snapshot();
        let mut b = a.clone();
        b.inventory.content.softwares[0].version = "3.0.14".into();
        b.ips.push("10.0.0.11".into());
        b.listening_ports.push(ListeningPort {
            protocol: "tcp".into(),
            local_addr: "0.0.0.0".into(),
            port: 8080,
            uid: 1000,
            inode: 200,
        });
        b.services[0].running = false;
        b.services[0].state = "inactive".into();
        b.alerts.disk_low = true;

        assert_ne!(a.fingerprint(), b.fingerprint());
        let delta = compute_diff(&a, &b);
        assert!(!delta.is_empty());
        assert!(
            delta
                .changes
                .iter()
                .any(|c| c.category == ChangeCategory::Software
                    && c.field == "package.openssl"
                    && c.op == ChangeOp::Changed)
        );
        assert!(
            delta
                .changes
                .iter()
                .any(|c| c.category == ChangeCategory::Network
                    && c.op == ChangeOp::Added
                    && c.new == Some(json!("10.0.0.11")))
        );
        assert!(
            delta
                .changes
                .iter()
                .any(|c| c.category == ChangeCategory::Ports
                    && c.field == "tcp:0.0.0.0:8080"
                    && c.op == ChangeOp::Added)
        );
        assert!(
            delta
                .changes
                .iter()
                .any(|c| c.category == ChangeCategory::Services
                    && c.field == "service.sshd"
                    && c.op == ChangeOp::Changed)
        );
        assert!(
            delta
                .changes
                .iter()
                .any(|c| c.category == ChangeCategory::Threshold
                    && c.field == "threshold.disk_low"
                    && c.new == Some(json!(true)))
        );
    }
}
