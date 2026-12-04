//! Pure-Rust system collector: reads `/proc`, `/sys` and `/etc/os-release` (Linux), with
//! safe fallbacks elsewhere. Parsers take strings so they are unit-testable.

use std::collections::BTreeMap;
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::config::ThresholdsSection;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Hardware {
    pub name: String,
    pub memory: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OperatingSystem {
    pub name: String,
    pub version: String,
    pub kernel_name: String,
    pub kernel_version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Cpu {
    pub name: String,
    pub core: u32,
    pub thread: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Memory {
    pub description: String,
    pub capacity: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Network {
    pub description: String,
    pub mac: String,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Drive {
    pub volumn: String,
    pub mountpoint: String,
    pub filesystem: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct Software {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Content {
    pub hardware: Hardware,
    pub operatingsystem: OperatingSystem,
    pub cpus: Vec<Cpu>,
    pub memories: Vec<Memory>,
    pub networks: Vec<Network>,
    pub drives: Vec<Drive>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub softwares: Vec<Software>,
    pub versionclient: String,
}

/// GLPI native inventory document.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct InventoryDocument {
    pub action: String,
    pub deviceid: String,
    pub itemtype: String,
    pub content: Content,
}

impl InventoryDocument {
    /// Deterministic SHA-256 of the inventory content (device id included): changes when
    /// the machine's configuration changes, not over time.
    pub fn drift_hash(&self) -> String {
        let canonical = serde_json::to_vec(&(&self.deviceid, &self.itemtype, &self.content))
            .unwrap_or_default();
        hex::encode(Sha256::digest(canonical))
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct AlertFlags {
    pub load_high: bool,
    pub memory_high: bool,
    #[serde(default)]
    pub disk_low: bool,
}

impl AlertFlags {
    pub fn any(&self) -> bool {
        self.load_high || self.memory_high || self.disk_low
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TelemetrySample {
    pub timestamp: u64,
    pub load1: f64,
    pub load5: f64,
    pub load15: f64,
    pub mem_total_kb: u64,
    pub mem_used_percent: f64,
    pub uptime_secs: f64,
    pub net_rx_bytes: u64,
    pub net_tx_bytes: u64,
    pub alerts: AlertFlags,
}

fn read(path: &str) -> String {
    fs::read_to_string(path).unwrap_or_default()
}

pub fn parse_meminfo(text: &str) -> BTreeMap<String, u64> {
    text.lines()
        .filter_map(|l| {
            let (k, v) = l.split_once(':')?;
            let n = v.split_whitespace().next()?.parse().ok()?;
            Some((k.trim().to_string(), n))
        })
        .collect()
}

pub fn parse_loadavg(text: &str) -> (f64, f64, f64) {
    let mut it = text.split_whitespace().map(|s| s.parse().unwrap_or(0.0));
    (
        it.next().unwrap_or(0.0),
        it.next().unwrap_or(0.0),
        it.next().unwrap_or(0.0),
    )
}

pub fn parse_uptime(text: &str) -> f64 {
    text.split_whitespace()
        .next()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0.0)
}

pub fn parse_os_release(text: &str) -> (String, String) {
    let mut name = String::from("Linux");
    let mut version = String::new();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once('=') {
            let v = v.trim().trim_matches('"').to_string();
            match k {
                "NAME" => name = v,
                "VERSION_ID" => version = v,
                _ => {}
            }
        }
    }
    (name, version)
}

pub fn parse_cpuinfo(text: &str) -> Vec<Cpu> {
    // Group logical processors by (physical id, model name).
    let mut groups: BTreeMap<(String, String), (u32, u32)> = BTreeMap::new();
    for block in text.split("\n\n") {
        let mut model = String::new();
        let mut phys = String::from("0");
        let mut cores = 1u32;
        let mut is_cpu = false;
        for line in block.lines() {
            if let Some((k, v)) = line.split_once(':') {
                let (k, v) = (k.trim(), v.trim());
                match k {
                    "processor" => is_cpu = true,
                    "model name" => model = v.to_string(),
                    "physical id" => phys = v.to_string(),
                    "cpu cores" => cores = v.parse().unwrap_or(1),
                    _ => {}
                }
            }
        }
        if is_cpu {
            let e = groups.entry((phys, model)).or_insert((cores, 0));
            e.1 += 1;
        }
    }
    groups
        .into_iter()
        .map(|((_, name), (core, thread))| Cpu {
            name: if name.is_empty() {
                "unknown".into()
            } else {
                name
            },
            core,
            thread,
        })
        .collect()
}

/// (rx, tx) byte totals over non-loopback interfaces, from `/proc/net/dev`.
pub fn parse_net_dev(text: &str) -> (u64, u64) {
    let (mut rx, mut tx) = (0u64, 0u64);
    for line in text.lines().skip(2) {
        let Some((iface, rest)) = line.split_once(':') else {
            continue;
        };
        if iface.trim() == "lo" {
            continue;
        }
        let f: Vec<u64> = rest
            .split_whitespace()
            .map(|s| s.parse().unwrap_or(0))
            .collect();
        rx += f.first().copied().unwrap_or(0);
        tx += f.get(8).copied().unwrap_or(0);
    }
    (rx, tx)
}

pub fn parse_mounts(text: &str) -> Vec<Drive> {
    let mut seen = std::collections::BTreeSet::new();
    text.lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            let (dev, mnt, fs) = (f.next()?, f.next()?, f.next()?);
            (dev.starts_with("/dev/") && seen.insert((dev.to_string(), mnt.to_string()))).then(
                || Drive {
                    volumn: dev.to_string(),
                    mountpoint: mnt.to_string(),
                    filesystem: fs.to_string(),
                },
            )
        })
        .collect()
}

fn collect_networks() -> Vec<Network> {
    let mut nets: Vec<Network> = fs::read_dir("/sys/class/net")
        .map(|d| {
            d.filter_map(|e| e.ok())
                .filter_map(|e| {
                    let name = e.file_name().to_string_lossy().to_string();
                    if name == "lo" {
                        return None;
                    }
                    let base = format!("/sys/class/net/{name}");
                    Some(Network {
                        mac: read(&format!("{base}/address")).trim().to_string(),
                        status: read(&format!("{base}/operstate")).trim().to_string(),
                        description: name,
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    nets.sort_by(|a, b| a.description.cmp(&b.description));
    nets
}

/// Parses Debian/Ubuntu `/var/lib/dpkg/status` stanzas into sorted installed packages.
pub fn parse_dpkg_status(text: &str) -> Vec<Software> {
    let mut pkgs = Vec::new();
    for stanza in text.split("\n\n") {
        let mut name = None;
        let mut version = None;
        let mut installed = false;
        for line in stanza.lines() {
            if let Some(v) = line.strip_prefix("Package:") {
                name = Some(v.trim().to_string());
            } else if let Some(v) = line.strip_prefix("Version:") {
                version = Some(v.trim().to_string());
            } else if let Some(v) = line.strip_prefix("Status:") {
                installed = v.contains("install ok installed");
            }
        }
        if installed && let (Some(name), Some(version)) = (name, version) {
            pkgs.push(Software { name, version });
        }
    }
    pkgs.sort();
    pkgs.dedup();
    pkgs
}

fn collect_softwares() -> Vec<Software> {
    let dpkg = read("/var/lib/dpkg/status");
    if !dpkg.is_empty() {
        return parse_dpkg_status(&dpkg);
    }
    Vec::new()
}

/// Collects the inventory of this machine.
pub fn collect_inventory(device_id: &str) -> InventoryDocument {
    let mem = parse_meminfo(&read("/proc/meminfo"));
    let total_kb = mem.get("MemTotal").copied().unwrap_or(0);
    let (os_name, os_version) = parse_os_release(&read("/etc/os-release"));
    let hostname = read("/proc/sys/kernel/hostname").trim().to_string();
    InventoryDocument {
        action: "inventory".into(),
        deviceid: device_id.to_string(),
        itemtype: "Computer".into(),
        content: Content {
            hardware: Hardware {
                name: if hostname.is_empty() {
                    device_id.to_string()
                } else {
                    hostname
                },
                memory: total_kb / 1024,
            },
            operatingsystem: OperatingSystem {
                name: os_name,
                version: os_version,
                kernel_name: std::env::consts::OS.to_string(),
                kernel_version: read("/proc/sys/kernel/osrelease").trim().to_string(),
            },
            cpus: parse_cpuinfo(&read("/proc/cpuinfo")),
            memories: vec![Memory {
                description: "System memory".into(),
                capacity: total_kb / 1024,
            }],
            networks: collect_networks(),
            drives: parse_mounts(&read("/proc/mounts")),
            softwares: collect_softwares(),
            versionclient: format!("glpi-agent-rs_v{}", env!("CARGO_PKG_VERSION")),
        },
    }
}

/// Computes alert flags for given readings.
pub fn evaluate(load1: f64, mem_used_percent: f64, t: &ThresholdsSection) -> AlertFlags {
    evaluate_with_disk(load1, mem_used_percent, None, t)
}

/// Computes alert flags including optional root disk free percentage.
pub fn evaluate_with_disk(
    load1: f64,
    mem_used_percent: f64,
    disk_free_percent: Option<f64>,
    t: &ThresholdsSection,
) -> AlertFlags {
    AlertFlags {
        load_high: load1 > t.load1_max,
        memory_high: mem_used_percent > t.mem_used_percent_max,
        disk_low: disk_free_percent
            .map(|free| free < t.disk_free_percent_min)
            .unwrap_or(false),
    }
}

/// Takes a telemetry sample now.
pub fn collect_telemetry(thresholds: &ThresholdsSection) -> TelemetrySample {
    let mem = parse_meminfo(&read("/proc/meminfo"));
    let total = mem.get("MemTotal").copied().unwrap_or(0);
    let available = mem.get("MemAvailable").copied().unwrap_or(total);
    let used_percent = if total == 0 {
        0.0
    } else {
        (total.saturating_sub(available)) as f64 * 100.0 / total as f64
    };
    let (l1, l5, l15) = parse_loadavg(&read("/proc/loadavg"));
    let (rx, tx) = parse_net_dev(&read("/proc/net/dev"));
    TelemetrySample {
        timestamp: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
        load1: l1,
        load5: l5,
        load15: l15,
        mem_total_kb: total,
        mem_used_percent: (used_percent * 100.0).round() / 100.0,
        uptime_secs: parse_uptime(&read("/proc/uptime")),
        net_rx_bytes: rx,
        net_tx_bytes: tx,
        alerts: evaluate(l1, used_percent, thresholds),
    }
}

/// Read-only check: is a process with this exact name running? (`/proc/<pid>/comm`)
pub fn process_running(name: &str) -> bool {
    fs::read_dir("/proc")
        .map(|d| {
            d.filter_map(|e| e.ok()).any(|e| {
                e.file_name()
                    .to_string_lossy()
                    .chars()
                    .all(|c| c.is_ascii_digit())
                    && fs::read_to_string(e.path().join("comm"))
                        .map(|c| c.trim() == name)
                        .unwrap_or(false)
            })
        })
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parsers() {
        let m = parse_meminfo("MemTotal:  1000 kB\nMemAvailable: 250 kB\n");
        assert_eq!(m["MemTotal"], 1000);
        assert_eq!(parse_loadavg("0.5 1.5 2.5 1/2 3"), (0.5, 1.5, 2.5));
        assert_eq!(parse_uptime("12.5 3.0"), 12.5);
        assert_eq!(
            parse_os_release("NAME=\"Fedora Linux\"\nVERSION_ID=44\n"),
            ("Fedora Linux".into(), "44".into())
        );
        let cpus = parse_cpuinfo(
            "processor : 0\nmodel name : X\nphysical id : 0\ncpu cores : 2\n\nprocessor : 1\nmodel name : X\nphysical id : 0\ncpu cores : 2\n",
        );
        assert_eq!(cpus.len(), 1);
        assert_eq!((cpus[0].core, cpus[0].thread), (2, 2));
        let net = "h1\nh2\n lo: 100 0 0 0 0 0 0 0 100 0\n eth0: 10 0 0 0 0 0 0 0 20 0\n";
        assert_eq!(parse_net_dev(net), (10, 20));
        let d = parse_mounts("/dev/sda1 / ext4 rw 0 0\ntmpfs /tmp tmpfs rw 0 0\n");
        assert_eq!(d.len(), 1);
    }

    #[test]
    fn thresholds() {
        let t = ThresholdsSection {
            load1_max: 1.0,
            mem_used_percent_max: 50.0,
            disk_free_percent_min: 10.0,
        };
        assert_eq!(
            evaluate(2.0, 10.0, &t),
            AlertFlags {
                load_high: true,
                memory_high: false,
                disk_low: false,
            }
        );
        assert!(evaluate_with_disk(0.5, 10.0, Some(5.0), &t).disk_low);
        assert!(!evaluate(0.5, 10.0, &t).any());
    }

    #[test]
    fn inventory_schema_and_hash() {
        let a = collect_inventory("dev1");
        let v = serde_json::to_value(&a).unwrap();
        assert_eq!(v["action"], "inventory");
        assert_eq!(v["itemtype"], "Computer");
        assert_eq!(v["deviceid"], "dev1");
        for k in [
            "hardware",
            "operatingsystem",
            "cpus",
            "memories",
            "networks",
        ] {
            assert!(v["content"].get(k).is_some(), "missing {k}");
        }
        assert_eq!(a.drift_hash(), a.clone().drift_hash());
        assert_eq!(a.drift_hash().len(), 64);
        let mut b = a.clone();
        b.content.hardware.memory += 1;
        assert_ne!(a.drift_hash(), b.drift_hash());
    }
}
