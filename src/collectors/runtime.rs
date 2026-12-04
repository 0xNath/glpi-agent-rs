//! Read-only listening UDP/UDP6 socket parser (`/proc/net/udp`, `/proc/net/udp6`)
//! and container runtime presence detector (Podman / Docker / containerd / CRI-O + cgroup).
//!
//! Zero external shell commands, zero `unsafe` code.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::probes::ListeningPort;

/// Parses Linux `/proc/net/udp` in pure Rust and returns bound/listening UDP sockets (`st == 07`).
pub fn parse_proc_net_udp(text: &str) -> Vec<ListeningPort> {
    let mut ports = Vec::new();
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        // In Linux /proc/net/udp, unbound/listening sockets are in state 07 (TCP_CLOSE).
        if cols[3] != "07" {
            continue;
        }
        let Some((ip_hex, port_hex)) = cols[1].split_once(':') else {
            continue;
        };
        if ip_hex.len() != 8 {
            continue;
        }
        let Ok(ip_raw) = u32::from_str_radix(ip_hex, 16) else {
            continue;
        };
        let Ok(port) = u16::from_str_radix(port_hex, 16) else {
            continue;
        };
        if port == 0 {
            continue;
        }
        let octets = ip_raw.to_le_bytes();
        let addr = Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]);
        let uid = cols[7].parse().unwrap_or(0);
        let inode = cols[9].parse().unwrap_or(0);
        ports.push(ListeningPort {
            protocol: "udp".into(),
            local_addr: addr.to_string(),
            port,
            uid,
            inode,
        });
    }
    ports.sort();
    ports.dedup();
    ports
}

/// Parses Linux `/proc/net/udp6` in pure Rust and returns bound/listening UDP6 sockets (`st == 07`).
pub fn parse_proc_net_udp6(text: &str) -> Vec<ListeningPort> {
    let mut ports = Vec::new();
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        if cols[3] != "07" {
            continue;
        }
        let Some((ip_hex, port_hex)) = cols[1].split_once(':') else {
            continue;
        };
        if ip_hex.len() != 32 {
            continue;
        }
        let mut bytes = [0u8; 16];
        let mut ok = true;
        for (idx, chunk) in ip_hex.as_bytes().as_chunks::<8>().0.iter().enumerate() {
            let Ok(chunk_str) = std::str::from_utf8(chunk) else {
                ok = false;
                break;
            };
            let Ok(word) = u32::from_str_radix(chunk_str, 16) else {
                ok = false;
                break;
            };
            let le = word.to_le_bytes();
            bytes[idx * 4..idx * 4 + 4].copy_from_slice(&le);
        }
        if !ok {
            continue;
        }
        let Ok(port) = u16::from_str_radix(port_hex, 16) else {
            continue;
        };
        if port == 0 {
            continue;
        }
        let addr = Ipv6Addr::from(bytes);
        let uid = cols[7].parse().unwrap_or(0);
        let inode = cols[9].parse().unwrap_or(0);
        ports.push(ListeningPort {
            protocol: "udp6".into(),
            local_addr: addr.to_string(),
            port,
            uid,
            inode,
        });
    }
    ports.sort();
    ports.dedup();
    ports
}

/// Collects listening UDP & UDP6 ports from `/proc/net/udp` and `/proc/net/udp6`.
pub fn collect_listening_udp_ports() -> Vec<ListeningPort> {
    let mut all = parse_proc_net_udp(&fs::read_to_string("/proc/net/udp").unwrap_or_default());
    all.extend(parse_proc_net_udp6(
        &fs::read_to_string("/proc/net/udp6").unwrap_or_default(),
    ));
    all.sort_by(|a, b| {
        a.port
            .cmp(&b.port)
            .then_with(|| a.protocol.cmp(&b.protocol))
            .then_with(|| a.local_addr.cmp(&b.local_addr))
    });
    all
}

/// Detected container runtime socket on the host.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct DetectedRuntime {
    pub name: String,
    pub socket_path: String,
    pub rootless: bool,
}

/// Read-only container runtime & containerization presence report for CMDB tagging.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct RuntimeDetection {
    pub runtimes: Vec<DetectedRuntime>,
    pub in_container: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container_engine: Option<String>,
}

impl RuntimeDetection {
    /// Emits deterministic CMDB tags for `glpi-cmdb-drift` and GLPI inventory enrichment.
    pub fn to_cmdb_tags(&self) -> BTreeMap<String, String> {
        let mut tags = BTreeMap::new();
        let names: BTreeSet<&str> = self.runtimes.iter().map(|r| r.name.as_str()).collect();
        if !names.is_empty() {
            let joined = names.into_iter().collect::<Vec<_>>().join(",");
            tags.insert("container.runtimes".into(), joined);
        }
        tags.insert(
            "container.in_container".into(),
            if self.in_container { "true" } else { "false" }.into(),
        );
        if let Some(engine) = &self.container_engine {
            tags.insert("container.engine".into(), engine.clone());
        }
        tags
    }
}

/// Parses `/proc/1/cgroup` text to identify containerization engine (if any).
pub fn parse_proc_1_cgroup(text: &str) -> Option<String> {
    let lower = text.to_ascii_lowercase();
    if lower.contains("kubepods") {
        Some("kubernetes".into())
    } else if lower.contains("libpod") || lower.contains("podman") {
        Some("podman".into())
    } else if lower.contains("docker") {
        Some("docker".into())
    } else if lower.contains("containerd") {
        Some("containerd".into())
    } else if lower.contains("/lxc/") || lower.contains("lxc.payload") {
        Some("lxc".into())
    } else {
        None
    }
}

/// Detects container runtimes and containerization from explicit paths and `/proc/1/cgroup` content.
pub fn detect_runtime_from_paths(
    socket_candidates: &[(&str, PathBuf, bool)],
    cgroup_text: &str,
    dockerenv_exists: bool,
    containerenv_exists: bool,
) -> RuntimeDetection {
    let mut runtimes = Vec::new();
    let mut seen = BTreeSet::new();
    for (name, path, rootless) in socket_candidates {
        if path.exists() {
            let p = path.to_string_lossy().to_string();
            if seen.insert(((*name).to_string(), p.clone())) {
                runtimes.push(DetectedRuntime {
                    name: (*name).to_string(),
                    socket_path: p,
                    rootless: *rootless,
                });
            }
        }
    }
    runtimes.sort();

    let cgroup_engine = parse_proc_1_cgroup(cgroup_text);
    let (in_container, container_engine) = if let Some(engine) = cgroup_engine {
        (true, Some(engine))
    } else if containerenv_exists {
        (true, Some("podman".into()))
    } else if dockerenv_exists {
        (true, Some("docker".into()))
    } else {
        (false, None)
    };

    RuntimeDetection {
        runtimes,
        in_container,
        container_engine,
    }
}

/// Performs read-only container runtime detection on the live host without spawning commands.
pub fn detect_container_runtime() -> RuntimeDetection {
    let mut candidates: Vec<(&str, PathBuf, bool)> = vec![
        ("docker", PathBuf::from("/var/run/docker.sock"), false),
        ("docker", PathBuf::from("/run/docker.sock"), false),
        ("podman", PathBuf::from("/run/podman/podman.sock"), false),
        (
            "podman",
            PathBuf::from("/var/run/podman/podman.sock"),
            false,
        ),
        (
            "containerd",
            PathBuf::from("/run/containerd/containerd.sock"),
            false,
        ),
        (
            "containerd",
            PathBuf::from("/var/run/containerd/containerd.sock"),
            false,
        ),
        ("cri-o", PathBuf::from("/run/crio/crio.sock"), false),
        ("cri-o", PathBuf::from("/var/run/crio/crio.sock"), false),
    ];

    if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR")
        && !xdg.is_empty()
    {
        candidates.push((
            "podman",
            PathBuf::from(&xdg).join("podman/podman.sock"),
            true,
        ));
        candidates.push(("docker", PathBuf::from(&xdg).join("docker.sock"), true));
    }

    let cgroup_text = fs::read_to_string("/proc/1/cgroup").unwrap_or_default();
    let dockerenv = Path::new("/.dockerenv").exists();
    let containerenv = Path::new("/run/.containerenv").exists();

    detect_runtime_from_paths(&candidates, &cgroup_text, dockerenv, containerenv)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_net_udp_and_udp6() {
        let udp = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
   42: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 20001 2 0 0
   43: 0100007F:0143 00000000:0000 07 00000000:00000000 00:00000000 00000000   102        0 20002 2 0 0
   44: 0100007F:9999 0100007F:0035 01 00000000:00000000 00:00000000 00000000  1000        0 20003 2 0 0
";
        let ports = parse_proc_net_udp(udp);
        assert_eq!(ports.len(), 2);
        assert_eq!(ports[0].protocol, "udp");
        assert_eq!(ports[0].local_addr, "0.0.0.0");
        assert_eq!(ports[0].port, 53);
        assert_eq!(ports[1].local_addr, "127.0.0.1");
        assert_eq!(ports[1].port, 323);
        assert_eq!(ports[1].uid, 102);

        let udp6 = "\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
   10: 00000000000000000000000000000000:007B 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 30001 2 0 0
   11: 00000000000000000000000001000000:14E9 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00:00000000  1000        0 30002 2 0 0
";
        let ports6 = parse_proc_net_udp6(udp6);
        assert_eq!(ports6.len(), 2);
        assert_eq!(ports6[0].protocol, "udp6");
        assert_eq!(ports6[0].local_addr, "::");
        assert_eq!(ports6[0].port, 123);
        assert_eq!(ports6[1].local_addr, "::1");
        assert_eq!(ports6[1].port, 5353);
    }

    #[test]
    fn detects_container_runtimes_and_cgroup_tags() {
        let dir = tempfile::tempdir().unwrap();
        let podman_sock = dir.path().join("podman.sock");
        let containerd_sock = dir.path().join("containerd.sock");
        fs::write(&podman_sock, "").unwrap();
        fs::write(&containerd_sock, "").unwrap();

        let candidates = vec![
            ("podman", podman_sock, true),
            ("docker", dir.path().join("docker.sock"), false),
            ("containerd", containerd_sock, false),
        ];
        let cgroup = "0::/user.slice/libpod-abcdef123456.scope\n";
        let det = detect_runtime_from_paths(&candidates, cgroup, false, false);
        assert_eq!(det.runtimes.len(), 2);
        assert!(det.in_container);
        assert_eq!(det.container_engine.as_deref(), Some("podman"));

        let tags = det.to_cmdb_tags();
        assert_eq!(
            tags.get("container.runtimes").map(String::as_str),
            Some("containerd,podman")
        );
        assert_eq!(
            tags.get("container.in_container").map(String::as_str),
            Some("true")
        );
        assert_eq!(
            tags.get("container.engine").map(String::as_str),
            Some("podman")
        );
    }
}
