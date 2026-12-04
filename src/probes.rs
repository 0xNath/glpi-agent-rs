//! Strictly allowlisted, zero-shell-injection read-only live probes, rate limiter,
//! and structured audit events.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::process::Command;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::collector::{self, AlertFlags};
use crate::config::Config;

/// Closed allowlist of remote probe kinds (v0.1.0 + v0.2.0).
pub const ALLOWED_PROBES: [&str; 9] = [
    "inventory_now",
    "telemetry_snapshot",
    "drift_check",
    "service_check",
    "health_summary",
    "listening_ports",
    "service_status",
    "network_interfaces",
    "top_processes",
];

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct HealthSummary {
    pub timestamp: u64,
    pub load1: f64,
    pub load5: f64,
    pub load15: f64,
    pub mem_total_kb: u64,
    pub mem_available_kb: u64,
    pub mem_used_percent: f64,
    pub disk_free_percent: Option<f64>,
    pub uptime_secs: f64,
    pub alerts: AlertFlags,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct ListeningPort {
    pub protocol: String,
    pub local_addr: String,
    pub port: u16,
    pub uid: u32,
    pub inode: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServiceStatus {
    pub name: String,
    pub running: bool,
    pub state: String,
    pub pids: Vec<u32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NetworkInterface {
    pub name: String,
    pub mac: String,
    pub operstate: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u32>,
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    pub state: String,
    pub rss_kb: u64,
    pub cpu_ticks: u64,
    pub cmdline: String,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ProbeOutcome {
    Allowed,
    Rejected,
    RateLimited,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProbeAuditEvent {
    pub timestamp: u64,
    pub request_id: String,
    pub device_id: String,
    pub probe: String,
    pub outcome: ProbeOutcome,
    pub duration_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Token bucket rate limiter for incoming remote probe commands.
#[derive(Debug, Clone)]
pub struct TokenBucket {
    capacity: f64,
    tokens: f64,
    refill_per_sec: f64,
    last_refill: Instant,
}

impl TokenBucket {
    pub fn new(capacity: u32, refill_per_sec: f64) -> Self {
        let cap = f64::from(capacity.max(1));
        Self {
            capacity: cap,
            tokens: cap,
            refill_per_sec: refill_per_sec.max(0.01),
            last_refill: Instant::now(),
        }
    }

    pub fn try_acquire(&mut self) -> bool {
        self.try_acquire_at(Instant::now())
    }

    pub fn try_acquire_at(&mut self, now: Instant) -> bool {
        let elapsed = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        self.tokens = (self.tokens + elapsed * self.refill_per_sec).min(self.capacity);
        self.last_refill = now;
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Validates a service name against `^[a-zA-Z0-9._@-]{1,64}$`.
pub fn validate_service_name(name: &str) -> bool {
    let len = name.len();
    if len == 0 || len > 64 {
        return false;
    }
    name.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'@' | b'-'))
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Parses POSIX `df -P -k /` output and returns the free disk percentage (0.0..=100.0).
pub fn parse_df_root_free_percent(text: &str) -> Option<f64> {
    let line = text.lines().nth(1)?;
    let cols: Vec<&str> = line.split_whitespace().collect();
    if cols.len() < 4 {
        return None;
    }
    let total: f64 = cols[1].parse().ok()?;
    let avail: f64 = cols[3].parse().ok()?;
    if total <= 0.0 {
        return None;
    }
    let pct = (avail * 100.0 / total).clamp(0.0, 100.0);
    Some((pct * 100.0).round() / 100.0)
}

/// Collects root filesystem free percentage using fixed-arg `df -P -k /` (no shell).
pub fn collect_disk_free_percent() -> Option<f64> {
    let out = Command::new("df").args(["-P", "-k", "/"]).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    parse_df_root_free_percent(&text)
}

/// Collects a read-only `health_summary` probe.
pub fn collect_health_summary(config: &Config) -> HealthSummary {
    let mem_text = fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let mem = collector::parse_meminfo(&mem_text);
    let total = mem.get("MemTotal").copied().unwrap_or(0);
    let available = mem.get("MemAvailable").copied().unwrap_or(total);
    let used_percent = if total == 0 {
        0.0
    } else {
        (total.saturating_sub(available)) as f64 * 100.0 / total as f64
    };
    let used_percent = (used_percent * 100.0).round() / 100.0;
    let (load1, load5, load15) =
        collector::parse_loadavg(&fs::read_to_string("/proc/loadavg").unwrap_or_default());
    let uptime_secs =
        collector::parse_uptime(&fs::read_to_string("/proc/uptime").unwrap_or_default());
    let disk_free_percent = collect_disk_free_percent();
    let alerts =
        collector::evaluate_with_disk(load1, used_percent, disk_free_percent, &config.thresholds);
    HealthSummary {
        timestamp: now_unix_secs(),
        load1,
        load5,
        load15,
        mem_total_kb: total,
        mem_available_kb: available,
        mem_used_percent: used_percent,
        disk_free_percent,
        uptime_secs,
        alerts,
    }
}

/// Parses Linux `/proc/net/tcp` in pure Rust and returns sockets in `LISTEN` (`0A`) state.
pub fn parse_proc_net_tcp(text: &str) -> Vec<ListeningPort> {
    let mut ports = Vec::new();
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        if cols[3] != "0A" {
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
        let octets = ip_raw.to_le_bytes();
        let addr = Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]);
        let uid = cols[7].parse().unwrap_or(0);
        let inode = cols[9].parse().unwrap_or(0);
        ports.push(ListeningPort {
            protocol: "tcp".into(),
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

/// Parses Linux `/proc/net/tcp6` in pure Rust and returns sockets in `LISTEN` (`0A`) state.
pub fn parse_proc_net_tcp6(text: &str) -> Vec<ListeningPort> {
    let mut ports = Vec::new();
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        if cols[3] != "0A" {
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
        let addr = Ipv6Addr::from(bytes);
        let uid = cols[7].parse().unwrap_or(0);
        let inode = cols[9].parse().unwrap_or(0);
        ports.push(ListeningPort {
            protocol: "tcp6".into(),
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

/// Collects listening TCP, TCP6, UDP, and UDP6 ports from `/proc/net/{tcp,tcp6,udp,udp6}`.
pub fn collect_listening_ports() -> Vec<ListeningPort> {
    let mut all = parse_proc_net_tcp(&fs::read_to_string("/proc/net/tcp").unwrap_or_default());
    all.extend(parse_proc_net_tcp6(
        &fs::read_to_string("/proc/net/tcp6").unwrap_or_default(),
    ));
    all.extend(crate::collectors::runtime::collect_listening_udp_ports());
    all.sort_by(|a, b| {
        a.port
            .cmp(&b.port)
            .then_with(|| a.protocol.cmp(&b.protocol))
            .then_with(|| a.local_addr.cmp(&b.local_addr))
    });
    all
}

/// Inspects an allowlisted service name in read-only mode via `/proc`.
pub fn collect_service_status(name: &str) -> ServiceStatus {
    let mut pids = Vec::new();
    if let Ok(entries) = fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let fname = entry.file_name();
            let s = fname.to_string_lossy();
            let Ok(pid) = s.parse::<u32>() else {
                continue;
            };
            let comm = fs::read_to_string(entry.path().join("comm"))
                .map(|c| c.trim().to_string())
                .unwrap_or_default();
            if comm == name {
                pids.push(pid);
            }
        }
    }
    pids.sort_unstable();
    let running = !pids.is_empty();
    ServiceStatus {
        name: name.to_string(),
        running,
        state: if running {
            "active".into()
        } else {
            "inactive".into()
        },
        pids,
    }
}

/// Parses `/proc/net/if_inet6` into `interface -> Vec<ipv6>`.
pub fn parse_proc_net_if_inet6(text: &str) -> BTreeMap<String, Vec<String>> {
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 6 || cols[0].len() != 32 {
            continue;
        }
        let mut bytes = [0u8; 16];
        let mut ok = true;
        for i in 0..16 {
            let Ok(b) = u8::from_str_radix(&cols[0][i * 2..i * 2 + 2], 16) else {
                ok = false;
                break;
            };
            bytes[i] = b;
        }
        if !ok {
            continue;
        }
        let ip = Ipv6Addr::from(bytes).to_string();
        map.entry(cols[5].to_string()).or_default().push(ip);
    }
    for ips in map.values_mut() {
        ips.sort();
        ips.dedup();
    }
    map
}

/// Parses `/proc/net/fib_trie` for local IPv4 addresses (`/32 host LOCAL`).
pub fn parse_proc_net_fib_trie(text: &str) -> Vec<String> {
    let mut ips = BTreeSet::new();
    let mut in_local = false;
    let mut last_ip: Option<String> = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("Local:") {
            in_local = true;
            continue;
        }
        if trimmed.starts_with("Main:") {
            in_local = false;
            continue;
        }
        if !in_local {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("|-- ") {
            if rest.parse::<Ipv4Addr>().is_ok() {
                last_ip = Some(rest.to_string());
            }
        } else if trimmed.contains("/32 host LOCAL")
            && let Some(ip) = last_ip.take()
        {
            ips.insert(ip);
        }
    }
    ips.into_iter().collect()
}

/// Collects network interfaces with MAC, operstate, MTU, and IPv4/IPv6 addresses.
pub fn collect_network_interfaces() -> Vec<NetworkInterface> {
    let v6_map =
        parse_proc_net_if_inet6(&fs::read_to_string("/proc/net/if_inet6").unwrap_or_default());
    let local_v4 =
        parse_proc_net_fib_trie(&fs::read_to_string("/proc/net/fib_trie").unwrap_or_default());
    let mut ifaces = Vec::new();
    if let Ok(entries) = fs::read_dir("/sys/class/net") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            let base = format!("/sys/class/net/{name}");
            let mac = fs::read_to_string(format!("{base}/address"))
                .unwrap_or_default()
                .trim()
                .to_string();
            let operstate = fs::read_to_string(format!("{base}/operstate"))
                .unwrap_or_default()
                .trim()
                .to_string();
            let mtu = fs::read_to_string(format!("{base}/mtu"))
                .ok()
                .and_then(|s| s.trim().parse().ok());
            let ipv4 = if name == "lo" {
                local_v4
                    .iter()
                    .filter(|ip| ip.starts_with("127."))
                    .cloned()
                    .collect()
            } else if operstate == "up" {
                local_v4
                    .iter()
                    .filter(|ip| !ip.starts_with("127."))
                    .cloned()
                    .collect()
            } else {
                Vec::new()
            };
            let ipv6 = v6_map.get(&name).cloned().unwrap_or_default();
            ifaces.push(NetworkInterface {
                name,
                mac,
                operstate,
                mtu,
                ipv4,
                ipv6,
            });
        }
    }
    ifaces.sort_by(|a, b| a.name.cmp(&b.name));
    ifaces
}

/// Collects all non-loopback local IP addresses (IPv4 + IPv6), sorted and deduplicated.
pub fn collect_host_ips() -> Vec<String> {
    let mut ips = BTreeSet::new();
    for ip in parse_proc_net_fib_trie(&fs::read_to_string("/proc/net/fib_trie").unwrap_or_default())
    {
        if !ip.starts_with("127.") {
            ips.insert(ip);
        }
    }
    for (iface, v6s) in
        parse_proc_net_if_inet6(&fs::read_to_string("/proc/net/if_inet6").unwrap_or_default())
    {
        if iface == "lo" {
            continue;
        }
        for ip in v6s {
            if !ip.starts_with("fe80:") && ip != "::1" {
                ips.insert(ip);
            }
        }
    }
    ips.into_iter().collect()
}

fn is_secret_flag(arg: &str) -> bool {
    let lower = arg.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "--password"
            | "--passwd"
            | "--pass"
            | "--token"
            | "--secret"
            | "--api-key"
            | "--apikey"
            | "--auth-token"
            | "--access-token"
            | "--private-key"
            | "--client-secret"
            | "-p"
    )
}

fn is_secret_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    let k = lower.trim_start_matches('-');
    [
        "password",
        "passwd",
        "token",
        "secret",
        "api_key",
        "apikey",
        "api-key",
        "private_key",
        "private-key",
        "credential",
        "auth",
    ]
    .iter()
    .any(|needle| k.contains(needle))
}

fn redact_url_credentials(arg: &str) -> Option<String> {
    let scheme_pos = arg.find("://")?;
    let after_scheme = &arg[scheme_pos + 3..];
    let at_pos = after_scheme.find('@')?;
    let authority_prefix = &after_scheme[..at_pos];
    if authority_prefix.contains('/') {
        return None;
    }
    let colon_pos = authority_prefix.find(':')?;
    let user = &authority_prefix[..colon_pos];
    let rest = &after_scheme[at_pos..];
    Some(format!(
        "{}://{}:<REDACTED>{}",
        &arg[..scheme_pos],
        user,
        rest
    ))
}

/// Redacts passwords, tokens, secrets, API keys, Bearer headers, and URL credentials
/// from a process argument vector before returning it in `top_processes`.
pub fn redact_cmdline(args: &[String]) -> String {
    let mut out = Vec::with_capacity(args.len());
    let mut redact_next = false;
    for arg in args {
        if redact_next {
            out.push("<REDACTED>".to_string());
            redact_next = false;
            continue;
        }
        if is_secret_flag(arg) {
            out.push(arg.clone());
            redact_next = true;
            continue;
        }
        if arg.eq_ignore_ascii_case("bearer") || arg.eq_ignore_ascii_case("basic") {
            out.push(arg.clone());
            redact_next = true;
            continue;
        }
        if let Some((k, _)) = arg.split_once('=')
            && is_secret_key(k)
        {
            out.push(format!("{k}=<REDACTED>"));
            continue;
        }
        if let Some(redacted_url) = redact_url_credentials(arg) {
            out.push(redacted_url);
            continue;
        }
        out.push(arg.clone());
    }
    let joined = out.join(" ");
    if joined.len() > 256 {
        format!("{}...", &joined[..253])
    } else {
        joined
    }
}

/// Parses a `/proc/<pid>/stat` line into `(state, utime + stime)`.
pub fn parse_proc_stat(text: &str) -> Option<(String, u64)> {
    let close_paren = text.rfind(')')?;
    let rest = text.get(close_paren + 2..)?;
    let fields: Vec<&str> = rest.split_whitespace().collect();
    if fields.len() < 13 {
        return None;
    }
    let state = fields[0].to_string();
    let utime: u64 = fields[11].parse().unwrap_or(0);
    let stime: u64 = fields[12].parse().unwrap_or(0);
    Some((state, utime.saturating_add(stime)))
}

/// Parses `VmRSS:` in kB from `/proc/<pid>/status`.
pub fn parse_proc_status_rss_kb(text: &str) -> u64 {
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            return rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse().ok())
                .unwrap_or(0);
        }
    }
    0
}

/// Collects bounded top-N processes by RSS (default) or CPU ticks, redacting CLI secrets.
pub fn collect_top_processes(limit: usize, sort_by_cpu: bool, max_cap: usize) -> Vec<ProcessInfo> {
    let cap = limit.min(max_cap.max(1)).max(1);
    let mut procs = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return procs;
    };
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Ok(pid) = fname.to_string_lossy().parse::<u32>() else {
            continue;
        };
        let path = entry.path();
        let Ok(stat_text) = fs::read_to_string(path.join("stat")) else {
            continue;
        };
        let Some((state, cpu_ticks)) = parse_proc_stat(&stat_text) else {
            continue;
        };
        let name = fs::read_to_string(path.join("comm"))
            .map(|c| c.trim().to_string())
            .unwrap_or_default();
        let rss_kb = fs::read_to_string(path.join("status"))
            .map(|s| parse_proc_status_rss_kb(&s))
            .unwrap_or(0);
        let cmdline_raw = fs::read(path.join("cmdline")).unwrap_or_default();
        let args: Vec<String> = cmdline_raw
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8_lossy(s).to_string())
            .collect();
        let cmdline = if args.is_empty() {
            format!("[{name}]")
        } else {
            redact_cmdline(&args)
        };
        procs.push(ProcessInfo {
            pid,
            name,
            state,
            rss_kb,
            cpu_ticks,
            cmdline,
        });
    }
    if sort_by_cpu {
        procs.sort_by(|a, b| {
            b.cpu_ticks
                .cmp(&a.cpu_ticks)
                .then_with(|| b.rss_kb.cmp(&a.rss_kb))
        });
    } else {
        procs.sort_by(|a, b| {
            b.rss_kb
                .cmp(&a.rss_kb)
                .then_with(|| b.cpu_ticks.cmp(&a.cpu_ticks))
        });
    }
    procs.truncate(cap);
    procs
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn proc_net_tcp_and_tcp6_parsing() {
        let tcp = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 0 100 0 0 10 0
   1: 00000000:01BB 00000000:0000 0A 00000000:00000000 00:00000000 00000000    33        0 67890 1 0 100 0 0 10 0
   2: 0100007F:9999 0100007F:0050 01 00000000:00000000 00:00000000 00000000  1000        0 11111 1 0 100 0 0 10 0
";
        let ports = parse_proc_net_tcp(tcp);
        assert_eq!(ports.len(), 2);
        assert_eq!(ports[0].local_addr, "0.0.0.0");
        assert_eq!(ports[0].port, 443);
        assert_eq!(ports[0].uid, 33);
        assert_eq!(ports[1].local_addr, "127.0.0.1");
        assert_eq!(ports[1].port, 80);
        assert_eq!(ports[1].inode, 12345);

        let tcp6 = "\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000001000000:2382 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 55555 1 0 100 0 0 10 0
   1: 00000000000000000000000000000000:0016 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 99999 1 0 100 0 0 10 0
";
        let ports6 = parse_proc_net_tcp6(tcp6);
        assert_eq!(ports6.len(), 2);
        assert_eq!(ports6[0].local_addr, "::");
        assert_eq!(ports6[0].port, 22);
        assert_eq!(ports6[1].local_addr, "::1");
        assert_eq!(ports6[1].port, 9090);
    }

    #[test]
    fn service_name_validation_rejects_injection() {
        assert!(validate_service_name("sshd"));
        assert!(validate_service_name("postgresql@16-main.service"));
        assert!(validate_service_name("glpi_agent-rs"));
        assert!(!validate_service_name(""));
        assert!(!validate_service_name("sshd; rm -rf /"));
        assert!(!validate_service_name("$(whoami)"));
        assert!(!validate_service_name("../etc/passwd"));
        assert!(!validate_service_name(&"a".repeat(65)));
    }

    #[test]
    fn process_cmdline_redacts_secrets() {
        let args: Vec<String> = vec![
            "my-service",
            "--password",
            "hunter2",
            "--token=eyJhbGciOiJIUzI1NiJ9",
            "SECRET_KEY=supersecret",
            "--api-key",
            "ak_live_12345",
            "https://admin:topsecret@db.internal:5432/app",
            "--host",
            "127.0.0.1",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let redacted = redact_cmdline(&args);
        assert!(!redacted.contains("hunter2"));
        assert!(!redacted.contains("eyJhbGciOiJIUzI1NiJ9"));
        assert!(!redacted.contains("supersecret"));
        assert!(!redacted.contains("ak_live_12345"));
        assert!(!redacted.contains("topsecret"));
        assert!(redacted.contains("--password <REDACTED>"));
        assert!(redacted.contains("--token=<REDACTED>"));
        assert!(redacted.contains("SECRET_KEY=<REDACTED>"));
        assert!(redacted.contains("https://admin:<REDACTED>@db.internal:5432/app"));
        assert!(redacted.contains("--host 127.0.0.1"));
    }

    #[test]
    fn token_bucket_rate_limits_and_refills() {
        let mut tb = TokenBucket::new(2, 1.0);
        let t0 = Instant::now();
        tb.last_refill = t0;
        assert!(tb.try_acquire_at(t0));
        assert!(tb.try_acquire_at(t0));
        assert!(!tb.try_acquire_at(t0));
        assert!(tb.try_acquire_at(t0 + Duration::from_secs(1)));
        assert!(!tb.try_acquire_at(t0 + Duration::from_secs(1)));
    }

    #[test]
    fn df_and_fib_trie_and_if_inet6_parsers() {
        let df = "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 100000 75000 25000 75% /\n";
        assert_eq!(parse_df_root_free_percent(df), Some(25.0));

        let fib = "\
Main:
  +-- 0.0.0.0/0 3 0 5
Local:
  +-- 10.0.0.0/8 2 0 2
     |-- 10.0.0.42
        /32 host LOCAL
     |-- 127.0.0.1
        /32 host LOCAL
";
        assert_eq!(parse_proc_net_fib_trie(fib), vec!["10.0.0.42", "127.0.0.1"]);

        let v6 = "00000000000000000000000000000001 01 80 10 80       lo\n20010db8000000000000000000000001 02 40 00 80     eth0\n";
        let m = parse_proc_net_if_inet6(v6);
        assert_eq!(m["lo"], vec!["::1"]);
        assert_eq!(m["eth0"], vec!["2001:db8::1"]);
    }
}
