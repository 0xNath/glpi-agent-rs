//! Native `ferrum-itsm` (`v0.3.0+`) CMDB telemetry ingestion client (`POST /api/v1/cmdb/ingest`).
//!
//! Wire-compatible byte-for-byte with `ferrum-cmdb::ingest::AgentTelemetryPayload` and
//! `ferrum-cmdb::ingest::verify_agent_signature`:
//! - `X-Ferrum-Agent-Timestamp`: UTC Unix epoch seconds (ASCII integer, ±300 s anti-replay window)
//! - `X-Ferrum-Agent-Signature`: lowercase hex `HMAC-SHA256(secret, "{timestamp}.{raw_http_body}")`

use std::collections::BTreeSet;
use std::fs;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::watch;

use crate::cmdb_snapshot::{constant_time_eq, hmac_sha256};
use crate::collectors::runtime::{RuntimeDetection, detect_container_runtime};
use crate::collectors::storage::{MediaType, StorageSnapshot, collect_storage};
use crate::config::{Config, Secret};
use crate::diff::HostSnapshot;
use crate::inventory::user_agent;
use crate::metrics::AgentMetrics;
use crate::probes;
use crate::spool::{OfflineSpool, SpoolPushOutcome};
use crate::watchdog::{CertExpiringAlert, Watchdog};

pub const HEADER_FERRUM_SIGNATURE: &str = "X-Ferrum-Agent-Signature";
pub const HEADER_FERRUM_TIMESTAMP: &str = "X-Ferrum-Agent-Timestamp";
pub const HEADER_FERRUM_ENTITY_PATH: &str = "X-Ferrum-Entity-Path";
pub const FERRUM_MAX_SKEW_SECS: i64 = 300;

/// Errors returned by Ferrum CMDB signing, verification, or HTTP ingestion.
#[derive(Debug, thiserror::Error)]
pub enum FerrumError {
    #[error("ferrum.ingest_url is not configured")]
    MissingUrl,
    #[error("ferrum.hmac_secret must not be empty")]
    EmptySecret,
    #[error("HTTP client error: {0}")]
    Client(String),
    #[error("serialization failed: {0}")]
    Serialize(String),
    #[error("missing or invalid X-Ferrum-Agent-Timestamp header")]
    InvalidTimestamp,
    #[error("agent timestamp outside allowed replay window ({skew_secs}s > {max_skew_secs}s)")]
    TimestampExpired { skew_secs: i64, max_skew_secs: i64 },
    #[error("missing or invalid X-Ferrum-Agent-Signature header")]
    InvalidSignature,
    #[error("Ferrum ingest rejected request: HTTP {status}")]
    HttpStatus { status: u16, body: String },
    #[error("Ferrum ingest transport error: {0}")]
    Transport(String),
}

/// Canonical wire payload for `POST /api/v1/cmdb/ingest` (`ferrum-itsm` v0.3.0+).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FerrumTelemetryPayload {
    pub agent_id: String,
    pub hostname: String,
    #[serde(default)]
    pub fqdn: Option<String>,
    #[serde(default)]
    pub serial: Option<String>,
    #[serde(default)]
    pub os_name: Option<String>,
    #[serde(default)]
    pub os_version: Option<String>,
    #[serde(default)]
    pub cpu_cores: Option<i64>,
    #[serde(default)]
    pub memory_mb: Option<i64>,
    #[serde(default)]
    pub ip_addresses: Vec<String>,
    #[serde(default)]
    pub listening_ports: Vec<u16>,
    #[serde(default)]
    pub storage_summary: Option<String>,
    #[serde(default)]
    pub container_runtime: Option<String>,
    #[serde(default)]
    pub cert_alerts: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    pub observed_at: String,
}

/// Outcome of a spool-aware Ferrum telemetry push.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FerrumPushOutcome {
    /// Delivered directly (plus `flushed` previously spooled payloads drained FIFO).
    Sent { status: u16, flushed: usize },
    /// Remote server was unavailable or rejected the request; payload queued in `OfflineSpool`.
    Spooled {
        error: String,
        spool_outcome: SpoolPushOutcome,
        queued_items: usize,
    },
}

/// Formats UTC Unix epoch seconds as an RFC 3339 timestamp (`YYYY-MM-DDTHH:MM:SSZ`)
/// using Howard Hinnant's civil-from-days algorithm (pure Rust, zero external crates).
pub fn format_rfc3339_utc(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let secs_of_day = unix_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    // Shift epoch from 1970-01-01 to 0000-03-01.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let day = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let month = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = if month <= 2 { y + 1 } else { y };

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Computes lowercase hex `HMAC-SHA256(secret, "{timestamp}.{body}")`, matching
/// `ferrum-cmdb::ingest::sign_agent_payload` byte-for-byte.
pub fn sign_ferrum_payload(
    secret: &[u8],
    timestamp: i64,
    body: &[u8],
) -> Result<String, FerrumError> {
    if secret.is_empty() {
        return Err(FerrumError::EmptySecret);
    }
    let ts_str = timestamp.to_string();
    let mut input = Vec::with_capacity(ts_str.len() + 1 + body.len());
    input.extend_from_slice(ts_str.as_bytes());
    input.push(b'.');
    input.extend_from_slice(body);
    let mac = hmac_sha256(secret, &input);
    Ok(hex::encode(mac))
}

/// Verifies `X-Ferrum-Agent-Timestamp` and `X-Ferrum-Agent-Signature` (raw hex or `sha256=<hex>`)
/// in constant time within `max_skew_secs` (default 300 s).
pub fn verify_ferrum_signature(
    secret: &[u8],
    timestamp_header: &str,
    signature_header: &str,
    body: &[u8],
    now_unix_secs: i64,
    max_skew_secs: i64,
) -> Result<(), FerrumError> {
    if secret.is_empty() {
        return Err(FerrumError::EmptySecret);
    }
    let ts: i64 = timestamp_header
        .trim()
        .parse()
        .map_err(|_| FerrumError::InvalidTimestamp)?;

    let skew_secs = (now_unix_secs - ts).abs();
    if skew_secs > max_skew_secs {
        return Err(FerrumError::TimestampExpired {
            skew_secs,
            max_skew_secs,
        });
    }

    let provided_hex = signature_header
        .trim()
        .strip_prefix("sha256=")
        .unwrap_or(signature_header.trim());
    let provided = hex::decode(provided_hex).map_err(|_| FerrumError::InvalidSignature)?;

    let expected_hex = sign_ferrum_payload(secret, ts, body)?;
    let expected = hex::decode(&expected_hex).map_err(|_| FerrumError::InvalidSignature)?;

    if constant_time_eq(&provided, &expected) {
        Ok(())
    } else {
        Err(FerrumError::InvalidSignature)
    }
}

fn format_bytes_human(bytes: u64) -> String {
    const TIB: f64 = 1024.0 * 1024.0 * 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    let b = bytes as f64;
    if b >= TIB {
        format!("{:.1} TiB", b / TIB)
    } else if b >= GIB {
        format!("{:.0} GiB", b / GIB)
    } else {
        format!("{:.0} MiB", b / MIB)
    }
}

fn media_label(media: MediaType) -> &'static str {
    match media {
        MediaType::Nvme => "NVMe",
        MediaType::Ssd => "SSD",
        MediaType::Hdd => "HDD",
        MediaType::Virtual => "Virtual",
        MediaType::Unknown => "Disk",
    }
}

/// Builds a concise, human-readable storage summary from `/sys/block` + `/proc/mounts` data.
pub fn format_storage_summary(storage: &StorageSnapshot) -> Option<String> {
    let mut parts = Vec::new();
    if !storage.devices.is_empty() {
        let total_bytes: u64 = storage
            .devices
            .iter()
            .fold(0u64, |acc, d| acc.saturating_add(d.size_bytes));
        let mut media_kinds: BTreeSet<&'static str> = BTreeSet::new();
        for d in &storage.devices {
            media_kinds.insert(media_label(d.media_type));
        }
        let kinds = media_kinds.into_iter().collect::<Vec<_>>().join("/");
        let disk_word = if storage.devices.len() == 1 {
            "disk"
        } else {
            "disks"
        };
        parts.push(format!(
            "{} {} ({} {})",
            storage.devices.len(),
            disk_word,
            format_bytes_human(total_bytes),
            kinds
        ));
    }
    if let Some(root) = storage.mounts.iter().find(|m| m.mountpoint == "/") {
        if root.total_bytes > 0 {
            parts.push(format!(
                "/ {} ({:.0}% used, {})",
                format_bytes_human(root.total_bytes),
                root.used_percent,
                root.filesystem
            ));
        } else {
            parts.push(format!("/ ({})", root.filesystem));
        }
    } else if storage.devices.is_empty() && !storage.mounts.is_empty() {
        parts.push(format!("{} mounts", storage.mounts.len()));
    }

    if parts.is_empty() {
        None
    } else {
        Some(parts.join("; "))
    }
}

/// Builds a concise container runtime string from `RuntimeDetection`.
pub fn format_container_runtime(detection: &RuntimeDetection) -> Option<String> {
    let mut names: BTreeSet<String> = detection.runtimes.iter().map(|r| r.name.clone()).collect();
    if names.is_empty() {
        if let Some(engine) = &detection.container_engine {
            return Some(format!("{engine} (in-container)"));
        }
        return None;
    }
    if detection.in_container
        && let Some(engine) = &detection.container_engine
    {
        names.insert(engine.clone());
    }
    Some(names.into_iter().collect::<Vec<_>>().join(", "))
}

/// Formats local PEM certificate watchdog alerts into concise strings for Ferrum CMDB.
pub fn format_cert_alerts(alerts: &[CertExpiringAlert]) -> Vec<String> {
    alerts
        .iter()
        .map(|a| {
            if let Some(cn) = &a.subject_cn {
                format!(
                    "{}: {} (cn={}, {}d remaining)",
                    a.severity.as_str(),
                    a.cert_path,
                    cn,
                    a.days_remaining
                )
            } else {
                format!(
                    "{}: {} ({}d remaining)",
                    a.severity.as_str(),
                    a.cert_path,
                    a.days_remaining
                )
            }
        })
        .collect()
}

fn collect_fqdn(hostname: &str) -> Option<String> {
    let host = hostname.trim();
    if host.is_empty() {
        return None;
    }
    if host.contains('.') {
        return Some(host.to_string());
    }
    let domain = fs::read_to_string("/proc/sys/kernel/domainname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|d| !d.is_empty() && d != "(none)");
    domain.map(|d| format!("{host}.{d}"))
}

fn collect_dmi_serial() -> Option<String> {
    const CANDIDATES: [&str; 2] = [
        "/sys/class/dmi/id/product_serial",
        "/sys/devices/virtual/dmi/id/product_serial",
    ];
    for path in CANDIDATES {
        if let Ok(raw) = fs::read_to_string(path) {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let lower = trimmed.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "none" | "n/a" | "default string" | "to be filled by o.e.m." | "not specified"
            ) {
                continue;
            }
            return Some(trimmed.to_string());
        }
    }
    None
}

impl FerrumTelemetryPayload {
    /// Deterministic constructor from pre-collected host components (ideal for unit tests).
    #[allow(clippy::too_many_arguments)]
    pub fn from_parts(
        snap: &HostSnapshot,
        storage: &StorageSnapshot,
        runtime: &RuntimeDetection,
        cert_alerts: &[CertExpiringAlert],
        fqdn: Option<String>,
        serial: Option<String>,
        extra_tags: &[String],
        now_unix_secs: u64,
    ) -> Self {
        let hostname = {
            let h = snap.inventory.content.hardware.name.trim();
            if h.is_empty() {
                snap.inventory.deviceid.clone()
            } else {
                h.to_string()
            }
        };

        let os_name = {
            let v = snap.inventory.content.operatingsystem.name.trim();
            (!v.is_empty()).then(|| v.to_string())
        };
        let os_version = {
            let v = snap.inventory.content.operatingsystem.version.trim();
            (!v.is_empty()).then(|| v.to_string())
        };

        let cpu_total: i64 = snap
            .inventory
            .content
            .cpus
            .iter()
            .map(|c| {
                let logical = if c.thread > 0 { c.thread } else { c.core };
                i64::from(logical)
            })
            .sum();
        let cpu_cores = (cpu_total > 0).then_some(cpu_total);

        let memory_mb = (snap.inventory.content.hardware.memory > 0)
            .then_some(i64::try_from(snap.inventory.content.hardware.memory).unwrap_or(i64::MAX));

        let mut ip_addresses: Vec<String> = snap
            .ips
            .iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        ip_addresses.sort();
        ip_addresses.dedup();

        let mut listening_ports: Vec<u16> = snap.listening_ports.iter().map(|p| p.port).collect();
        listening_ports.sort_unstable();
        listening_ports.dedup();

        let mut tags: Vec<String> = extra_tags
            .iter()
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .collect();
        tags.sort();
        tags.dedup();

        Self {
            agent_id: snap.inventory.deviceid.clone(),
            hostname,
            fqdn,
            serial,
            os_name,
            os_version,
            cpu_cores,
            memory_mb,
            ip_addresses,
            listening_ports,
            storage_summary: format_storage_summary(storage),
            container_runtime: format_container_runtime(runtime),
            cert_alerts: format_cert_alerts(cert_alerts),
            tags,
            observed_at: format_rfc3339_utc(now_unix_secs),
        }
    }

    /// Collects a full `FerrumTelemetryPayload` from the live host using pure-Rust collectors.
    pub fn collect(config: &Config) -> Self {
        let now_unix = probes::now_unix_secs();
        let snap = HostSnapshot::collect(config);
        let storage = collect_storage();
        let runtime = detect_container_runtime();
        let mut watchdog =
            Watchdog::new(0, config.watchdog.warn_days, config.watchdog.critical_days);
        let cert_alerts = watchdog.check_certificates(
            &config.agent.device_id,
            &config.watchdog.cert_paths,
            now_unix as i64,
        );
        let fqdn = collect_fqdn(&snap.inventory.content.hardware.name);
        let serial = collect_dmi_serial();

        Self::from_parts(
            &snap,
            &storage,
            &runtime,
            &cert_alerts,
            fqdn,
            serial,
            &config.ferrum.tags,
            now_unix,
        )
    }
}

/// Async HTTP client for native `ferrum-itsm` CMDB telemetry ingestion.
pub struct FerrumClient {
    http: reqwest::Client,
    url: String,
    hmac_secret: Secret,
    entity_path: Option<String>,
}

impl FerrumClient {
    pub fn new(
        url: &str,
        hmac_secret: Secret,
        entity_path: Option<String>,
    ) -> Result<Self, FerrumError> {
        if url.trim().is_empty() {
            return Err(FerrumError::MissingUrl);
        }
        if hmac_secret.is_empty() {
            return Err(FerrumError::EmptySecret);
        }
        let http = reqwest::Client::builder()
            .user_agent(user_agent())
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| FerrumError::Client(e.to_string()))?;
        Ok(Self {
            http,
            url: url.to_string(),
            hmac_secret,
            entity_path,
        })
    }

    pub fn from_config(config: &Config) -> Result<Self, FerrumError> {
        let url = config
            .ferrum
            .ingest_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or(FerrumError::MissingUrl)?;
        Self::new(
            url,
            config.ferrum.hmac_secret.clone(),
            config.ferrum.entity_path.clone(),
        )
    }

    /// Signs `raw_json` with `timestamp` and POSTs it to `ferrum.ingest_url`.
    pub async fn send_raw_json(&self, raw_json: &str, timestamp: i64) -> Result<u16, FerrumError> {
        let signature = sign_ferrum_payload(
            self.hmac_secret.expose().as_bytes(),
            timestamp,
            raw_json.as_bytes(),
        )?;
        let mut req = self
            .http
            .post(&self.url)
            .header("Content-Type", "application/json")
            .header(HEADER_FERRUM_TIMESTAMP, timestamp.to_string())
            .header(HEADER_FERRUM_SIGNATURE, signature)
            .body(raw_json.to_string());
        if let Some(entity) = &self.entity_path {
            req = req.header(HEADER_FERRUM_ENTITY_PATH, entity);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| FerrumError::Transport(e.without_url().to_string()))?;
        let status = resp.status();
        if status.is_success() {
            Ok(status.as_u16())
        } else {
            let body = resp.text().await.unwrap_or_default();
            Err(FerrumError::HttpStatus {
                status: status.as_u16(),
                body,
            })
        }
    }

    /// Serializes `payload`, signs it with current UTC Unix epoch seconds, and POSTs it.
    pub async fn send(&self, payload: &FerrumTelemetryPayload) -> Result<u16, FerrumError> {
        let raw_json =
            serde_json::to_string(payload).map_err(|e| FerrumError::Serialize(e.to_string()))?;
        let now = probes::now_unix_secs() as i64;
        self.send_raw_json(&raw_json, now).await
    }

    /// Drains queued payloads from `spool` FIFO, re-signing each with the current UTC timestamp
    /// so spooled payloads pass the server's ±300 s anti-replay window upon recovery.
    pub async fn flush_spool(&self, spool: &mut OfflineSpool) -> Result<usize, FerrumError> {
        let mut flushed = 0usize;
        while let Some(raw_json) = spool.peek_front() {
            let raw_owned = raw_json.to_string();
            let now = probes::now_unix_secs() as i64;
            self.send_raw_json(&raw_owned, now).await?;
            spool.pop_front();
            flushed += 1;
        }
        Ok(flushed)
    }

    /// Flushes any spooled Ferrum payloads first, then sends `payload`. On any failure
    /// (transport error, 401/403 auth mismatch, 5xx outage), queues `payload` in `OfflineSpool`.
    pub async fn send_with_spool(
        &self,
        payload: &FerrumTelemetryPayload,
        spool: &mut OfflineSpool,
    ) -> FerrumPushOutcome {
        let raw_json = match serde_json::to_string(payload) {
            Ok(s) => s,
            Err(e) => {
                return FerrumPushOutcome::Spooled {
                    error: format!("serialization failed: {e}"),
                    spool_outcome: SpoolPushOutcome::TooLarge,
                    queued_items: spool.len(),
                };
            }
        };

        let flushed = match self.flush_spool(spool).await {
            Ok(n) => n,
            Err(e) => {
                let outcome = spool.push(raw_json);
                return FerrumPushOutcome::Spooled {
                    error: e.to_string(),
                    spool_outcome: outcome,
                    queued_items: spool.len(),
                };
            }
        };

        let now = probes::now_unix_secs() as i64;
        match self.send_raw_json(&raw_json, now).await {
            Ok(status) => FerrumPushOutcome::Sent { status, flushed },
            Err(e) => {
                let outcome = spool.push(raw_json);
                FerrumPushOutcome::Spooled {
                    error: e.to_string(),
                    spool_outcome: outcome,
                    queued_items: spool.len(),
                }
            }
        }
    }
}

/// Runs the periodic background Ferrum CMDB telemetry pusher in daemon mode,
/// reusing `OfflineSpool` when Ferrum is temporarily unreachable.
pub async fn run_ferrum_loop(
    config: Config,
    mut shutdown: watch::Receiver<bool>,
    metrics: Arc<AgentMetrics>,
) {
    let client = match FerrumClient::from_config(&config) {
        Ok(c) => c,
        Err(e) => {
            tracing::error!(error = %e, "ferrum mode disabled due to invalid client config");
            return;
        }
    };

    let spool_dir = config.spool.dir.as_ref().map(|d| d.join("ferrum"));
    let mut spool = OfflineSpool::from_config(spool_dir, config.spool.max_bytes);
    let interval = Duration::from_secs(config.ferrum.send_interval_secs.max(1));
    let mut ticker = tokio::time::interval(interval);

    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
            _ = ticker.tick() => {
                let payload = FerrumTelemetryPayload::collect(&config);
                match client.send_with_spool(&payload, &mut spool).await {
                    FerrumPushOutcome::Sent { status, flushed } => {
                        metrics
                            .ferrum_sent_total
                            .fetch_add(1 + flushed as u64, Ordering::Relaxed);
                        tracing::info!(
                            status,
                            flushed,
                            hostname = %payload.hostname,
                            "ferrum telemetry sent"
                        );
                    }
                    FerrumPushOutcome::Spooled {
                        error,
                        queued_items,
                        ..
                    } => {
                        metrics.ferrum_errors_total.fetch_add(1, Ordering::Relaxed);
                        metrics.ferrum_spooled_total.fetch_add(1, Ordering::Relaxed);
                        tracing::warn!(
                            error = %error,
                            queued_items,
                            "ferrum telemetry failed; queued in offline spool"
                        );
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collectors::runtime::DetectedRuntime;
    use crate::collectors::storage::{BlockDevice, MountUsage};
    use crate::watchdog::CertAlertSeverity;

    #[test]
    fn formats_rfc3339_utc_accurately() {
        assert_eq!(format_rfc3339_utc(0), "1970-01-01T00:00:00Z");
        // Leap day 2024-02-29T12:34:56Z = 1709210096
        assert_eq!(format_rfc3339_utc(1_709_210_096), "2024-02-29T12:34:56Z");
        // 2026-12-04T07:30:00Z = 1796369400
        assert_eq!(format_rfc3339_utc(1_796_369_400), "2026-12-04T07:30:00Z");
    }

    #[test]
    fn signs_and_verifies_byte_for_byte_with_ferrum_cmdb() {
        // Same vector as ferrum-cmdb/src/ingest.rs::tests::verifies_hmac_signature_and_anti_replay_window
        let secret = b"agent-hmac-shared-secret-32bytes";
        let body = br#"{"agent_id":"a1","hostname":"prd-db-01"}"#;
        let now = 1_760_000_000i64;
        let sig = sign_ferrum_payload(secret, now, body).unwrap();
        assert_eq!(sig.len(), 64);
        assert!(
            sig.chars()
                .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
        );

        assert!(
            verify_ferrum_signature(
                secret,
                &now.to_string(),
                &sig,
                body,
                now + 45,
                FERRUM_MAX_SKEW_SECS
            )
            .is_ok()
        );
        // Accepts sha256= prefix too
        assert!(
            verify_ferrum_signature(
                secret,
                &now.to_string(),
                &format!("sha256={sig}"),
                body,
                now,
                FERRUM_MAX_SKEW_SECS
            )
            .is_ok()
        );
        // Expired replay (> 300s)
        let old_ts = now - 301;
        let old_sig = sign_ferrum_payload(secret, old_ts, body).unwrap();
        assert!(matches!(
            verify_ferrum_signature(
                secret,
                &old_ts.to_string(),
                &old_sig,
                body,
                now,
                FERRUM_MAX_SKEW_SECS
            ),
            Err(FerrumError::TimestampExpired { .. })
        ));
        // Tampered body
        assert!(matches!(
            verify_ferrum_signature(
                secret,
                &now.to_string(),
                &sig,
                b"{}",
                now,
                FERRUM_MAX_SKEW_SECS
            ),
            Err(FerrumError::InvalidSignature)
        ));
    }

    #[test]
    fn formats_storage_runtime_and_cert_alerts() {
        let storage = StorageSnapshot {
            devices: vec![
                BlockDevice {
                    name: "nvme0n1".into(),
                    model: Some("Samsung".into()),
                    size_bytes: 512 * 1024 * 1024 * 1024,
                    rotational: false,
                    media_type: MediaType::Nvme,
                    removable: false,
                },
                BlockDevice {
                    name: "sda".into(),
                    model: Some("Intel".into()),
                    size_bytes: 512 * 1024 * 1024 * 1024,
                    rotational: false,
                    media_type: MediaType::Ssd,
                    removable: false,
                },
            ],
            mounts: vec![MountUsage {
                device: "/dev/nvme0n1p1".into(),
                mountpoint: "/".into(),
                filesystem: "ext4".into(),
                total_bytes: 100 * 1024 * 1024 * 1024,
                used_bytes: 42 * 1024 * 1024 * 1024,
                free_bytes: 58 * 1024 * 1024 * 1024,
                used_percent: 42.0,
                free_percent: 58.0,
                inodes_total: 1000,
                inodes_used: 100,
                inodes_free: 900,
                inode_used_percent: 10.0,
                inode_pressure: false,
            }],
        };
        let summary = format_storage_summary(&storage).unwrap();
        assert!(summary.contains("2 disks"));
        assert!(summary.contains("NVMe/SSD"));
        assert!(summary.contains("/ 100 GiB (42% used, ext4)"));

        let runtime = RuntimeDetection {
            runtimes: vec![DetectedRuntime {
                name: "podman".into(),
                socket_path: "/run/podman/podman.sock".into(),
                rootless: false,
            }],
            in_container: false,
            container_engine: None,
        };
        assert_eq!(
            format_container_runtime(&runtime).as_deref(),
            Some("podman")
        );

        let alerts = vec![CertExpiringAlert {
            timestamp: 1_760_000_000,
            device_id: "srv-1".into(),
            severity: CertAlertSeverity::Warning,
            cert_path: "/etc/ssl/app.pem".into(),
            subject_cn: Some("app.example.org".into()),
            not_after_unix: 1_761_000_000,
            days_remaining: 11,
            recommended_runbook: "tls_cert_rotation".into(),
        }];
        let formatted = format_cert_alerts(&alerts);
        assert_eq!(
            formatted,
            vec!["warning: /etc/ssl/app.pem (cn=app.example.org, 11d remaining)"]
        );
    }
}
