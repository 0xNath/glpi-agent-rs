//! Configuration: TOML file plus `GLPI_AGENT_<SECTION>__<KEY>` environment variables.

use std::collections::BTreeMap;
use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use figment::Figment;
use figment::providers::{Env, Format, Serialized, Toml};
use serde::{Deserialize, Serialize};

use crate::tls_policy::{self, TlsSection};
use crate::watchdog::{DEFAULT_COOLDOWN_SECS, DEFAULT_CRITICAL_DAYS, DEFAULT_WARN_DAYS};

/// A secret that never appears in `Debug` or logs.
#[derive(Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(transparent)]
pub struct Secret(String);

impl Secret {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }
    pub fn expose(&self) -> &str {
        &self.0
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct GlpiSection {
    /// GLPI native inventory endpoint, e.g. `https://glpi.example.org/front/inventory.php`.
    pub inventory_url: Option<String>,
    /// Seconds between two inventories in daemon mode.
    pub inventory_interval_secs: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct RealtimeSection {
    /// WebSocket endpoint of the server, e.g. `wss://rt.example.org/agent`.
    pub ws_url: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct AgentSection {
    pub token: Secret,
    pub device_id: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TelemetrySection {
    pub interval_secs: u64,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ThresholdsSection {
    /// Alert when the 1-minute load average exceeds this value.
    pub load1_max: f64,
    /// Alert when used memory exceeds this percentage.
    pub mem_used_percent_max: f64,
    /// Alert when root disk free space drops below this percentage.
    #[serde(default = "default_disk_free_percent_min")]
    pub disk_free_percent_min: f64,
}

fn default_disk_free_percent_min() -> f64 {
    10.0
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct ServicesSection {
    /// Process/service names that `service_check` and `service_status` may inspect.
    pub allowed: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ProbesSection {
    /// Maximum burst of remote probes accepted before rate-limiting.
    pub rate_limit_burst: u32,
    /// Sustained probe refill rate (tokens per second).
    pub rate_limit_per_sec: f64,
    /// Hard cap on `top_processes` result count.
    pub top_processes_max: usize,
}

impl Default for ProbesSection {
    fn default() -> Self {
        Self {
            rate_limit_burst: 10,
            rate_limit_per_sec: 2.0,
            top_processes_max: 25,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SpoolSection {
    /// Optional directory for persistent offline spooling. When `None`, spool is in-memory only.
    pub dir: Option<PathBuf>,
    /// Maximum total spool size in bytes (oldest entries are evicted when exceeded).
    pub max_bytes: usize,
}

impl Default for SpoolSection {
    fn default() -> Self {
        Self {
            dir: None,
            max_bytes: 4 * 1024 * 1024,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct CmdbDriftSection {
    /// HMAC-SHA256 shared secret for signing `glpi-cmdb-drift` snapshots.
    pub signing_secret: Secret,
    /// Static tags attached to exported CMDB drift snapshots (e.g. `env = "prod"`).
    pub tags: BTreeMap<String, String>,
}

/// `[ferrum]` configuration section for native `ferrum-itsm` CMDB telemetry ingestion
/// (`POST /api/v1/cmdb/ingest` with HMAC-SHA256 authentication).
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct FerrumSection {
    /// Enable native Ferrum ITSM CMDB telemetry push mode.
    #[serde(default)]
    pub enabled: bool,
    /// Target Ferrum CMDB ingest endpoint, e.g. `https://ferrum.example.org/api/v1/cmdb/ingest`.
    #[serde(default)]
    pub ingest_url: Option<String>,
    /// Shared HMAC-SHA256 secret for `X-Ferrum-Agent-Signature` / `X-Ferrum-Agent-Timestamp`.
    #[serde(default)]
    pub hmac_secret: Secret,
    /// Optional Ferrum CMDB entity path scope (e.g. `/root/corp/fr/`).
    #[serde(default)]
    pub entity_path: Option<String>,
    /// Seconds between periodic Ferrum telemetry pushes in daemon mode.
    #[serde(default = "default_ferrum_send_interval_secs")]
    pub send_interval_secs: u64,
    /// Free-form operational tags attached to Ferrum telemetry payloads.
    #[serde(default)]
    pub tags: Vec<String>,
}

fn default_ferrum_send_interval_secs() -> u64 {
    300
}

impl Default for FerrumSection {
    fn default() -> Self {
        Self {
            enabled: false,
            ingest_url: None,
            hmac_secret: Secret::default(),
            entity_path: None,
            send_interval_secs: default_ferrum_send_interval_secs(),
            tags: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct MetricsSection {
    /// Optional local bind address for Prometheus `/metrics`, e.g. `127.0.0.1:9199`.
    pub listen_addr: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct WatchdogSection {
    /// Enable proactive local certificate & resource watchdog.
    #[serde(default = "default_watchdog_enabled")]
    pub enabled: bool,
    /// Interval in seconds between watchdog evaluations.
    #[serde(default = "default_watchdog_interval_secs")]
    pub interval_secs: u64,
    /// Cooldown deduplication window in seconds for repeated alerts of the same severity.
    #[serde(default = "default_watchdog_cooldown_secs")]
    pub cooldown_secs: u64,
    /// Local PEM certificate files to monitor for X.509 `notAfter` expiration.
    #[serde(default)]
    pub cert_paths: Vec<PathBuf>,
    /// Emit `warning` when certificate expires within this many days.
    #[serde(default = "default_cert_warn_days")]
    pub warn_days: i64,
    /// Emit `critical` when certificate expires within this many days.
    #[serde(default = "default_cert_critical_days")]
    pub critical_days: i64,
}

fn default_watchdog_enabled() -> bool {
    true
}

fn default_watchdog_interval_secs() -> u64 {
    300
}

fn default_watchdog_cooldown_secs() -> u64 {
    DEFAULT_COOLDOWN_SECS
}

fn default_cert_warn_days() -> i64 {
    DEFAULT_WARN_DAYS
}

fn default_cert_critical_days() -> i64 {
    DEFAULT_CRITICAL_DAYS
}

impl Default for WatchdogSection {
    fn default() -> Self {
        Self {
            enabled: default_watchdog_enabled(),
            interval_secs: default_watchdog_interval_secs(),
            cooldown_secs: default_watchdog_cooldown_secs(),
            cert_paths: Vec::new(),
            warn_days: default_cert_warn_days(),
            critical_days: default_cert_critical_days(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Config {
    pub glpi: GlpiSection,
    pub realtime: RealtimeSection,
    pub agent: AgentSection,
    pub telemetry: TelemetrySection,
    pub thresholds: ThresholdsSection,
    pub services: ServicesSection,
    #[serde(default)]
    pub probes: ProbesSection,
    #[serde(default)]
    pub spool: SpoolSection,
    #[serde(default)]
    pub cmdb_drift: CmdbDriftSection,
    #[serde(default)]
    pub metrics: MetricsSection,
    #[serde(default)]
    pub tls: TlsSection,
    #[serde(default)]
    pub watchdog: WatchdogSection,
    #[serde(default)]
    pub ferrum: FerrumSection,
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("cannot load configuration: {0}")]
    Load(Box<figment::Error>),
    #[error("{0}")]
    Invalid(String),
}

impl Default for Config {
    fn default() -> Self {
        Self {
            glpi: GlpiSection {
                inventory_url: None,
                inventory_interval_secs: 86_400,
            },
            realtime: RealtimeSection::default(),
            agent: AgentSection {
                token: Secret::default(),
                device_id: default_device_id(),
            },
            telemetry: TelemetrySection { interval_secs: 30 },
            thresholds: ThresholdsSection {
                load1_max: 8.0,
                mem_used_percent_max: 90.0,
                disk_free_percent_min: default_disk_free_percent_min(),
            },
            services: ServicesSection::default(),
            probes: ProbesSection::default(),
            spool: SpoolSection::default(),
            cmdb_drift: CmdbDriftSection::default(),
            metrics: MetricsSection::default(),
            tls: TlsSection::default(),
            watchdog: WatchdogSection::default(),
            ferrum: FerrumSection::default(),
        }
    }
}

fn default_device_id() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|h| h.trim().to_string())
        .ok()
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "unknown-host".to_string())
}

impl Config {
    /// Defaults, then the TOML file (if it exists), then the environment.
    pub fn load(path: Option<&Path>) -> Result<Self, ConfigError> {
        let mut figment = Figment::from(Serialized::defaults(Config::default()));
        if let Some(path) = path {
            figment = figment.merge(Toml::file(path));
        }
        figment = figment.merge(Env::prefixed("GLPI_AGENT_").split("__"));
        let config: Config = figment
            .extract()
            .map_err(|e| ConfigError::Load(Box::new(e)))?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        if let Some(url) = &self.glpi.inventory_url {
            tls_policy::validate_target_url(
                url,
                &["https"],
                &["http"],
                "glpi.inventory_url",
                self.tls.allow_insecure_dev,
            )
            .map_err(|e| ConfigError::Invalid(e.to_string()))?;
        }
        if let Some(url) = &self.realtime.ws_url {
            tls_policy::validate_target_url(
                url,
                &["wss"],
                &["ws"],
                "realtime.ws_url",
                self.tls.allow_insecure_dev,
            )
            .map_err(|e| ConfigError::Invalid(e.to_string()))?;
        }
        if let Some(url) = &self.ferrum.ingest_url {
            tls_policy::validate_target_url(
                url,
                &["https"],
                &["http"],
                "ferrum.ingest_url",
                self.tls.allow_insecure_dev,
            )
            .map_err(|e| ConfigError::Invalid(e.to_string()))?;
        }
        if self.ferrum.send_interval_secs == 0 {
            return Err(ConfigError::Invalid(
                "ferrum.send_interval_secs must be > 0".into(),
            ));
        }
        if let Some(entity_path) = &self.ferrum.entity_path
            && entity_path.trim().is_empty()
        {
            return Err(ConfigError::Invalid(
                "ferrum.entity_path must not be empty when set".into(),
            ));
        }
        if self.ferrum.enabled {
            if self
                .ferrum
                .ingest_url
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .is_none()
            {
                return Err(ConfigError::Invalid(
                    "ferrum.ingest_url must be set when ferrum.enabled = true".into(),
                ));
            }
            if self.ferrum.hmac_secret.is_empty() {
                return Err(ConfigError::Invalid(
                    "ferrum.hmac_secret must be set when ferrum.enabled = true".into(),
                ));
            }
        }
        tls_policy::validate_tls_section(&self.tls)
            .map_err(|e| ConfigError::Invalid(e.to_string()))?;
        if self.telemetry.interval_secs == 0 {
            return Err(ConfigError::Invalid(
                "telemetry.interval_secs must be > 0".into(),
            ));
        }
        if self.agent.device_id.trim().is_empty() {
            return Err(ConfigError::Invalid("agent.device_id is empty".into()));
        }
        if self.probes.rate_limit_burst == 0 {
            return Err(ConfigError::Invalid(
                "probes.rate_limit_burst must be > 0".into(),
            ));
        }
        if !(self.probes.rate_limit_per_sec.is_finite() && self.probes.rate_limit_per_sec > 0.0) {
            return Err(ConfigError::Invalid(
                "probes.rate_limit_per_sec must be finite and > 0".into(),
            ));
        }
        if self.spool.max_bytes == 0 {
            return Err(ConfigError::Invalid("spool.max_bytes must be > 0".into()));
        }
        if self.watchdog.interval_secs == 0 {
            return Err(ConfigError::Invalid(
                "watchdog.interval_secs must be > 0".into(),
            ));
        }
        if self.watchdog.critical_days < 0 || self.watchdog.warn_days < self.watchdog.critical_days
        {
            return Err(ConfigError::Invalid(
                "watchdog.warn_days must be >= watchdog.critical_days >= 0".into(),
            ));
        }
        if let Some(addr) = &self.metrics.listen_addr {
            addr.parse::<SocketAddr>().map_err(|e| {
                ConfigError::Invalid(format!("metrics.listen_addr: invalid address: {e}"))
            })?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_is_redacted() {
        let c = Config {
            agent: AgentSection {
                token: Secret::new("hunter2"),
                device_id: "x".into(),
            },
            cmdb_drift: CmdbDriftSection {
                signing_secret: Secret::new("super-hmac-key"),
                ..CmdbDriftSection::default()
            },
            ..Config::default()
        };
        let dbg = format!("{c:?}");
        assert!(!dbg.contains("hunter2"));
        assert!(!dbg.contains("super-hmac-key"));
    }

    #[test]
    fn tls_enforced_except_loopback() {
        let mut c = Config::default();
        c.realtime.ws_url = Some("ws://example.org/a".into());
        assert!(c.validate().is_err());
        c.realtime.ws_url = Some("ws://127.0.0.1:9/a".into());
        assert!(c.validate().is_ok());
        c.realtime.ws_url = Some("wss://example.org/a".into());
        assert!(c.validate().is_ok());
        c.glpi.inventory_url = Some("http://glpi.example.org/x".into());
        assert!(c.validate().is_err());
        c.glpi.inventory_url = Some("http://localhost:80/x".into());
        assert!(c.validate().is_ok());
        c.glpi.inventory_url = Some("http://localhost@evil.org/x".into());
        assert!(c.validate().is_err());
    }

    #[test]
    fn loads_toml() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("c.toml");
        std::fs::write(
            &p,
            "[agent]\ntoken=\"t\"\ndevice_id=\"pc1\"\n[services]\nallowed=[\"sshd\"]\n[metrics]\nlisten_addr=\"127.0.0.1:9199\"\n",
        )
        .unwrap();
        let c = Config::load(Some(&p)).unwrap();
        assert_eq!(c.agent.device_id, "pc1");
        assert_eq!(c.agent.token.expose(), "t");
        assert_eq!(c.services.allowed, vec!["sshd"]);
        assert_eq!(c.telemetry.interval_secs, 30);
        assert_eq!(c.metrics.listen_addr.as_deref(), Some("127.0.0.1:9199"));
    }

    #[test]
    fn validates_new_v020_fields() {
        let mut c = Config::default();
        c.metrics.listen_addr = Some("not-an-addr".into());
        assert!(c.validate().is_err());
        c.metrics.listen_addr = Some("127.0.0.1:9199".into());
        assert!(c.validate().is_ok());

        c.spool.max_bytes = 0;
        assert!(c.validate().is_err());
        c.spool.max_bytes = 1024;
        assert!(c.validate().is_ok());

        c.probes.rate_limit_burst = 0;
        assert!(c.validate().is_err());
    }
}
