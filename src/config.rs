//! Configuration: TOML file plus `GLPI_AGENT_<SECTION>__<KEY>` environment variables.

use std::collections::BTreeMap;
use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use figment::Figment;
use figment::providers::{Env, Format, Serialized, Toml};
use serde::{Deserialize, Serialize};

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

#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct MetricsSection {
    /// Optional local bind address for Prometheus `/metrics`, e.g. `127.0.0.1:9199`.
    pub listen_addr: Option<String>,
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
            check_url(url, &["https"], &["http"], "glpi.inventory_url")?;
        }
        if let Some(url) = &self.realtime.ws_url {
            check_url(url, &["wss"], &["ws"], "realtime.ws_url")?;
        }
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
        if let Some(addr) = &self.metrics.listen_addr {
            addr.parse::<SocketAddr>().map_err(|e| {
                ConfigError::Invalid(format!("metrics.listen_addr: invalid address: {e}"))
            })?;
        }
        Ok(())
    }
}

/// TLS is mandatory except for loopback hosts (development and tests).
fn check_url(url: &str, secure: &[&str], plain: &[&str], name: &str) -> Result<(), ConfigError> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or_else(|| ConfigError::Invalid(format!("{name}: not a URL")))?;
    if secure.contains(&scheme) {
        return Ok(());
    }
    if plain.contains(&scheme) {
        let authority = rest.split(['/', '?']).next().unwrap_or("");
        let authority = authority.rsplit('@').next().unwrap_or("");
        let host = if let Some(stripped) = authority.strip_prefix('[') {
            stripped.split(']').next().unwrap_or("")
        } else {
            authority.split(':').next().unwrap_or("")
        };
        if matches!(host, "localhost" | "127.0.0.1" | "::1") {
            return Ok(());
        }
        return Err(ConfigError::Invalid(format!(
            "{name}: plain {scheme}:// is only allowed for loopback hosts, use TLS"
        )));
    }
    Err(ConfigError::Invalid(format!(
        "{name}: unsupported scheme {scheme}://"
    )))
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
