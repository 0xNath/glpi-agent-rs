//! Signed `glpi-cmdb-drift` telemetry snapshot export (`AgentRsAdapter`-compatible JSON)
//! with pure-Rust RFC 2104 HMAC-SHA256 (`X-Agent-Signature`) and anti-replay timestamp
//! (`X-Agent-Timestamp`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::collector::{Hardware, OperatingSystem};
use crate::config::Config;
use crate::diff::HostSnapshot;
use crate::probes::{self, ListeningPort, ServiceStatus};

pub const HEADER_SIGNATURE: &str = "X-Agent-Signature";
pub const HEADER_TIMESTAMP: &str = "X-Agent-Timestamp";
pub const DEFAULT_MAX_SKEW_SECS: u64 = 300;
pub const SCHEMA_VERSION: &str = "1.0";
pub const ADAPTER_NAME: &str = "glpi-agent-rs";

/// Canonical `glpi-cmdb-drift` `AgentRsAdapter` telemetry snapshot.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CmdbDriftSnapshot {
    pub schema_version: String,
    pub adapter: String,
    pub agent_version: String,
    pub device_id: String,
    pub hostname: String,
    pub timestamp: u64,
    pub fingerprint: String,
    pub hardware: Hardware,
    pub os: OperatingSystem,
    pub ips: Vec<String>,
    pub listening_ports: Vec<ListeningPort>,
    pub services: Vec<ServiceStatus>,
    pub tags: BTreeMap<String, String>,
}

impl CmdbDriftSnapshot {
    pub fn from_host_snapshot(snap: &HostSnapshot, tags: BTreeMap<String, String>) -> Self {
        let mut ips = snap.ips.clone();
        ips.sort();
        ips.dedup();
        let mut listening_ports = snap.listening_ports.clone();
        listening_ports.sort();
        let mut services = snap.services.clone();
        services.sort_by(|a, b| a.name.cmp(&b.name));

        Self {
            schema_version: SCHEMA_VERSION.into(),
            adapter: ADAPTER_NAME.into(),
            agent_version: env!("CARGO_PKG_VERSION").into(),
            device_id: snap.inventory.deviceid.clone(),
            hostname: snap.inventory.content.hardware.name.clone(),
            timestamp: probes::now_unix_secs(),
            fingerprint: snap.fingerprint(),
            hardware: snap.inventory.content.hardware.clone(),
            os: snap.inventory.content.operatingsystem.clone(),
            ips,
            listening_ports,
            services,
            tags,
        }
    }

    pub fn collect(config: &Config) -> Self {
        let snap = HostSnapshot::collect(config);
        let mut tags = crate::collectors::runtime::detect_container_runtime().to_cmdb_tags();
        for (k, v) in &config.cmdb_drift.tags {
            tags.insert(k.clone(), v.clone());
        }
        Self::from_host_snapshot(&snap, tags)
    }

    pub fn canonical_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SnapshotAuthError {
    #[error("signing secret must not be empty")]
    EmptySecret,
    #[error("serialization failed: {0}")]
    Serialize(String),
    #[error("missing or malformed signature prefix (expected sha256=<hex>)")]
    MalformedSignature,
    #[error("timestamp outside allowed replay window ({skew_secs}s > {max_skew_secs}s)")]
    TimestampSkew { skew_secs: u64, max_skew_secs: u64 },
    #[error("HMAC signature mismatch")]
    InvalidSignature,
}

/// Signed snapshot payload plus HTTP anti-replay authentication headers.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedSnapshot {
    pub payload: String,
    pub timestamp: u64,
    pub signature: String,
}

impl SignedSnapshot {
    pub fn headers(&self) -> [(&'static str, String); 2] {
        [
            (HEADER_SIGNATURE, self.signature.clone()),
            (HEADER_TIMESTAMP, self.timestamp.to_string()),
        ]
    }
}

/// Pure-Rust RFC 2104 HMAC-SHA256 using `sha2::Sha256`.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut key_block = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let hashed = Sha256::digest(key);
        key_block[..32].copy_from_slice(&hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }

    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let outer_hash = outer.finalize();

    let mut out = [0u8; 32];
    out.copy_from_slice(&outer_hash);
    out
}

/// Constant-time byte slice comparison to prevent timing side-channels.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn signing_input(timestamp: u64, payload: &str) -> Vec<u8> {
    let mut buf = Vec::with_capacity(24 + payload.len());
    buf.extend_from_slice(timestamp.to_string().as_bytes());
    buf.push(b'.');
    buf.extend_from_slice(payload.as_bytes());
    buf
}

/// Signs a `CmdbDriftSnapshot` with HMAC-SHA256 over `"{timestamp}.{canonical_json}"`.
pub fn sign_snapshot(
    snapshot: &CmdbDriftSnapshot,
    secret: &[u8],
    timestamp: u64,
) -> Result<SignedSnapshot, SnapshotAuthError> {
    if secret.is_empty() {
        return Err(SnapshotAuthError::EmptySecret);
    }
    let payload = snapshot
        .canonical_json()
        .map_err(|e| SnapshotAuthError::Serialize(e.to_string()))?;
    let mac = hmac_sha256(secret, &signing_input(timestamp, &payload));
    Ok(SignedSnapshot {
        payload,
        timestamp,
        signature: format!("sha256={}", hex::encode(mac)),
    })
}

/// Verifies `X-Agent-Signature` and `X-Agent-Timestamp` anti-replay window.
pub fn verify_signed_snapshot(
    payload: &str,
    timestamp: u64,
    signature: &str,
    secret: &[u8],
    now: u64,
    max_skew_secs: u64,
) -> Result<(), SnapshotAuthError> {
    if secret.is_empty() {
        return Err(SnapshotAuthError::EmptySecret);
    }
    let skew_secs = now.abs_diff(timestamp);
    if skew_secs > max_skew_secs {
        return Err(SnapshotAuthError::TimestampSkew {
            skew_secs,
            max_skew_secs,
        });
    }
    let Some(hex_sig) = signature.strip_prefix("sha256=") else {
        return Err(SnapshotAuthError::MalformedSignature);
    };
    let Ok(provided) = hex::decode(hex_sig) else {
        return Err(SnapshotAuthError::MalformedSignature);
    };
    let expected = hmac_sha256(secret, &signing_input(timestamp, payload));
    if !constant_time_eq(&provided, &expected) {
        return Err(SnapshotAuthError::InvalidSignature);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc4231_hmac_sha256_test_vector() {
        // RFC 4231 Test Case 2: key = "Jefe", data = "what do ya want for nothing?"
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex::encode(mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn sign_and_verify_cmdb_snapshot() {
        let mut cfg = Config::default();
        cfg.agent.device_id = "db-01".into();
        cfg.cmdb_drift.tags.insert("env".into(), "prod".into());
        let snap = CmdbDriftSnapshot::collect(&cfg);
        assert_eq!(snap.adapter, "glpi-agent-rs");
        assert_eq!(snap.device_id, "db-01");
        assert_eq!(snap.tags.get("env").map(String::as_str), Some("prod"));

        let secret = b"top-secret-hmac-key";
        let ts = 1_750_000_000;
        let signed = sign_snapshot(&snap, secret, ts).unwrap();
        assert!(signed.signature.starts_with("sha256="));
        let headers = signed.headers();
        assert_eq!(headers[0].0, HEADER_SIGNATURE);
        assert_eq!(headers[1].0, HEADER_TIMESTAMP);

        // Valid verification within skew window
        assert!(
            verify_signed_snapshot(
                &signed.payload,
                signed.timestamp,
                &signed.signature,
                secret,
                ts + 120,
                DEFAULT_MAX_SKEW_SECS
            )
            .is_ok()
        );

        // Tampered payload fails
        let tampered = signed.payload.replace("db-01", "db-99");
        assert_eq!(
            verify_signed_snapshot(
                &tampered,
                signed.timestamp,
                &signed.signature,
                secret,
                ts + 10,
                DEFAULT_MAX_SKEW_SECS
            ),
            Err(SnapshotAuthError::InvalidSignature)
        );

        // Replay outside timestamp window fails
        assert_eq!(
            verify_signed_snapshot(
                &signed.payload,
                signed.timestamp,
                &signed.signature,
                secret,
                ts + 600,
                DEFAULT_MAX_SKEW_SECS
            ),
            Err(SnapshotAuthError::TimestampSkew {
                skew_secs: 600,
                max_skew_secs: DEFAULT_MAX_SKEW_SECS
            })
        );

        // Empty secret rejected
        assert_eq!(
            sign_snapshot(&snap, b"", ts),
            Err(SnapshotAuthError::EmptySecret)
        );
    }
}
