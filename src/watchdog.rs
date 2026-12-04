//! Proactive local X.509 certificate validity & host resource threshold watchdog
//! with cooldown deduplication.
//!
//! Pure-Rust PEM + DER ASN.1 X.509 parser (`#![forbid(unsafe_code)]`, zero external commands).
//! Emits structured `alert.cert_expiring` and `alert.resource_pressure` events ready for
//! `glpi-runbooks` (`tls_cert_rotation`), `glpi-warroom`, `glpi-realtime`, and `glpi-siem-bridge`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::config::ThresholdsSection;

pub const DEFAULT_WARN_DAYS: i64 = 30;
pub const DEFAULT_CRITICAL_DAYS: i64 = 7;
pub const DEFAULT_COOLDOWN_SECS: u64 = 3600;
pub const RUNBOOK_TLS_CERT_ROTATION: &str = "tls_cert_rotation";

/// Errors returned when parsing PEM/DER X.509 certificates.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum X509Error {
    #[error("I/O error reading certificate: {0}")]
    Io(String),
    #[error("no PEM CERTIFICATE block found")]
    MissingPemBlock,
    #[error("invalid base64 in PEM block")]
    InvalidBase64,
    #[error("malformed ASN.1 DER structure: {0}")]
    MalformedDer(&'static str),
    #[error("invalid X.509 timestamp: {0}")]
    InvalidTime(&'static str),
}

/// Decoded X.509 certificate metadata needed by the watchdog and TLS policy validator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X509Info {
    pub not_before_unix: i64,
    pub not_after_unix: i64,
    pub subject_cn: Option<String>,
    /// Complete raw DER encoding of `SubjectPublicKeyInfo` (for SHA-256 SPKI pinning).
    pub spki_der: Vec<u8>,
    /// OID bytes of the public key algorithm (e.g. RSA `1.2.840.113549.1.1.1`, EC `1.2.840.10045.2.1`).
    pub spki_algorithm_oid: Vec<u8>,
}

impl X509Info {
    /// Computes lowercase hex SHA-256 of the raw `SubjectPublicKeyInfo` DER.
    pub fn spki_sha256_hex(&self) -> String {
        hex::encode(Sha256::digest(&self.spki_der))
    }

    /// Computes standard Base64 SHA-256 of the raw `SubjectPublicKeyInfo` DER (`sha256/<b64>`).
    pub fn spki_sha256_base64(&self) -> String {
        base64_encode(&Sha256::digest(&self.spki_der))
    }

    /// Returns a coarse key-type label inferred from the SPKI algorithm OID.
    pub fn key_family(&self) -> &'static str {
        // 1.2.840.113549.1.1.1 (rsaEncryption)
        const OID_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
        // 1.2.840.10045.2.1 (id-ecPublicKey)
        const OID_EC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
        // 1.3.101.112 (id-Ed25519)
        const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];

        if self.spki_algorithm_oid.as_slice() == OID_RSA {
            "rsa"
        } else if self.spki_algorithm_oid.as_slice() == OID_EC {
            "ec"
        } else if self.spki_algorithm_oid.as_slice() == OID_ED25519 {
            "ed25519"
        } else {
            "unknown"
        }
    }
}

/// Pure-Rust standard Base64 decoder (ignores ASCII whitespace).
pub fn base64_decode(input: &str) -> Result<Vec<u8>, X509Error> {
    let mut vals = Vec::with_capacity(input.len());
    let mut pad = 0usize;
    for &b in input.as_bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            pad += 1;
            vals.push(0u8);
            continue;
        }
        if pad > 0 {
            return Err(X509Error::InvalidBase64);
        }
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return Err(X509Error::InvalidBase64),
        };
        vals.push(v);
    }
    if !vals.len().is_multiple_of(4) || pad > 2 {
        return Err(X509Error::InvalidBase64);
    }
    let mut out = Vec::with_capacity((vals.len() / 4) * 3);
    let total_chunks = vals.len() / 4;
    for (idx, chunk) in vals.as_chunks::<4>().0.iter().enumerate() {
        let n = ((chunk[0] as u32) << 18)
            | ((chunk[1] as u32) << 12)
            | ((chunk[2] as u32) << 6)
            | (chunk[3] as u32);
        let is_last = idx + 1 == total_chunks;
        out.push(((n >> 16) & 0xff) as u8);
        if !(is_last && pad >= 2) {
            out.push(((n >> 8) & 0xff) as u8);
        }
        if !(is_last && pad >= 1) {
            out.push((n & 0xff) as u8);
        }
    }
    Ok(out)
}

/// Pure-Rust standard Base64 encoder.
pub fn base64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    let mut i = 0;
    while i < bytes.len() {
        let b0 = bytes[i];
        let b1 = if i + 1 < bytes.len() { bytes[i + 1] } else { 0 };
        let b2 = if i + 2 < bytes.len() { bytes[i + 2] } else { 0 };
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if i + 1 < bytes.len() {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < bytes.len() {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
    out
}

/// Extracts all PEM blocks as `(label, decoded_der_bytes)`.
pub fn extract_pem_blocks(pem: &str) -> Result<Vec<(String, Vec<u8>)>, X509Error> {
    let mut blocks = Vec::new();
    let mut current_label: Option<String> = None;
    let mut body = String::new();

    for line in pem.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed
            .strip_prefix("-----BEGIN ")
            .and_then(|s| s.strip_suffix("-----"))
        {
            current_label = Some(rest.trim().to_string());
            body.clear();
        } else if let Some(rest) = trimmed
            .strip_prefix("-----END ")
            .and_then(|s| s.strip_suffix("-----"))
        {
            if let Some(label) = current_label.take()
                && label == rest.trim()
            {
                let der = base64_decode(&body)?;
                blocks.push((label, der));
            }
            body.clear();
        } else if current_label.is_some() {
            body.push_str(trimmed);
        }
    }
    Ok(blocks)
}

struct DerTlv<'a> {
    tag: u8,
    value: &'a [u8],
    raw: &'a [u8],
    rest: &'a [u8],
}

/// Reads a single DER Tag-Length-Value element.
fn read_tlv_with_raw(input: &[u8]) -> Result<DerTlv<'_>, X509Error> {
    if input.len() < 2 {
        return Err(X509Error::MalformedDer("truncated TLV header"));
    }
    let tag = input[0];
    let len_byte = input[1];
    let (len, header_len) = if len_byte < 0x80 {
        (len_byte as usize, 2usize)
    } else {
        let num_bytes = (len_byte & 0x7f) as usize;
        if num_bytes == 0 || num_bytes > 4 || input.len() < 2 + num_bytes {
            return Err(X509Error::MalformedDer("invalid DER length"));
        }
        let mut len = 0usize;
        for &b in &input[2..2 + num_bytes] {
            len = (len << 8) | (b as usize);
        }
        (len, 2 + num_bytes)
    };
    let end = header_len
        .checked_add(len)
        .ok_or(X509Error::MalformedDer("DER length overflow"))?;
    if end > input.len() {
        return Err(X509Error::MalformedDer("DER value exceeds buffer"));
    }
    Ok(DerTlv {
        tag,
        value: &input[header_len..end],
        raw: &input[..end],
        rest: &input[end..],
    })
}

fn read_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), X509Error> {
    let tlv = read_tlv_with_raw(input)?;
    Ok((tlv.tag, tlv.value, tlv.rest))
}

fn parse_2digits(bytes: &[u8]) -> Result<i64, X509Error> {
    if bytes.len() != 2 || !bytes[0].is_ascii_digit() || !bytes[1].is_ascii_digit() {
        return Err(X509Error::InvalidTime("non-digit field"));
    }
    Ok(((bytes[0] - b'0') as i64) * 10 + (bytes[1] - b'0') as i64)
}

fn parse_4digits(bytes: &[u8]) -> Result<i64, X509Error> {
    let hi = parse_2digits(&bytes[0..2])?;
    let lo = parse_2digits(&bytes[2..4])?;
    Ok(hi * 100 + lo)
}

fn civil_to_unix(
    year: i64,
    month: i64,
    day: i64,
    hour: i64,
    min: i64,
    sec: i64,
) -> Result<i64, X509Error> {
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&min)
        || !(0..=60).contains(&sec)
    {
        return Err(X509Error::InvalidTime("date/time out of range"));
    }
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let d = day as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe as i64 - 719_468;
    Ok(days * 86_400 + hour * 3_600 + min * 60 + sec)
}

fn parse_asn1_time(tag: u8, bytes: &[u8]) -> Result<i64, X509Error> {
    match tag {
        // UTCTime: YYMMDDHHMMSSZ
        0x17 => {
            if bytes.len() != 13 || bytes[12] != b'Z' {
                return Err(X509Error::InvalidTime("malformed UTCTime"));
            }
            let yy = parse_2digits(&bytes[0..2])?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            let month = parse_2digits(&bytes[2..4])?;
            let day = parse_2digits(&bytes[4..6])?;
            let hour = parse_2digits(&bytes[6..8])?;
            let min = parse_2digits(&bytes[8..10])?;
            let sec = parse_2digits(&bytes[10..12])?;
            civil_to_unix(year, month, day, hour, min, sec)
        }
        // GeneralizedTime: YYYYMMDDHHMMSSZ
        0x18 => {
            if bytes.len() != 15 || bytes[14] != b'Z' {
                return Err(X509Error::InvalidTime("malformed GeneralizedTime"));
            }
            let year = parse_4digits(&bytes[0..4])?;
            let month = parse_2digits(&bytes[4..6])?;
            let day = parse_2digits(&bytes[6..8])?;
            let hour = parse_2digits(&bytes[8..10])?;
            let min = parse_2digits(&bytes[10..12])?;
            let sec = parse_2digits(&bytes[12..14])?;
            civil_to_unix(year, month, day, hour, min, sec)
        }
        _ => Err(X509Error::InvalidTime("unexpected time tag")),
    }
}

fn parse_subject_cn(mut subject_bytes: &[u8]) -> Option<String> {
    // OID 2.5.4.3 (id-at-commonName)
    const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
    while !subject_bytes.is_empty() {
        let Ok((set_tag, mut set_val, rest)) = read_tlv(subject_bytes) else {
            break;
        };
        subject_bytes = rest;
        if set_tag != 0x31 {
            continue;
        }
        while !set_val.is_empty() {
            let Ok((seq_tag, seq_val, set_rest)) = read_tlv(set_val) else {
                break;
            };
            set_val = set_rest;
            if seq_tag != 0x30 {
                continue;
            }
            let Ok((oid_tag, oid_val, after_oid)) = read_tlv(seq_val) else {
                continue;
            };
            if oid_tag == 0x06
                && oid_val == OID_CN
                && let Ok((_, str_val, _)) = read_tlv(after_oid)
                && let Ok(cn) = std::str::from_utf8(str_val)
            {
                return Some(cn.to_string());
            }
        }
    }
    None
}

/// Parses a DER-encoded X.509 certificate in pure Rust.
pub fn parse_x509_der(der: &[u8]) -> Result<X509Info, X509Error> {
    let (cert_tag, cert_val, _) = read_tlv(der)?;
    if cert_tag != 0x30 {
        return Err(X509Error::MalformedDer("Certificate is not a SEQUENCE"));
    }
    let (tbs_tag, mut tbs, _) = read_tlv(cert_val)?;
    if tbs_tag != 0x30 {
        return Err(X509Error::MalformedDer("TBSCertificate is not a SEQUENCE"));
    }

    // Optional [0] EXPLICIT version
    if !tbs.is_empty() && tbs[0] == 0xA0 {
        let (_, _, rest) = read_tlv(tbs)?;
        tbs = rest;
    }
    // serialNumber (INTEGER)
    let (tag, _, rest) = read_tlv(tbs)?;
    if tag != 0x02 {
        return Err(X509Error::MalformedDer("expected serialNumber INTEGER"));
    }
    // signature (AlgorithmIdentifier SEQUENCE)
    let (tag, _, rest) = read_tlv(rest)?;
    if tag != 0x30 {
        return Err(X509Error::MalformedDer("expected signature SEQUENCE"));
    }
    // issuer (Name SEQUENCE)
    let (tag, _, rest) = read_tlv(rest)?;
    if tag != 0x30 {
        return Err(X509Error::MalformedDer("expected issuer SEQUENCE"));
    }
    // validity (Validity SEQUENCE { notBefore, notAfter })
    let (tag, validity, rest) = read_tlv(rest)?;
    if tag != 0x30 {
        return Err(X509Error::MalformedDer("expected validity SEQUENCE"));
    }
    let (nb_tag, nb_val, val_rest) = read_tlv(validity)?;
    let (na_tag, na_val, _) = read_tlv(val_rest)?;
    let not_before_unix = parse_asn1_time(nb_tag, nb_val)?;
    let not_after_unix = parse_asn1_time(na_tag, na_val)?;

    // subject (Name SEQUENCE)
    let (tag, subject_val, rest) = read_tlv(rest)?;
    if tag != 0x30 {
        return Err(X509Error::MalformedDer("expected subject SEQUENCE"));
    }
    let subject_cn = parse_subject_cn(subject_val);

    // subjectPublicKeyInfo (SEQUENCE)
    let spki_tlv = read_tlv_with_raw(rest)?;
    if spki_tlv.tag != 0x30 {
        return Err(X509Error::MalformedDer(
            "expected subjectPublicKeyInfo SEQUENCE",
        ));
    }
    let mut spki_algorithm_oid = Vec::new();
    if let Ok((alg_tag, alg_val, _)) = read_tlv(spki_tlv.value)
        && alg_tag == 0x30
        && let Ok((oid_tag, oid_val, _)) = read_tlv(alg_val)
        && oid_tag == 0x06
    {
        spki_algorithm_oid = oid_val.to_vec();
    }

    Ok(X509Info {
        not_before_unix,
        not_after_unix,
        subject_cn,
        spki_der: spki_tlv.raw.to_vec(),
        spki_algorithm_oid,
    })
}

/// Parses the first `CERTIFICATE` PEM block from a PEM string.
pub fn parse_x509_pem(pem: &str) -> Result<X509Info, X509Error> {
    let blocks = extract_pem_blocks(pem)?;
    for (label, der) in blocks {
        if label == "CERTIFICATE" {
            return parse_x509_der(&der);
        }
    }
    Err(X509Error::MissingPemBlock)
}

/// Reads and parses an X.509 PEM certificate file from disk.
pub fn parse_x509_file(path: &Path) -> Result<X509Info, X509Error> {
    let pem = fs::read_to_string(path).map_err(|e| X509Error::Io(e.to_string()))?;
    parse_x509_pem(&pem)
}

/// Severity levels for `alert.cert_expiring`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CertAlertSeverity {
    Warning,
    Critical,
    Expired,
}

impl CertAlertSeverity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Warning => "warning",
            Self::Critical => "critical",
            Self::Expired => "expired",
        }
    }

    fn rank(self) -> u8 {
        match self {
            Self::Warning => 1,
            Self::Critical => 2,
            Self::Expired => 3,
        }
    }
}

/// Severity levels for `alert.resource_pressure`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ResourceSeverity {
    Warning,
    Critical,
}

impl ResourceSeverity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Warning => "warning",
            Self::Critical => "critical",
        }
    }

    fn rank(self) -> u8 {
        match self {
            Self::Warning => 1,
            Self::Critical => 2,
        }
    }
}

/// Structured `alert.cert_expiring` telemetry payload.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CertExpiringAlert {
    pub timestamp: u64,
    pub device_id: String,
    pub severity: CertAlertSeverity,
    pub cert_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subject_cn: Option<String>,
    pub not_after_unix: i64,
    pub days_remaining: i64,
    pub recommended_runbook: String,
}

/// Structured `alert.resource_pressure` telemetry payload.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ResourcePressureAlert {
    pub timestamp: u64,
    pub device_id: String,
    pub severity: ResourceSeverity,
    pub resource: String,
    pub value: f64,
    pub threshold: f64,
    pub detail: String,
}

/// Classifies certificate validity window given `now_unix` and `not_after_unix`.
///
/// Returns `None` if the certificate has more than `warn_days` remaining.
pub fn classify_cert_expiry(
    not_after_unix: i64,
    now_unix: i64,
    warn_days: i64,
    critical_days: i64,
) -> Option<(CertAlertSeverity, i64)> {
    let remaining_secs = not_after_unix - now_unix;
    // Floor division in days so 0 or negative seconds => <= 0 days (Expired).
    let days_remaining = remaining_secs.div_euclid(86_400);
    if remaining_secs <= 0 {
        Some((CertAlertSeverity::Expired, days_remaining))
    } else if days_remaining <= critical_days {
        Some((CertAlertSeverity::Critical, days_remaining))
    } else if days_remaining <= warn_days {
        Some((CertAlertSeverity::Warning, days_remaining))
    } else {
        None
    }
}

/// Stateful watchdog with per-alert cooldown deduplication and escalation awareness.
#[derive(Debug, Clone)]
pub struct Watchdog {
    cooldown_secs: u64,
    warn_days: i64,
    critical_days: i64,
    /// Maps `alert_key` -> `(severity_rank, last_emitted_unix)`.
    last_emitted: BTreeMap<String, (u8, u64)>,
}

impl Default for Watchdog {
    fn default() -> Self {
        Self::new(
            DEFAULT_COOLDOWN_SECS,
            DEFAULT_WARN_DAYS,
            DEFAULT_CRITICAL_DAYS,
        )
    }
}

impl Watchdog {
    pub fn new(cooldown_secs: u64, warn_days: i64, critical_days: i64) -> Self {
        Self {
            cooldown_secs,
            warn_days,
            critical_days,
            last_emitted: BTreeMap::new(),
        }
    }

    fn should_emit(&mut self, key: &str, rank: u8, now_unix: u64) -> bool {
        match self.last_emitted.get(key).copied() {
            None => {
                self.last_emitted.insert(key.to_string(), (rank, now_unix));
                true
            }
            Some((prev_rank, prev_ts)) => {
                if rank > prev_rank || now_unix.saturating_sub(prev_ts) >= self.cooldown_secs {
                    self.last_emitted.insert(key.to_string(), (rank, now_unix));
                    true
                } else {
                    false
                }
            }
        }
    }

    fn clear_recovered(&mut self, key: &str) {
        self.last_emitted.remove(key);
    }

    /// Evaluates a single parsed certificate against expiry thresholds with cooldown deduplication.
    pub fn evaluate_cert_info(
        &mut self,
        device_id: &str,
        cert_path: &str,
        info: &X509Info,
        now_unix: i64,
    ) -> Option<CertExpiringAlert> {
        let key = format!("cert:{cert_path}");
        let Some((severity, days_remaining)) = classify_cert_expiry(
            info.not_after_unix,
            now_unix,
            self.warn_days,
            self.critical_days,
        ) else {
            self.clear_recovered(&key);
            return None;
        };
        let now_u64 = now_unix.max(0) as u64;
        if !self.should_emit(&key, severity.rank(), now_u64) {
            return None;
        }
        Some(CertExpiringAlert {
            timestamp: now_u64,
            device_id: device_id.to_string(),
            severity,
            cert_path: cert_path.to_string(),
            subject_cn: info.subject_cn.clone(),
            not_after_unix: info.not_after_unix,
            days_remaining,
            recommended_runbook: RUNBOOK_TLS_CERT_ROTATION.into(),
        })
    }

    /// Inspects all configured local PEM certificate files.
    pub fn check_certificates(
        &mut self,
        device_id: &str,
        cert_paths: &[PathBuf],
        now_unix: i64,
    ) -> Vec<CertExpiringAlert> {
        let mut alerts = Vec::new();
        for path in cert_paths {
            let path_str = path.to_string_lossy().to_string();
            match parse_x509_file(path) {
                Ok(info) => {
                    if let Some(alert) =
                        self.evaluate_cert_info(device_id, &path_str, &info, now_unix)
                    {
                        alerts.push(alert);
                    }
                }
                Err(err) => {
                    tracing::warn!(cert = %path_str, error = %err, "watchdog failed to inspect certificate");
                }
            }
        }
        alerts
    }

    /// Evaluates host load, memory, and disk thresholds with cooldown deduplication.
    pub fn check_resources(
        &mut self,
        device_id: &str,
        load1: f64,
        mem_used_percent: f64,
        disk_free_percent: Option<f64>,
        thresholds: &ThresholdsSection,
        now_unix: u64,
    ) -> Vec<ResourcePressureAlert> {
        let mut alerts = Vec::new();

        // 1. Load average
        if load1 > thresholds.load1_max {
            let sev = if load1 > thresholds.load1_max * 1.5 {
                ResourceSeverity::Critical
            } else {
                ResourceSeverity::Warning
            };
            if self.should_emit("resource:load", sev.rank(), now_unix) {
                alerts.push(ResourcePressureAlert {
                    timestamp: now_unix,
                    device_id: device_id.to_string(),
                    severity: sev,
                    resource: "load".into(),
                    value: load1,
                    threshold: thresholds.load1_max,
                    detail: format!(
                        "1m load average {load1:.2} exceeds threshold {:.2}",
                        thresholds.load1_max
                    ),
                });
            }
        } else {
            self.clear_recovered("resource:load");
        }

        // 2. Memory usage
        if mem_used_percent > thresholds.mem_used_percent_max {
            let sev = if mem_used_percent >= 95.0 {
                ResourceSeverity::Critical
            } else {
                ResourceSeverity::Warning
            };
            if self.should_emit("resource:memory", sev.rank(), now_unix) {
                alerts.push(ResourcePressureAlert {
                    timestamp: now_unix,
                    device_id: device_id.to_string(),
                    severity: sev,
                    resource: "memory".into(),
                    value: mem_used_percent,
                    threshold: thresholds.mem_used_percent_max,
                    detail: format!(
                        "memory usage {mem_used_percent:.2}% exceeds threshold {:.2}%",
                        thresholds.mem_used_percent_max
                    ),
                });
            }
        } else {
            self.clear_recovered("resource:memory");
        }

        // 3. Disk free space
        if let Some(free_pct) = disk_free_percent {
            if free_pct < thresholds.disk_free_percent_min {
                let sev = if free_pct <= thresholds.disk_free_percent_min / 2.0 {
                    ResourceSeverity::Critical
                } else {
                    ResourceSeverity::Warning
                };
                if self.should_emit("resource:disk", sev.rank(), now_unix) {
                    alerts.push(ResourcePressureAlert {
                        timestamp: now_unix,
                        device_id: device_id.to_string(),
                        severity: sev,
                        resource: "disk".into(),
                        value: free_pct,
                        threshold: thresholds.disk_free_percent_min,
                        detail: format!(
                            "root disk free space {free_pct:.2}% below threshold {:.2}%",
                            thresholds.disk_free_percent_min
                        ),
                    });
                }
            } else {
                self.clear_recovered("resource:disk");
            }
        }

        alerts
    }
}

/// Helper for tests and fixtures: encodes a minimal syntactically valid DER X.509 certificate
/// with custom `subject_cn`, `not_before` / `not_after` UTCTime/GeneralizedTime, and SPKI OID.
pub fn build_test_cert_pem(
    subject_cn: &str,
    not_before_gen: &str,
    not_after_gen: &str,
    spki_oid: &[u8],
) -> String {
    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if body.len() < 128 {
            out.push(body.len() as u8);
        } else {
            let len_bytes = (body.len() as u32).to_be_bytes();
            let first = len_bytes.iter().position(|&b| b != 0).unwrap_or(3);
            let slice = &len_bytes[first..];
            out.push(0x80 | (slice.len() as u8));
            out.extend_from_slice(slice);
        }
        out.extend_from_slice(body);
        out
    }

    let version = tlv(0xA0, &tlv(0x02, &[2]));
    let serial = tlv(0x02, &[0x01, 0x02, 0x03]);
    let sig_alg = tlv(
        0x30,
        &tlv(
            0x06,
            &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b],
        ),
    );
    let issuer = tlv(0x30, &[]);

    let nb_tag = if not_before_gen.len() == 13 {
        0x17
    } else {
        0x18
    };
    let na_tag = if not_after_gen.len() == 13 {
        0x17
    } else {
        0x18
    };
    let mut validity_body = tlv(nb_tag, not_before_gen.as_bytes());
    validity_body.extend_from_slice(&tlv(na_tag, not_after_gen.as_bytes()));
    let validity = tlv(0x30, &validity_body);

    let mut cn_atv = tlv(0x06, &[0x55, 0x04, 0x03]);
    cn_atv.extend_from_slice(&tlv(0x0C, subject_cn.as_bytes()));
    let subject = tlv(0x30, &tlv(0x31, &tlv(0x30, &cn_atv)));

    let spki_alg = tlv(0x30, &tlv(0x06, spki_oid));
    let mut spki_body = spki_alg;
    spki_body.extend_from_slice(&tlv(0x03, &[0x00, 0xDE, 0xAD, 0xBE, 0xEF]));
    let spki = tlv(0x30, &spki_body);

    let mut tbs_body = Vec::new();
    tbs_body.extend_from_slice(&version);
    tbs_body.extend_from_slice(&serial);
    tbs_body.extend_from_slice(&sig_alg);
    tbs_body.extend_from_slice(&issuer);
    tbs_body.extend_from_slice(&validity);
    tbs_body.extend_from_slice(&subject);
    tbs_body.extend_from_slice(&spki);
    let tbs = tlv(0x30, &tbs_body);

    let mut cert_body = tbs;
    cert_body.extend_from_slice(&sig_alg);
    cert_body.extend_from_slice(&tlv(0x03, &[0x00, 0x01, 0x02]));
    let cert_der = tlv(0x30, &cert_body);

    let b64 = base64_encode(&cert_der);
    format!("-----BEGIN CERTIFICATE-----\n{b64}\n-----END CERTIFICATE-----\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    const RSA_OID: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];

    #[test]
    fn parses_x509_utctime_and_generalized_time() {
        let pem = build_test_cert_pem(
            "web-01.internal",
            "260101000000Z",
            "20261231235959Z",
            RSA_OID,
        );
        let info = parse_x509_pem(&pem).unwrap();
        assert_eq!(info.subject_cn.as_deref(), Some("web-01.internal"));
        assert_eq!(info.key_family(), "rsa");
        assert_eq!(info.not_before_unix, 1_767_225_600); // 2026-01-01T00:00:00Z
        assert_eq!(info.not_after_unix, 1_798_761_599); // 2026-12-31T23:59:59Z
        assert_eq!(info.spki_sha256_hex().len(), 64);
    }

    #[test]
    fn cert_expiry_windows_and_cooldown_deduplication_and_escalation() {
        let pem = build_test_cert_pem(
            "api.example.org",
            "20260101000000Z",
            "20260701000000Z",
            RSA_OID,
        );
        let info = parse_x509_pem(&pem).unwrap();
        let not_after = info.not_after_unix;

        let mut wd = Watchdog::new(3600, 30, 7);

        // 45 days before expiry -> no alert
        assert!(
            wd.evaluate_cert_info("srv-1", "/etc/tls/api.crt", &info, not_after - 45 * 86_400)
                .is_none()
        );

        // 20 days before expiry -> Warning emitted
        let a1 = wd
            .evaluate_cert_info("srv-1", "/etc/tls/api.crt", &info, not_after - 20 * 86_400)
            .expect("warning alert expected");
        assert_eq!(a1.severity, CertAlertSeverity::Warning);
        assert_eq!(a1.days_remaining, 20);
        assert_eq!(a1.recommended_runbook, RUNBOOK_TLS_CERT_ROTATION);

        // 10 minutes later (within 3600s cooldown) -> suppressed
        assert!(
            wd.evaluate_cert_info(
                "srv-1",
                "/etc/tls/api.crt",
                &info,
                not_after - 20 * 86_400 + 600
            )
            .is_none()
        );

        // Severity escalates to Critical (5 days left) -> emitted immediately even within cooldown
        let a2 = wd
            .evaluate_cert_info("srv-1", "/etc/tls/api.crt", &info, not_after - 5 * 86_400)
            .expect("critical escalation expected");
        assert_eq!(a2.severity, CertAlertSeverity::Critical);
        assert_eq!(a2.days_remaining, 5);

        // Expired (1 hour past notAfter) -> Expired emitted immediately
        let a3 = wd
            .evaluate_cert_info("srv-1", "/etc/tls/api.crt", &info, not_after + 3600)
            .expect("expired alert expected");
        assert_eq!(a3.severity, CertAlertSeverity::Expired);
        assert!(a3.days_remaining <= 0);
    }

    #[test]
    fn resource_pressure_watchdog_deduplicates_and_recovers() {
        let mut wd = Watchdog::new(600, 30, 7);
        let t = ThresholdsSection {
            load1_max: 4.0,
            mem_used_percent_max: 85.0,
            disk_free_percent_min: 10.0,
        };

        let alerts = wd.check_resources("srv-1", 5.0, 90.0, Some(8.0), &t, 1_000);
        assert_eq!(alerts.len(), 3);

        // Within cooldown -> suppressed
        let alerts2 = wd.check_resources("srv-1", 5.2, 91.0, Some(8.0), &t, 1_200);
        assert!(alerts2.is_empty());

        // Recovery clears cooldown
        let alerts3 = wd.check_resources("srv-1", 1.0, 50.0, Some(50.0), &t, 1_300);
        assert!(alerts3.is_empty());

        // Re-breach after recovery alerts immediately
        let alerts4 = wd.check_resources("srv-1", 7.0, 50.0, Some(50.0), &t, 1_350);
        assert_eq!(alerts4.len(), 1);
        assert_eq!(alerts4[0].resource, "load");
        assert_eq!(alerts4[0].severity, ResourceSeverity::Critical);
    }
}
