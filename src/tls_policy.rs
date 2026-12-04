//! Startup Transport Security Policy & mTLS configuration validator.
//!
//! Enforces TLS on non-loopback targets (unless `allow_insecure_dev = true`),
//! validates CA/client PEM files, detects mismatched client cert/key pairs,
//! validates SHA-256 SPKI pin allowlists, and exposes SPKI pin verification.

use std::fs;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::watchdog::{self, X509Error};

/// `[tls]` configuration section for transport security and mTLS policy.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct TlsSection {
    /// Optional custom CA certificate bundle (PEM).
    #[serde(default)]
    pub ca_cert_path: Option<PathBuf>,
    /// Optional client certificate for mTLS (PEM; must be paired with `client_key_path`).
    #[serde(default)]
    pub client_cert_path: Option<PathBuf>,
    /// Optional client private key for mTLS (PEM; must be paired with `client_cert_path`).
    #[serde(default)]
    pub client_key_path: Option<PathBuf>,
    /// Optional SHA-256 SPKI pin allowlist (`sha256:<64-hex>`, `<64-hex>`, or `sha256/<b64>`).
    #[serde(default)]
    pub spki_pins: Vec<String>,
    /// Require minimum TLS 1.3 transport policy.
    #[serde(default = "default_min_tls_1_3")]
    pub min_tls_1_3: bool,
    /// Explicitly allow insecure `ws://` or `http://` on non-loopback targets (dev only!).
    #[serde(default)]
    pub allow_insecure_dev: bool,
}

fn default_min_tls_1_3() -> bool {
    true
}

impl Default for TlsSection {
    fn default() -> Self {
        Self {
            ca_cert_path: None,
            client_cert_path: None,
            client_key_path: None,
            spki_pins: Vec::new(),
            min_tls_1_3: default_min_tls_1_3(),
            allow_insecure_dev: false,
        }
    }
}

/// Errors returned by transport security and mTLS validation.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TlsPolicyError {
    #[error("{field}: not a valid URL")]
    InvalidUrl { field: &'static str },
    #[error("{field}: unsupported URL scheme '{scheme}://'")]
    UnsupportedScheme { field: &'static str, scheme: String },
    #[error(
        "{field}: insecure '{scheme}://' on non-loopback host '{host}' rejected (set tls.allow_insecure_dev = true only for development)"
    )]
    InsecureNonLoopback {
        field: &'static str,
        scheme: String,
        host: String,
    },
    #[error("mTLS misconfiguration: client_cert_path and client_key_path must both be set")]
    IncompleteMtlsPair,
    #[error("cannot read {field} ({path}): {reason}")]
    UnreadableFile {
        field: &'static str,
        path: String,
        reason: String,
    },
    #[error("invalid PEM certificate in {field} ({path}): {reason}")]
    InvalidCertificate {
        field: &'static str,
        path: String,
        reason: String,
    },
    #[error("invalid PEM private key in client_key_path ({path}): {reason}")]
    InvalidPrivateKey { path: String, reason: String },
    #[error("mTLS client certificate ({cert_family}) and private key ({key_family}) do not match")]
    ClientCertKeyMismatch {
        cert_family: &'static str,
        key_family: &'static str,
    },
    #[error(
        "invalid SHA-256 SPKI pin '{pin}': expected sha256:<64-hex>, <64-hex>, or sha256/<b64>"
    )]
    InvalidSpkiPin { pin: String },
    #[error("server certificate SPKI pin '{actual}' is not in the configured allowlist")]
    SpkiPinMismatch { actual: String },
}

/// Returns `true` if `host` is a loopback address (`localhost`, `127.0.0.1`, `::1`).
pub fn is_loopback_host(host: &str) -> bool {
    matches!(host, "localhost" | "127.0.0.1" | "::1")
}

/// Validates a target URL against transport security policy.
pub fn validate_target_url(
    url: &str,
    secure_schemes: &[&str],
    plain_schemes: &[&str],
    field: &'static str,
    allow_insecure_dev: bool,
) -> Result<(), TlsPolicyError> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or(TlsPolicyError::InvalidUrl { field })?;
    if secure_schemes.contains(&scheme) {
        return Ok(());
    }
    if plain_schemes.contains(&scheme) {
        let authority = rest.split(['/', '?']).next().unwrap_or("");
        let authority = authority.rsplit('@').next().unwrap_or("");
        let host = if let Some(stripped) = authority.strip_prefix('[') {
            stripped.split(']').next().unwrap_or("")
        } else {
            authority.split(':').next().unwrap_or("")
        };
        if is_loopback_host(host) || allow_insecure_dev {
            return Ok(());
        }
        return Err(TlsPolicyError::InsecureNonLoopback {
            field,
            scheme: scheme.to_string(),
            host: host.to_string(),
        });
    }
    Err(TlsPolicyError::UnsupportedScheme {
        field,
        scheme: scheme.to_string(),
    })
}

/// Normalizes a SHA-256 SPKI pin string to lowercase 64-char hex.
pub fn normalize_spki_pin(pin: &str) -> Result<String, TlsPolicyError> {
    let trimmed = pin.trim();
    if let Some(hex_part) = trimmed.strip_prefix("sha256:") {
        let decoded = hex::decode(hex_part).map_err(|_| TlsPolicyError::InvalidSpkiPin {
            pin: pin.to_string(),
        })?;
        if decoded.len() != 32 {
            return Err(TlsPolicyError::InvalidSpkiPin {
                pin: pin.to_string(),
            });
        }
        return Ok(hex::encode(decoded));
    }
    if let Some(b64_part) = trimmed.strip_prefix("sha256/") {
        let decoded =
            watchdog::base64_decode(b64_part).map_err(|_| TlsPolicyError::InvalidSpkiPin {
                pin: pin.to_string(),
            })?;
        if decoded.len() != 32 {
            return Err(TlsPolicyError::InvalidSpkiPin {
                pin: pin.to_string(),
            });
        }
        return Ok(hex::encode(decoded));
    }
    if trimmed.len() == 64
        && let Ok(decoded) = hex::decode(trimmed)
        && decoded.len() == 32
    {
        return Ok(hex::encode(decoded));
    }
    Err(TlsPolicyError::InvalidSpkiPin {
        pin: pin.to_string(),
    })
}

/// Verifies a DER-encoded X.509 certificate against a configured SHA-256 SPKI pin allowlist.
pub fn verify_cert_spki_pin(cert_der: &[u8], allowlist: &[String]) -> Result<(), TlsPolicyError> {
    if allowlist.is_empty() {
        return Ok(());
    }
    let info =
        watchdog::parse_x509_der(cert_der).map_err(|e| TlsPolicyError::InvalidCertificate {
            field: "peer_cert",
            path: "<wire>".into(),
            reason: e.to_string(),
        })?;
    let actual_hex = info.spki_sha256_hex();
    for pin in allowlist {
        let normalized = normalize_spki_pin(pin)?;
        if normalized == actual_hex {
            return Ok(());
        }
    }
    Err(TlsPolicyError::SpkiPinMismatch {
        actual: format!("sha256:{actual_hex}"),
    })
}

fn infer_private_key_family(label: &str, der: &[u8]) -> Option<&'static str> {
    match label {
        "RSA PRIVATE KEY" => Some("rsa"),
        "EC PRIVATE KEY" => Some("ec"),
        "PRIVATE KEY" => {
            // PKCS#8 PrivateKeyInfo contains the algorithm OID in the PrivateKeyAlgorithmIdentifier.
            const OID_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
            const OID_EC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
            const OID_ED25519: &[u8] = &[0x2b, 0x65, 0x70];
            if der.windows(OID_RSA.len()).any(|w| w == OID_RSA) {
                Some("rsa")
            } else if der.windows(OID_EC.len()).any(|w| w == OID_EC) {
                Some("ec")
            } else if der.windows(OID_ED25519.len()).any(|w| w == OID_ED25519) {
                Some("ed25519")
            } else {
                Some("unknown")
            }
        }
        "ENCRYPTED PRIVATE KEY" => Some("unknown"),
        _ => None,
    }
}

/// Validates the full `[tls]` policy and optional mTLS files at startup.
pub fn validate_tls_section(tls: &TlsSection) -> Result<(), TlsPolicyError> {
    // 1. Validate SPKI pins format
    for pin in &tls.spki_pins {
        normalize_spki_pin(pin)?;
    }

    // 2. Validate CA certificate bundle if configured
    if let Some(ca_path) = &tls.ca_cert_path {
        let path_str = ca_path.to_string_lossy().to_string();
        let pem = fs::read_to_string(ca_path).map_err(|e| TlsPolicyError::UnreadableFile {
            field: "tls.ca_cert_path",
            path: path_str.clone(),
            reason: e.to_string(),
        })?;
        watchdog::parse_x509_pem(&pem).map_err(|e: X509Error| {
            TlsPolicyError::InvalidCertificate {
                field: "tls.ca_cert_path",
                path: path_str,
                reason: e.to_string(),
            }
        })?;
    }

    // 3. Validate mTLS client cert + key pair
    match (&tls.client_cert_path, &tls.client_key_path) {
        (None, None) => {}
        (Some(_), None) | (None, Some(_)) => return Err(TlsPolicyError::IncompleteMtlsPair),
        (Some(cert_path), Some(key_path)) => {
            let cert_str = cert_path.to_string_lossy().to_string();
            let cert_pem =
                fs::read_to_string(cert_path).map_err(|e| TlsPolicyError::UnreadableFile {
                    field: "tls.client_cert_path",
                    path: cert_str.clone(),
                    reason: e.to_string(),
                })?;
            let cert_info = watchdog::parse_x509_pem(&cert_pem).map_err(|e| {
                TlsPolicyError::InvalidCertificate {
                    field: "tls.client_cert_path",
                    path: cert_str,
                    reason: e.to_string(),
                }
            })?;

            let key_str = key_path.to_string_lossy().to_string();
            let key_pem =
                fs::read_to_string(key_path).map_err(|e| TlsPolicyError::UnreadableFile {
                    field: "tls.client_key_path",
                    path: key_str.clone(),
                    reason: e.to_string(),
                })?;
            let blocks = watchdog::extract_pem_blocks(&key_pem).map_err(|e| {
                TlsPolicyError::InvalidPrivateKey {
                    path: key_str.clone(),
                    reason: e.to_string(),
                }
            })?;
            let key_family = blocks
                .iter()
                .find_map(|(label, der)| infer_private_key_family(label, der))
                .ok_or_else(|| TlsPolicyError::InvalidPrivateKey {
                    path: key_str,
                    reason: "no PEM PRIVATE KEY block found".into(),
                })?;

            let cert_family = cert_info.key_family();
            if cert_family != "unknown" && key_family != "unknown" && cert_family != key_family {
                return Err(TlsPolicyError::ClientCertKeyMismatch {
                    cert_family,
                    key_family,
                });
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::watchdog::{base64_encode, build_test_cert_pem};

    const RSA_OID: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
    const EC_OID: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];

    #[test]
    fn rejects_non_loopback_ws_and_http_unless_allow_insecure_dev() {
        assert!(matches!(
            validate_target_url(
                "ws://rt.example.org/agent",
                &["wss"],
                &["ws"],
                "realtime.ws_url",
                false
            ),
            Err(TlsPolicyError::InsecureNonLoopback { .. })
        ));
        assert!(
            validate_target_url(
                "ws://rt.example.org/agent",
                &["wss"],
                &["ws"],
                "realtime.ws_url",
                true
            )
            .is_ok()
        );
        assert!(
            validate_target_url(
                "ws://127.0.0.1:8080/agent",
                &["wss"],
                &["ws"],
                "realtime.ws_url",
                false
            )
            .is_ok()
        );
        assert!(
            validate_target_url(
                "wss://rt.example.org/agent",
                &["wss"],
                &["ws"],
                "realtime.ws_url",
                false
            )
            .is_ok()
        );
        assert!(matches!(
            validate_target_url(
                "http://glpi.prod.lan/inv",
                &["https"],
                &["http"],
                "glpi.inventory_url",
                false
            ),
            Err(TlsPolicyError::InsecureNonLoopback { .. })
        ));
    }

    #[test]
    fn validates_mtls_pair_and_rejects_mismatched_cert_and_key() {
        let dir = tempfile::tempdir().unwrap();
        let rsa_cert_path = dir.path().join("client-rsa.crt");
        let ec_key_path = dir.path().join("client-ec.key");
        let rsa_key_path = dir.path().join("client-rsa.key");

        let rsa_cert =
            build_test_cert_pem("agent-01", "20260101000000Z", "20270101000000Z", RSA_OID);
        fs::write(&rsa_cert_path, &rsa_cert).unwrap();

        let ec_key_pem = format!(
            "-----BEGIN EC PRIVATE KEY-----\n{}\n-----END EC PRIVATE KEY-----\n",
            base64_encode(&[0x30, 0x03, 0x02, 0x01, 0x01])
        );
        fs::write(&ec_key_path, &ec_key_pem).unwrap();

        let rsa_key_pem = format!(
            "-----BEGIN RSA PRIVATE KEY-----\n{}\n-----END RSA PRIVATE KEY-----\n",
            base64_encode(&[0x30, 0x03, 0x02, 0x01, 0x00])
        );
        fs::write(&rsa_key_path, &rsa_key_pem).unwrap();

        // Incomplete pair rejected
        let incomplete = TlsSection {
            client_cert_path: Some(rsa_cert_path.clone()),
            client_key_path: None,
            ..TlsSection::default()
        };
        assert_eq!(
            validate_tls_section(&incomplete),
            Err(TlsPolicyError::IncompleteMtlsPair)
        );

        // RSA cert + EC key rejected
        let mismatched = TlsSection {
            client_cert_path: Some(rsa_cert_path.clone()),
            client_key_path: Some(ec_key_path),
            ..TlsSection::default()
        };
        assert_eq!(
            validate_tls_section(&mismatched),
            Err(TlsPolicyError::ClientCertKeyMismatch {
                cert_family: "rsa",
                key_family: "ec",
            })
        );

        // Matching RSA cert + RSA key accepted
        let matched = TlsSection {
            client_cert_path: Some(rsa_cert_path),
            client_key_path: Some(rsa_key_path),
            ..TlsSection::default()
        };
        assert!(validate_tls_section(&matched).is_ok());
    }

    #[test]
    fn validates_and_verifies_spki_pins() {
        let pem = build_test_cert_pem(
            "pin.example.org",
            "20260101000000Z",
            "20270101000000Z",
            EC_OID,
        );
        let blocks = watchdog::extract_pem_blocks(&pem).unwrap();
        let der = &blocks[0].1;
        let info = watchdog::parse_x509_der(der).unwrap();

        let hex_pin = format!("sha256:{}", info.spki_sha256_hex());
        let b64_pin = format!("sha256/{}", info.spki_sha256_base64());

        assert!(verify_cert_spki_pin(der, &[hex_pin]).is_ok());
        assert!(verify_cert_spki_pin(der, &[b64_pin]).is_ok());
        assert!(matches!(
            verify_cert_spki_pin(
                der,
                &[
                    "sha256:0000000000000000000000000000000000000000000000000000000000000000"
                        .into()
                ]
            ),
            Err(TlsPolicyError::SpkiPinMismatch { .. })
        ));
        assert!(matches!(
            normalize_spki_pin("not-a-valid-pin"),
            Err(TlsPolicyError::InvalidSpkiPin { .. })
        ));
    }
}
