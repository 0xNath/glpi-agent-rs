use std::collections::HashMap;

use glpi_agent_rs::cmdb_snapshot::hmac_sha256;
use glpi_agent_rs::collector::{Content, Cpu, Hardware, InventoryDocument, OperatingSystem};
use glpi_agent_rs::collectors::runtime::{DetectedRuntime, RuntimeDetection};
use glpi_agent_rs::collectors::storage::{BlockDevice, MediaType, MountUsage, StorageSnapshot};
use glpi_agent_rs::config::{Config, FerrumSection, Secret};
use glpi_agent_rs::diff::HostSnapshot;
use glpi_agent_rs::ferrum::{
    FERRUM_MAX_SKEW_SECS, FerrumClient, FerrumError, FerrumPushOutcome, FerrumTelemetryPayload,
    HEADER_FERRUM_ENTITY_PATH, HEADER_FERRUM_SIGNATURE, HEADER_FERRUM_TIMESTAMP,
    sign_ferrum_payload, verify_ferrum_signature,
};
use glpi_agent_rs::probes::{self, ListeningPort};
use glpi_agent_rs::spool::OfflineSpool;
use glpi_agent_rs::watchdog::{CertAlertSeverity, CertExpiringAlert};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

#[derive(Debug)]
struct CapturedRequest {
    request_line: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

/// Minimal async HTTP mock server that captures exact wire headers and raw body bytes.
async fn mock_ferrum_server(
    statuses: Vec<u16>,
) -> (String, tokio::task::JoinHandle<Vec<CapturedRequest>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "http://{}/api/v1/cmdb/ingest",
        listener.local_addr().unwrap()
    );
    let handle = tokio::spawn(async move {
        let mut captured = Vec::with_capacity(statuses.len());
        for status in statuses {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            let mut header_end = None;
            let mut content_length = 0usize;

            loop {
                let n = socket.read(&mut tmp).await.unwrap();
                buf.extend_from_slice(&tmp[..n]);
                if header_end.is_none()
                    && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                {
                    header_end = Some(pos + 4);
                    let head_str = String::from_utf8_lossy(&buf[..pos]);
                    content_length = head_str
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .and_then(|v| v.trim().parse::<usize>().ok())
                        })
                        .unwrap_or(0);
                }
                if let Some(end) = header_end
                    && buf.len() >= end + content_length
                {
                    break;
                }
                if n == 0 {
                    break;
                }
            }

            let end = header_end.unwrap_or(buf.len());
            let head_str = String::from_utf8_lossy(&buf[..end.saturating_sub(4)]);
            let mut lines = head_str.lines();
            let request_line = lines.next().unwrap_or_default().to_string();
            let mut headers = HashMap::new();
            for line in lines {
                if let Some((k, v)) = line.split_once(':') {
                    headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                }
            }
            let body = buf[end..].to_vec();
            captured.push(CapturedRequest {
                request_line,
                headers,
                body,
            });

            let resp_body = r#"{"entity_path":"/root/corp/fr/","external_key":"prd-db-01.fr.corp.local","drift_kind":"InSync"}"#;
            let resp = format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                resp_body.len()
            );
            socket.write_all(resp.as_bytes()).await.unwrap();
        }
        captured
    });
    (url, handle)
}

fn sample_payload() -> FerrumTelemetryPayload {
    let snap = HostSnapshot {
        inventory: InventoryDocument {
            action: "inventory".into(),
            deviceid: "glpi-agent-rs-par-01".into(),
            itemtype: "Computer".into(),
            content: Content {
                hardware: Hardware {
                    name: "prd-db-01".into(),
                    memory: 131_072,
                },
                operatingsystem: OperatingSystem {
                    name: "Debian".into(),
                    version: "12.9".into(),
                    kernel_name: "linux".into(),
                    kernel_version: "6.1.0-28-amd64".into(),
                },
                cpus: vec![Cpu {
                    name: "AMD EPYC".into(),
                    core: 8,
                    thread: 16,
                }],
                memories: vec![],
                networks: vec![],
                drives: vec![],
                softwares: vec![],
                versionclient: format!("glpi-agent-rs_v{}", env!("CARGO_PKG_VERSION")),
            },
        },
        ips: vec!["10.10.1.10".into(), "10.10.1.10".into(), "10.10.1.2".into()],
        listening_ports: vec![
            ListeningPort {
                protocol: "tcp".into(),
                local_addr: "0.0.0.0".into(),
                port: 9100,
                uid: 0,
                inode: 1,
            },
            ListeningPort {
                protocol: "tcp".into(),
                local_addr: "0.0.0.0".into(),
                port: 5432,
                uid: 0,
                inode: 2,
            },
            ListeningPort {
                protocol: "tcp6".into(),
                local_addr: "::".into(),
                port: 5432,
                uid: 0,
                inode: 3,
            },
        ],
        services: vec![],
        alerts: Default::default(),
    };
    let storage = StorageSnapshot {
        devices: vec![BlockDevice {
            name: "nvme0n1".into(),
            model: Some("NVMe SSD".into()),
            size_bytes: 4 * 1024 * 1024 * 1024 * 1024,
            rotational: false,
            media_type: MediaType::Nvme,
            removable: false,
        }],
        mounts: vec![MountUsage {
            device: "/dev/nvme0n1p1".into(),
            mountpoint: "/".into(),
            filesystem: "ext4".into(),
            total_bytes: 500 * 1024 * 1024 * 1024,
            used_bytes: 125 * 1024 * 1024 * 1024,
            free_bytes: 375 * 1024 * 1024 * 1024,
            used_percent: 25.0,
            free_percent: 75.0,
            inodes_total: 10_000,
            inodes_used: 1_000,
            inodes_free: 9_000,
            inode_used_percent: 10.0,
            inode_pressure: false,
        }],
    };
    let runtime = RuntimeDetection {
        runtimes: vec![DetectedRuntime {
            name: "podman".into(),
            socket_path: "/run/podman/podman.sock".into(),
            rootless: false,
        }],
        in_container: false,
        container_engine: None,
    };
    let cert_alerts = vec![CertExpiringAlert {
        timestamp: 1_796_369_400,
        device_id: "glpi-agent-rs-par-01".into(),
        severity: CertAlertSeverity::Critical,
        cert_path: "/etc/ssl/pg.pem".into(),
        subject_cn: Some("prd-db-01.fr.corp.local".into()),
        not_after_unix: 1_796_715_000,
        days_remaining: 4,
        recommended_runbook: "tls_cert_rotation".into(),
    }];

    FerrumTelemetryPayload::from_parts(
        &snap,
        &storage,
        &runtime,
        &cert_alerts,
        Some("prd-db-01.fr.corp.local".into()),
        Some("SRV-FR-88412".into()),
        &["tier-0".into(), "postgres".into(), "tier-0".into()],
        1_796_369_400, // 2026-12-04T07:30:00Z
    )
}

#[test]
fn canonical_payload_matches_ferrum_cmdb_schema() {
    let payload = sample_payload();
    let json_val: serde_json::Value = serde_json::to_value(&payload).unwrap();
    let obj = json_val.as_object().unwrap();

    // Verify exact 15 canonical field names from ferrum-cmdb/src/ingest.rs
    let expected_keys = [
        "agent_id",
        "hostname",
        "fqdn",
        "serial",
        "os_name",
        "os_version",
        "cpu_cores",
        "memory_mb",
        "ip_addresses",
        "listening_ports",
        "storage_summary",
        "container_runtime",
        "cert_alerts",
        "tags",
        "observed_at",
    ];
    assert_eq!(obj.len(), expected_keys.len());
    for key in expected_keys {
        assert!(obj.contains_key(key), "missing field {key}");
    }

    assert_eq!(obj["agent_id"], "glpi-agent-rs-par-01");
    assert_eq!(obj["hostname"], "prd-db-01");
    assert_eq!(obj["fqdn"], "prd-db-01.fr.corp.local");
    assert_eq!(obj["serial"], "SRV-FR-88412");
    assert_eq!(obj["os_name"], "Debian");
    assert_eq!(obj["os_version"], "12.9");
    assert_eq!(obj["cpu_cores"], 16);
    assert_eq!(obj["memory_mb"], 131_072);
    assert_eq!(
        obj["ip_addresses"],
        serde_json::json!(["10.10.1.10", "10.10.1.2"])
    );
    assert_eq!(obj["listening_ports"], serde_json::json!([5432, 9100]));
    assert!(obj["storage_summary"].as_str().unwrap().contains("NVMe"));
    assert_eq!(obj["container_runtime"], "podman");
    assert_eq!(obj["cert_alerts"].as_array().unwrap().len(), 1);
    assert_eq!(obj["tags"], serde_json::json!(["postgres", "tier-0"]));
    assert_eq!(obj["observed_at"], "2026-12-04T07:30:00Z");
}

#[test]
fn hmac_signature_matches_ferrum_cmdb_signing_rule_byte_for_byte() {
    let secret = b"ferrum-shared-secret-key-2026";
    let payload = sample_payload();
    let raw_body = serde_json::to_vec(&payload).unwrap();
    let ts = 1_796_369_400i64;

    let sig = sign_ferrum_payload(secret, ts, &raw_body).unwrap();

    // Independent computation following ferrum-cmdb/src/ingest.rs:
    // HMAC-SHA256(secret, "{timestamp}.{raw_http_body}") -> lowercase hex
    let mut canonical = format!("{ts}.").into_bytes();
    canonical.extend_from_slice(&raw_body);
    let expected = hex::encode(hmac_sha256(secret, &canonical));
    assert_eq!(sig, expected);

    assert!(
        verify_ferrum_signature(
            secret,
            &ts.to_string(),
            &sig,
            &raw_body,
            ts + 10,
            FERRUM_MAX_SKEW_SECS
        )
        .is_ok()
    );
}

#[test]
fn tls_policy_enforced_for_ferrum_ingest_url_and_dual_mode_config() {
    let mut cfg = Config {
        ferrum: FerrumSection {
            enabled: true,
            ingest_url: Some("http://ferrum.corp.example/api/v1/cmdb/ingest".into()),
            hmac_secret: Secret::new("top-secret-ferrum-key"),
            entity_path: Some("/root/corp/fr/".into()),
            send_interval_secs: 60,
            tags: vec!["tier-0".into()],
        },
        ..Config::default()
    };
    // Non-loopback http:// rejected by tls_policy
    assert!(cfg.validate().is_err());

    // Allowed when allow_insecure_dev = true
    cfg.tls.allow_insecure_dev = true;
    assert!(cfg.validate().is_ok());

    // Reset allow_insecure_dev; https:// accepted alongside GLPI + WS (dual-mode!)
    cfg.tls.allow_insecure_dev = false;
    cfg.ferrum.ingest_url = Some("https://ferrum.corp.example/api/v1/cmdb/ingest".into());
    cfg.glpi.inventory_url = Some("https://glpi.corp.example/front/inventory.php".into());
    cfg.realtime.ws_url = Some("wss://rt.corp.example/agent".into());
    assert!(cfg.validate().is_ok());

    // Loopback http:// accepted without allow_insecure_dev
    cfg.ferrum.ingest_url = Some("http://127.0.0.1:8080/api/v1/cmdb/ingest".into());
    assert!(cfg.validate().is_ok());

    // Secret must never appear in Debug output
    let dbg = format!("{cfg:?}");
    assert!(!dbg.contains("top-secret-ferrum-key"));

    // Enabled without hmac_secret rejected
    cfg.ferrum.hmac_secret = Secret::default();
    assert!(cfg.validate().is_err());

    // Enabled without ingest_url rejected
    cfg.ferrum.hmac_secret = Secret::new("s");
    cfg.ferrum.ingest_url = None;
    assert!(cfg.validate().is_err());

    // TOML dual-mode round-trip load
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("dual-mode.toml");
    std::fs::write(
        &path,
        r#"
[glpi]
inventory_url = "https://glpi.example.org/front/inventory.php"
inventory_interval_secs = 3600

[realtime]
ws_url = "wss://rt.example.org/agent"

[agent]
token = "glpi-tok"
device_id = "dual-host-01"

[ferrum]
enabled = true
ingest_url = "https://ferrum.example.org/api/v1/cmdb/ingest"
hmac_secret = "ferrum-hmac-secret"
entity_path = "/root/corp/fr/"
send_interval_secs = 120
tags = ["postgres", "tier-0"]
"#,
    )
    .unwrap();
    let loaded = Config::load(Some(&path)).unwrap();
    assert!(loaded.ferrum.enabled);
    assert_eq!(
        loaded.ferrum.ingest_url.as_deref(),
        Some("https://ferrum.example.org/api/v1/cmdb/ingest")
    );
    assert_eq!(loaded.ferrum.hmac_secret.expose(), "ferrum-hmac-secret");
    assert_eq!(loaded.ferrum.entity_path.as_deref(), Some("/root/corp/fr/"));
    assert_eq!(loaded.ferrum.send_interval_secs, 120);
    assert_eq!(loaded.ferrum.tags, vec!["postgres", "tier-0"]);
    assert_eq!(
        loaded.glpi.inventory_url.as_deref(),
        Some("https://glpi.example.org/front/inventory.php")
    );
    assert_eq!(
        loaded.realtime.ws_url.as_deref(),
        Some("wss://rt.example.org/agent")
    );
}

#[tokio::test]
async fn http_round_trip_200_and_202_with_wire_signature_verification() {
    let secret = "e2e-ferrum-hmac-secret";
    let (url, server) = mock_ferrum_server(vec![200, 202]).await;
    let client =
        FerrumClient::new(&url, Secret::new(secret), Some("/root/corp/fr/".into())).unwrap();
    let payload = sample_payload();

    assert_eq!(client.send(&payload).await.unwrap(), 200);
    assert_eq!(client.send(&payload).await.unwrap(), 202);

    let reqs = server.await.unwrap();
    assert_eq!(reqs.len(), 2);

    let now = probes::now_unix_secs() as i64;
    for req in reqs {
        assert!(req.request_line.starts_with("POST /api/v1/cmdb/ingest "));
        assert_eq!(
            req.headers.get("content-type").map(String::as_str),
            Some("application/json")
        );
        assert_eq!(
            req.headers
                .get(&HEADER_FERRUM_ENTITY_PATH.to_ascii_lowercase())
                .map(String::as_str),
            Some("/root/corp/fr/")
        );

        let ts_hdr = req
            .headers
            .get(&HEADER_FERRUM_TIMESTAMP.to_ascii_lowercase())
            .expect("missing X-Ferrum-Agent-Timestamp");
        let sig_hdr = req
            .headers
            .get(&HEADER_FERRUM_SIGNATURE.to_ascii_lowercase())
            .expect("missing X-Ferrum-Agent-Signature");

        // Timestamp header must be decimal ASCII Unix epoch seconds within ±300s
        let ts_val: i64 = ts_hdr.parse().expect("timestamp must be integer");
        assert!((now - ts_val).abs() <= FERRUM_MAX_SKEW_SECS);

        // Signature must be 64-char lowercase hex matching exact wire bytes
        assert_eq!(sig_hdr.len(), 64);
        verify_ferrum_signature(
            secret.as_bytes(),
            ts_hdr,
            sig_hdr,
            &req.body,
            now,
            FERRUM_MAX_SKEW_SECS,
        )
        .expect("wire signature must verify against raw HTTP body");

        let parsed: FerrumTelemetryPayload = serde_json::from_slice(&req.body).unwrap();
        assert_eq!(parsed, payload);
    }
}

#[tokio::test]
async fn spools_on_401_403_500_and_flushes_fifo_on_recovery() {
    let secret = "spool-test-secret";
    // Sequence:
    // 1) 401 -> spooled (1 item)
    // 2) 403 -> flush attempt #1 gets 403 -> new item spooled (2 items)
    // 3) 500 -> flush attempt #1 gets 500 -> new item spooled (3 items)
    // 4) 200, 200, 200, 200 -> flushes all 3 spooled items FIFO + sends 4th payload!
    let (url, server) = mock_ferrum_server(vec![401, 403, 500, 200, 200, 200, 200]).await;
    let client = FerrumClient::new(&url, Secret::new(secret), None).unwrap();

    let dir = tempfile::tempdir().unwrap();
    let mut spool = OfflineSpool::with_disk(dir.path().to_path_buf(), 1024 * 1024).unwrap();

    let mut p1 = sample_payload();
    p1.hostname = "host-1".into();
    let mut p2 = sample_payload();
    p2.hostname = "host-2".into();
    let mut p3 = sample_payload();
    p3.hostname = "host-3".into();
    let mut p4 = sample_payload();
    p4.hostname = "host-4".into();

    // Direct send() returns HttpStatus error on 401/403/500
    assert!(matches!(
        client.send_with_spool(&p1, &mut spool).await,
        FerrumPushOutcome::Spooled {
            queued_items: 1,
            ..
        }
    ));
    assert!(matches!(
        client.send_with_spool(&p2, &mut spool).await,
        FerrumPushOutcome::Spooled {
            queued_items: 2,
            ..
        }
    ));
    assert!(matches!(
        client.send_with_spool(&p3, &mut spool).await,
        FerrumPushOutcome::Spooled {
            queued_items: 3,
            ..
        }
    ));
    assert_eq!(spool.len(), 3);

    // Recovery: flushes p1, p2, p3 FIFO and sends p4
    assert_eq!(
        client.send_with_spool(&p4, &mut spool).await,
        FerrumPushOutcome::Sent {
            status: 200,
            flushed: 3
        }
    );
    assert!(spool.is_empty());

    let reqs = server.await.unwrap();
    assert_eq!(reqs.len(), 7);
    let recovered_hostnames: Vec<String> = reqs[3..]
        .iter()
        .map(|r| {
            let p: FerrumTelemetryPayload = serde_json::from_slice(&r.body).unwrap();
            p.hostname
        })
        .collect();
    assert_eq!(
        recovered_hostnames,
        vec!["host-1", "host-2", "host-3", "host-4"]
    );
}

#[tokio::test]
async fn direct_send_reports_http_status_error() {
    let (url, server) = mock_ferrum_server(vec![401]).await;
    let client = FerrumClient::new(&url, Secret::new("wrong-secret"), None).unwrap();
    let err = client.send(&sample_payload()).await.unwrap_err();
    assert!(matches!(err, FerrumError::HttpStatus { status: 401, .. }));
    assert_eq!(server.await.unwrap().len(), 1);
}
