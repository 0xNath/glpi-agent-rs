use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use glpi_agent_rs::collectors::runtime::{
    detect_runtime_from_paths, parse_proc_net_udp, parse_proc_net_udp6,
};
use glpi_agent_rs::collectors::storage::{MediaType, MountStats, collect_storage_from_paths};
use glpi_agent_rs::config::{Config, Secret};
use glpi_agent_rs::metrics::{self, AgentMetrics};
use glpi_agent_rs::tls_policy::{TlsPolicyError, verify_cert_spki_pin};
use glpi_agent_rs::watchdog::{
    self, CertAlertSeverity, RUNBOOK_TLS_CERT_ROTATION, Watchdog, base64_encode,
    build_test_cert_pem,
};
use glpi_agent_rs::ws;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::Message;

const RSA_OID: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const EC_OID: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];

#[test]
fn storage_collector_sys_block_and_proc_mounts_fixture() {
    let dir = tempfile::tempdir().unwrap();
    let sys_block = dir.path().join("sys_block");
    let proc_mounts = dir.path().join("mounts");

    // NVMe + HDD devices
    let nvme = sys_block.join("nvme0n1");
    fs::create_dir_all(nvme.join("queue")).unwrap();
    fs::create_dir_all(nvme.join("device")).unwrap();
    fs::write(nvme.join("size"), "1000215216\n").unwrap();
    fs::write(nvme.join("queue/rotational"), "0\n").unwrap();
    fs::write(nvme.join("device/model"), "WD_BLACK SN850X\n").unwrap();

    let hdd = sys_block.join("sda");
    fs::create_dir_all(hdd.join("queue")).unwrap();
    fs::create_dir_all(hdd.join("device")).unwrap();
    fs::write(hdd.join("size"), "3907029168\n").unwrap();
    fs::write(hdd.join("queue/rotational"), "1\n").unwrap();
    fs::write(hdd.join("device/model"), "WDC WD20EFAX\n").unwrap();

    fs::write(
        &proc_mounts,
        "/dev/nvme0n1p1 / ext4 rw,relatime 0 0\n\
         /dev/sda1 /var/lib/glpi xfs rw,noatime 0 0\n\
         proc /proc proc rw 0 0\n",
    )
    .unwrap();

    let mut stats = BTreeMap::new();
    stats.insert(
        "/".to_string(),
        MountStats {
            total_bytes: 500_000_000_000,
            free_bytes: 40_000_000_000,
            available_bytes: 35_000_000_000,
            inodes_total: 100_000,
            inodes_free: 5_000,
        },
    );
    stats.insert(
        "/var/lib/glpi".to_string(),
        MountStats {
            total_bytes: 2_000_000_000_000,
            free_bytes: 1_500_000_000_000,
            available_bytes: 1_500_000_000_000,
            inodes_total: 500_000,
            inodes_free: 450_000,
        },
    );

    let snap = collect_storage_from_paths(&sys_block, &proc_mounts, &stats);
    assert_eq!(snap.devices.len(), 2);
    assert_eq!(snap.devices[0].media_type, MediaType::Nvme);
    assert_eq!(snap.devices[0].model.as_deref(), Some("WD_BLACK SN850X"));
    assert_eq!(snap.devices[1].media_type, MediaType::Hdd);
    assert!(snap.devices[1].rotational);

    assert_eq!(snap.mounts.len(), 2);
    let root = &snap.mounts[0];
    assert_eq!(root.mountpoint, "/");
    assert_eq!(root.used_percent, 92.0);
    assert_eq!(root.free_percent, 7.0);
    assert_eq!(root.inode_used_percent, 95.0);
    assert!(root.inode_pressure);

    let data = &snap.mounts[1];
    assert_eq!(data.mountpoint, "/var/lib/glpi");
    assert_eq!(data.used_percent, 25.0);
    assert!(!data.inode_pressure);
}

#[test]
fn udp_parsers_and_container_runtime_detector_integration() {
    let udp = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
    0: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 1001 2 0 0
    1: 00000000:00A1 00000000:0000 07 00000000:00000000 00:00000000 00000000   110        0 1002 2 0 0
";
    let udp6 = "\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops
    0: 00000000000000000000000000000000:0035 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00:00000000     0        0 2001 2 0 0
";
    let v4 = parse_proc_net_udp(udp);
    let v6 = parse_proc_net_udp6(udp6);
    assert_eq!(v4.len(), 2);
    assert_eq!(v4[0].port, 53);
    assert_eq!(v4[1].port, 161);
    assert_eq!(v6.len(), 1);
    assert_eq!(v6[0].protocol, "udp6");
    assert_eq!(v6[0].port, 53);

    let dir = tempfile::tempdir().unwrap();
    let docker_sock = dir.path().join("docker.sock");
    fs::write(&docker_sock, "").unwrap();
    let det = detect_runtime_from_paths(
        &[
            ("docker", docker_sock, false),
            ("podman", PathBuf::from("/nonexistent/podman.sock"), true),
        ],
        "12:memory:/kubepods/burstable/pod1234\n",
        false,
        false,
    );
    assert_eq!(det.runtimes.len(), 1);
    assert!(det.in_container);
    assert_eq!(det.container_engine.as_deref(), Some("kubernetes"));
    let tags = det.to_cmdb_tags();
    assert_eq!(tags["container.runtimes"], "docker");
    assert_eq!(tags["container.engine"], "kubernetes");
}

#[test]
fn tls_policy_rejects_insecure_non_loopback_and_mismatched_mtls() {
    let mut cfg = Config::default();
    cfg.realtime.ws_url = Some("ws://prod-rt.example.org/agent".into());
    assert!(cfg.validate().is_err());

    // Allowing insecure dev explicitly permits non-loopback ws://
    cfg.tls.allow_insecure_dev = true;
    assert!(cfg.validate().is_ok());

    // Reset to secure wss:// and test mTLS cert/key mismatch
    cfg.tls.allow_insecure_dev = false;
    cfg.realtime.ws_url = Some("wss://prod-rt.example.org/agent".into());

    let dir = tempfile::tempdir().unwrap();
    let cert_path = dir.path().join("client.crt");
    let ec_key_path = dir.path().join("client-ec.key");
    let rsa_key_path = dir.path().join("client-rsa.key");

    let cert_pem = build_test_cert_pem("agent.prod", "20260101000000Z", "20270101000000Z", RSA_OID);
    fs::write(&cert_path, &cert_pem).unwrap();
    fs::write(
        &ec_key_path,
        format!(
            "-----BEGIN EC PRIVATE KEY-----\n{}\n-----END EC PRIVATE KEY-----\n",
            base64_encode(&[0x30, 0x03, 0x02, 0x01, 0x01])
        ),
    )
    .unwrap();
    fs::write(
        &rsa_key_path,
        format!(
            "-----BEGIN RSA PRIVATE KEY-----\n{}\n-----END RSA PRIVATE KEY-----\n",
            base64_encode(&[0x30, 0x03, 0x02, 0x01, 0x00])
        ),
    )
    .unwrap();

    cfg.tls.client_cert_path = Some(cert_path.clone());
    cfg.tls.client_key_path = Some(ec_key_path);
    let err = cfg.validate().unwrap_err().to_string();
    assert!(err.contains("do not match"), "unexpected error: {err}");

    // Matching RSA pair + valid SPKI pin passes
    let blocks = watchdog::extract_pem_blocks(&cert_pem).unwrap();
    let info = watchdog::parse_x509_der(&blocks[0].1).unwrap();
    cfg.tls.client_key_path = Some(rsa_key_path);
    cfg.tls.spki_pins = vec![format!("sha256:{}", info.spki_sha256_hex())];
    assert!(cfg.validate().is_ok());
    assert!(verify_cert_spki_pin(&blocks[0].1, &cfg.tls.spki_pins).is_ok());

    // Wrong SPKI pin fails verification
    let other_pem = build_test_cert_pem("other.prod", "20260101000000Z", "20270101000000Z", EC_OID);
    let other_der = &watchdog::extract_pem_blocks(&other_pem).unwrap()[0].1;
    assert!(matches!(
        verify_cert_spki_pin(other_der, &cfg.tls.spki_pins),
        Err(TlsPolicyError::SpkiPinMismatch { .. })
    ));
}

#[test]
fn watchdog_pem_cert_expiry_windows_and_dedup() {
    let dir = tempfile::tempdir().unwrap();
    let cert_path = dir.path().join("service.pem");
    let pem = build_test_cert_pem(
        "glpi.prod.lan",
        "20260101000000Z",
        "20260601000000Z",
        RSA_OID,
    );
    fs::write(&cert_path, &pem).unwrap();
    let info = watchdog::parse_x509_file(&cert_path).unwrap();

    let mut wd = Watchdog::new(1800, 30, 7);
    let paths = vec![cert_path];

    // 15 days left -> Warning
    let a1 = wd.check_certificates("host-a", &paths, info.not_after_unix - 15 * 86_400);
    assert_eq!(a1.len(), 1);
    assert_eq!(a1[0].severity, CertAlertSeverity::Warning);
    assert_eq!(a1[0].recommended_runbook, RUNBOOK_TLS_CERT_ROTATION);

    // 5 minutes later -> deduplicated
    let a2 = wd.check_certificates("host-a", &paths, info.not_after_unix - 15 * 86_400 + 300);
    assert!(a2.is_empty());

    // 3 days left -> escalates to Critical immediately
    let a3 = wd.check_certificates("host-a", &paths, info.not_after_unix - 3 * 86_400);
    assert_eq!(a3.len(), 1);
    assert_eq!(a3[0].severity, CertAlertSeverity::Critical);
}

#[tokio::test]
async fn ws_emits_watchdog_cert_expiring_and_updates_prometheus_metrics() {
    let dir = tempfile::tempdir().unwrap();
    let expired_cert = dir.path().join("expired.pem");
    // Already expired in 2020 -> guaranteed `expired` alert
    let pem = build_test_cert_pem(
        "expired.local",
        "20190101000000Z",
        "20200101000000Z",
        RSA_OID,
    );
    fs::write(&expired_cert, &pem).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut cfg = Config::default();
    cfg.realtime.ws_url = Some(format!("ws://{}/agent", listener.local_addr().unwrap()));
    cfg.agent.device_id = "dev-v030".into();
    cfg.agent.token = Secret::new("tok-v030");
    cfg.telemetry.interval_secs = 60;
    cfg.watchdog.enabled = true;
    cfg.watchdog.interval_secs = 1;
    cfg.watchdog.cert_paths = vec![expired_cert];

    let (tx, rx) = tokio::sync::watch::channel(false);
    let m = AgentMetrics::new();
    let h = tokio::spawn(ws::run_with_metrics(cfg, rx, m.clone()));

    let (tcp, _) = listener.accept().await.unwrap();
    let mut s = tokio_tungstenite::accept_async(tcp).await.unwrap();

    // Receive register, send welcome
    let reg_raw = tokio::time::timeout(Duration::from_secs(5), s.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(matches!(reg_raw, Message::Text(_)));
    s.send(Message::text(json!({"type":"welcome","v":1}).to_string()))
        .await
        .unwrap();

    // Wait for `alert.cert_expiring` frame
    let alert_frame: Value = loop {
        let frame = tokio::time::timeout(Duration::from_secs(5), s.next())
            .await
            .expect("timeout waiting for alert.cert_expiring")
            .unwrap()
            .unwrap();
        if let Message::Text(t) = frame {
            let v: Value = serde_json::from_str(&t).unwrap();
            if v["type"] == "alert.cert_expiring" {
                break v;
            }
        }
    };
    assert_eq!(alert_frame["alert"]["severity"], "expired");
    assert_eq!(alert_frame["alert"]["subject_cn"], "expired.local");
    assert_eq!(
        alert_frame["alert"]["recommended_runbook"],
        RUNBOOK_TLS_CERT_ROTATION
    );

    // Record RTT + spool + diff metrics and verify `/metrics` HTTP endpoint
    m.observe_ws_rtt_ms(18.4);
    m.set_spool_gauges(2, 2048);
    m.record_diff_event();

    let metrics_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let metrics_addr = metrics_listener.local_addr().unwrap();
    drop(metrics_listener);

    let (mtx, mrx) = tokio::sync::watch::channel(false);
    let m_addr_str = metrics_addr.to_string();
    let m_clone = m.clone();
    let m_server = tokio::spawn(async move {
        let _ = metrics::serve_metrics(&m_addr_str, m_clone, mrx).await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut conn = TcpStream::connect(metrics_addr).await.unwrap();
    conn.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut body = String::new();
    conn.read_to_string(&mut body).await.unwrap();

    assert!(body.contains("glpi_agent_ws_rtt_ms_bucket{le=\"25\"} 1"));
    assert!(body.contains("glpi_agent_ws_rtt_ms_count 1"));
    assert!(body.contains(
        "glpi_agent_watchdog_alerts_total{kind=\"cert_expiring\",severity=\"expired\"} 1"
    ));
    assert!(body.contains("glpi_agent_spool_depth_bytes 2048"));
    assert!(body.contains("glpi_agent_diff_events_total 1"));

    let _ = mtx.send(true);
    let _ = tx.send(true);
    let _ = m_server.await;
    h.abort();
}
