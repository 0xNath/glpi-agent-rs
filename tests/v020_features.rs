use std::sync::atomic::Ordering;
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use glpi_agent_rs::cmdb_snapshot::{
    self, CmdbDriftSnapshot, DEFAULT_MAX_SKEW_SECS, HEADER_SIGNATURE, HEADER_TIMESTAMP,
};
use glpi_agent_rs::config::{Config, Secret};
use glpi_agent_rs::diff::{self, ChangeCategory, ChangeOp, HostSnapshot};
use glpi_agent_rs::metrics::{self, AgentMetrics};
use glpi_agent_rs::probes::ListeningPort;
use glpi_agent_rs::spool::OfflineSpool;
use glpi_agent_rs::ws;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::Message;

type Server = tokio_tungstenite::WebSocketStream<TcpStream>;

async fn next_json(s: &mut Server) -> Value {
    loop {
        let m = tokio::time::timeout(Duration::from_secs(10), s.next())
            .await
            .expect("timeout")
            .expect("closed")
            .expect("error");
        if let Message::Text(t) = m {
            return serde_json::from_str(&t).unwrap();
        }
    }
}

async fn send_command_expect_reply_and_audit(s: &mut Server, cmd: Value) -> (Value, Value) {
    s.send(Message::text(cmd.to_string())).await.unwrap();
    let mut reply = None;
    let mut audit = None;
    while reply.is_none() || audit.is_none() {
        let v = next_json(s).await;
        if v["type"] == "reply" && v["id"] == cmd["id"] {
            reply = Some(v);
        } else if v["type"] == "probe_audit" && v["event"]["request_id"] == cmd["id"] {
            audit = Some(v);
        }
    }
    (reply.unwrap(), audit.unwrap())
}

#[tokio::test]
async fn extended_probes_audit_and_rate_limiting_over_ws() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut cfg = Config::default();
    cfg.realtime.ws_url = Some(format!("ws://{}/agent", listener.local_addr().unwrap()));
    cfg.agent.device_id = "dev-v020".into();
    cfg.agent.token = Secret::new("tok-v020");
    cfg.telemetry.interval_secs = 60;
    cfg.services.allowed = vec!["definitely-allowed".into()];
    cfg.probes.rate_limit_burst = 6;
    cfg.probes.rate_limit_per_sec = 0.01;
    cfg.probes.top_processes_max = 5;

    let (tx, rx) = tokio::sync::watch::channel(false);
    let agent_metrics = AgentMetrics::new();
    let h = tokio::spawn(ws::run_with_metrics(cfg, rx, agent_metrics.clone()));

    let (tcp, _) = listener.accept().await.unwrap();
    let mut s = tokio_tungstenite::accept_async(tcp).await.unwrap();

    let reg = next_json(&mut s).await;
    assert_eq!(reg["type"], "register");
    let caps = reg["capabilities"].as_array().unwrap();
    for expected in [
        "health_summary",
        "listening_ports",
        "service_status",
        "network_interfaces",
        "top_processes",
    ] {
        assert!(caps.contains(&json!(expected)), "missing cap {expected}");
    }
    s.send(Message::text(json!({"type":"welcome","v":1}).to_string()))
        .await
        .unwrap();

    // 1. health_summary
    let (r, a) = send_command_expect_reply_and_audit(
        &mut s,
        json!({"type":"command","v":1,"id":"p1","kind":"health_summary"}),
    )
    .await;
    assert_eq!(r["ok"], true);
    assert!(r["result"]["health"]["mem_total_kb"].is_number());
    assert_eq!(a["event"]["outcome"], "allowed");

    // 2. listening_ports
    let (r, a) = send_command_expect_reply_and_audit(
        &mut s,
        json!({"type":"command","v":1,"id":"p2","kind":"listening_ports"}),
    )
    .await;
    assert_eq!(r["ok"], true);
    assert!(r["result"]["ports"].is_array());
    assert_eq!(a["event"]["outcome"], "allowed");

    // 3. service_status (valid + allowlisted)
    let (r, a) = send_command_expect_reply_and_audit(
        &mut s,
        json!({"type":"command","v":1,"id":"p3","kind":"service_status","service":"definitely-allowed"}),
    )
    .await;
    assert_eq!(r["ok"], true);
    assert_eq!(r["result"]["service"]["name"], "definitely-allowed");
    assert_eq!(a["event"]["outcome"], "allowed");

    // 4. service_status (injection attempt rejected)
    let (r, a) = send_command_expect_reply_and_audit(
        &mut s,
        json!({"type":"command","v":1,"id":"p4","kind":"service_status","service":"sshd;cat /etc/shadow"}),
    )
    .await;
    assert_eq!(r["ok"], false);
    assert_eq!(r["error"], "invalid_service_name");
    assert_eq!(a["event"]["outcome"], "rejected");

    // 5. network_interfaces
    let (r, _) = send_command_expect_reply_and_audit(
        &mut s,
        json!({"type":"command","v":1,"id":"p5","kind":"network_interfaces"}),
    )
    .await;
    assert_eq!(r["ok"], true);
    assert!(r["result"]["interfaces"].is_array());

    // 6. top_processes (bounded by config.probes.top_processes_max = 5)
    let (r, _) = send_command_expect_reply_and_audit(
        &mut s,
        json!({"type":"command","v":1,"id":"p6","kind":"top_processes","limit":50}),
    )
    .await;
    assert_eq!(r["ok"], true);
    assert!(r["result"]["processes"].as_array().unwrap().len() <= 5);

    // 7. 7th command exceeds burst=6 -> rate_limited
    let (r, a) = send_command_expect_reply_and_audit(
        &mut s,
        json!({"type":"command","v":1,"id":"p7","kind":"health_summary"}),
    )
    .await;
    assert_eq!(r["ok"], false);
    assert_eq!(r["error"], "rate_limited");
    assert_eq!(a["event"]["outcome"], "rate_limited");

    assert_eq!(
        agent_metrics.probes_executed_total.load(Ordering::Relaxed),
        5
    );
    assert_eq!(
        agent_metrics.probes_rejected_total.load(Ordering::Relaxed),
        1
    );
    assert_eq!(
        agent_metrics
            .probes_rate_limited_total
            .load(Ordering::Relaxed),
        1
    );

    let _ = tx.send(true);
    h.abort();
}

#[tokio::test]
async fn disk_spool_flushes_fifo_on_ws_welcome() {
    let dir = tempfile::tempdir().unwrap();
    {
        let mut spool = OfflineSpool::with_disk(dir.path().to_path_buf(), 8192).unwrap();
        spool.push(json!({"type":"pong","v":1,"seq":1}).to_string());
        spool.push(json!({"type":"pong","v":1,"seq":2}).to_string());
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut cfg = Config::default();
    cfg.realtime.ws_url = Some(format!("ws://{}/agent", listener.local_addr().unwrap()));
    cfg.agent.device_id = "dev-spool".into();
    cfg.telemetry.interval_secs = 60;
    cfg.spool.dir = Some(dir.path().to_path_buf());
    cfg.spool.max_bytes = 8192;

    let (tx, rx) = tokio::sync::watch::channel(false);
    let m = AgentMetrics::new();
    let h = tokio::spawn(ws::run_with_metrics(cfg, rx, m.clone()));

    let (tcp, _) = listener.accept().await.unwrap();
    let mut s = tokio_tungstenite::accept_async(tcp).await.unwrap();
    let reg = next_json(&mut s).await;
    assert_eq!(reg["type"], "register");
    s.send(Message::text(json!({"type":"welcome","v":1}).to_string()))
        .await
        .unwrap();

    // Expect the 2 spooled frames in strict FIFO order right after welcome.
    let f1 = next_json(&mut s).await;
    let f2 = next_json(&mut s).await;
    assert_eq!(f1["seq"], 1);
    assert_eq!(f2["seq"], 2);
    assert_eq!(m.spool_flushed_total.load(Ordering::Relaxed), 2);
    assert_eq!(m.spool_queued_items.load(Ordering::Relaxed), 0);

    let _ = tx.send(true);
    h.abort();
}

#[tokio::test]
async fn prometheus_metrics_http_endpoint() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);

    let m = AgentMetrics::new();
    m.inventory_sent_total.fetch_add(7, Ordering::Relaxed);
    let (tx, rx) = tokio::sync::watch::channel(false);
    let addr_str = addr.to_string();
    let server = tokio::spawn(async move {
        let _ = metrics::serve_metrics(&addr_str, m, rx).await;
    });

    // Give the listener a brief moment to bind.
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut conn = TcpStream::connect(addr).await.unwrap();
    conn.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut resp = String::new();
    conn.read_to_string(&mut resp).await.unwrap();
    assert!(resp.starts_with("HTTP/1.1 200 OK"));
    assert!(resp.contains("glpi_agent_inventory_sent_total 7"));

    let mut conn404 = TcpStream::connect(addr).await.unwrap();
    conn404
        .write_all(b"GET /other HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut resp404 = String::new();
    conn404.read_to_string(&mut resp404).await.unwrap();
    assert!(resp404.starts_with("HTTP/1.1 404 Not Found"));

    let _ = tx.send(true);
    let _ = server.await;
}

#[test]
fn cmdb_snapshot_and_inventory_delta_integration() {
    let mut cfg = Config::default();
    cfg.agent.device_id = "app-node-1".into();
    cfg.cmdb_drift.tags.insert("tier".into(), "backend".into());

    let snap_a = HostSnapshot::collect(&cfg);
    let mut snap_b = snap_a.clone();
    snap_b.listening_ports.push(ListeningPort {
        protocol: "tcp".into(),
        local_addr: "0.0.0.0".into(),
        port: 65432,
        uid: 0,
        inode: 42,
    });

    let delta = diff::compute_diff(&snap_a, &snap_b);
    assert!(!delta.is_empty());
    assert_eq!(delta.event, "inventory.delta");
    assert!(delta.changes.iter().any(|c| {
        c.category == ChangeCategory::Ports
            && c.op == ChangeOp::Added
            && c.field == "tcp:0.0.0.0:65432"
    }));

    let cmdb = CmdbDriftSnapshot::from_host_snapshot(&snap_b, cfg.cmdb_drift.tags.clone());
    let ts = 1_760_000_000;
    let secret = b"integration-secret";
    let signed = cmdb_snapshot::sign_snapshot(&cmdb, secret, ts).unwrap();
    let headers = signed.headers();
    assert_eq!(headers[0].0, HEADER_SIGNATURE);
    assert_eq!(headers[1].0, HEADER_TIMESTAMP);
    assert!(
        cmdb_snapshot::verify_signed_snapshot(
            &signed.payload,
            signed.timestamp,
            &signed.signature,
            secret,
            ts + 5,
            DEFAULT_MAX_SKEW_SECS
        )
        .is_ok()
    );
}
