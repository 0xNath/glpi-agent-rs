use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use glpi_agent_rs::config::{Config, Secret};
use glpi_agent_rs::ws;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio_tungstenite::tungstenite::Message;

type Server = tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>;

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

async fn next_of_type(s: &mut Server, ty: &str) -> Value {
    loop {
        let v = next_json(s).await;
        if v["type"] == ty {
            return v;
        }
    }
}

async fn command(s: &mut Server, cmd: Value) -> Value {
    s.send(Message::text(cmd.to_string())).await.unwrap();
    loop {
        let v = next_json(s).await;
        if v["type"] == "reply" && v["id"] == cmd["id"] {
            return v;
        }
    }
}

fn config(url: String, load_max: f64, mem_max: f64) -> Config {
    let mut c = Config::default();
    c.realtime.ws_url = Some(url);
    c.agent.token = Secret::new("secret-token");
    c.agent.device_id = "dev-ws".into();
    c.telemetry.interval_secs = 1;
    c.thresholds.load1_max = load_max;
    c.thresholds.mem_used_percent_max = mem_max;
    c.services.allowed = vec!["definitely-allowed".into()];
    c
}

async fn start(
    cfg: Config,
) -> (
    Server,
    tokio::task::JoinHandle<()>,
    tokio::sync::watch::Sender<bool>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut cfg = cfg;
    cfg.realtime.ws_url = Some(format!("ws://{}/agent", listener.local_addr().unwrap()));
    let (tx, rx) = tokio::sync::watch::channel(false);
    let h = tokio::spawn(ws::run(cfg, rx));
    let (tcp, _) = listener.accept().await.unwrap();
    let mut s = tokio_tungstenite::accept_async(tcp).await.unwrap();
    let reg = next_json(&mut s).await;
    assert_eq!(reg["type"], "register");
    assert_eq!(reg["v"], 1);
    assert_eq!(reg["device_id"], "dev-ws");
    assert_eq!(reg["token"], "secret-token");
    assert!(
        reg["capabilities"]
            .as_array()
            .unwrap()
            .contains(&json!("drift_check"))
    );
    s.send(Message::text(json!({"type":"welcome","v":1}).to_string()))
        .await
        .unwrap();
    (s, h, tx)
}

#[tokio::test]
async fn register_telemetry_and_ping() {
    let (mut s, h, _tx) = start(config(String::new(), 1e9, 101.0)).await;
    let t = next_of_type(&mut s, "telemetry").await;
    assert_eq!(t["device_id"], "dev-ws");
    assert!(t["sample"]["mem_total_kb"].is_number());
    assert_eq!(t["sample"]["alerts"]["memory_high"], false);
    s.send(Message::text(json!({"type":"ping","v":1}).to_string()))
        .await
        .unwrap();
    assert_eq!(next_of_type(&mut s, "pong").await["v"], 1);
    h.abort();
}

#[tokio::test]
async fn threshold_breach_sends_alert() {
    // Memory threshold 0 %: always breached.
    let (mut s, h, _tx) = start(config(String::new(), 1e9, -1.0)).await;
    let a = next_of_type(&mut s, "alert").await;
    assert_eq!(a["alerts"]["memory_high"], true);
    assert_eq!(a["alerts"]["load_high"], false);
    h.abort();
}

#[tokio::test]
async fn commands_are_answered_and_restricted() {
    let (mut s, h, _tx) = start(config(String::new(), 1e9, 101.0)).await;

    let r = command(
        &mut s,
        json!({"type":"command","v":1,"id":"a","kind":"telemetry_snapshot"}),
    )
    .await;
    assert_eq!(r["ok"], true);
    assert!(r["result"]["sample"]["uptime_secs"].is_number());

    let r = command(
        &mut s,
        json!({"type":"command","v":1,"id":"b","kind":"drift_check"}),
    )
    .await;
    let hash = r["result"]["hash"].as_str().unwrap().to_string();
    assert_eq!(hash.len(), 64);
    assert!(r["result"]["drifted"].is_null());

    let r = command(
        &mut s,
        json!({"type":"command","v":1,"id":"c","kind":"drift_check","baseline":"0000"}),
    )
    .await;
    assert_eq!(r["result"]["drifted"], true);
    let r = command(
        &mut s,
        json!({"type":"command","v":1,"id":"d","kind":"drift_check","baseline":hash}),
    )
    .await;
    assert_eq!(r["result"]["drifted"], false);

    let r = command(
        &mut s,
        json!({"type":"command","v":1,"id":"e","kind":"inventory_now"}),
    )
    .await;
    assert_eq!(r["result"]["inventory"]["action"], "inventory");

    // Allowed name: answered (not running here); not allowlisted: rejected.
    let r = command(
        &mut s,
        json!({"type":"command","v":1,"id":"f","kind":"service_check","service":"definitely-allowed"}),
    )
    .await;
    assert_eq!(r["ok"], true);
    assert_eq!(r["result"]["running"], false);
    let r = command(
        &mut s,
        json!({"type":"command","v":1,"id":"g","kind":"service_check","service":"sshd"}),
    )
    .await;
    assert_eq!(r["ok"], false);
    assert_eq!(r["error"], "service_not_allowed");

    // No shell: unknown kinds are refused.
    let r = command(
        &mut s,
        json!({"type":"command","v":1,"id":"h","kind":"exec","command":"id"}),
    )
    .await;
    assert_eq!(r["ok"], false);
    assert_eq!(r["error"], "unsupported_command");
    h.abort();
}
