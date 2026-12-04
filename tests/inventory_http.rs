use std::time::Duration;

use glpi_agent_rs::collector::collect_inventory;
use glpi_agent_rs::config::Secret;
use glpi_agent_rs::inventory::{InventoryClient, InventoryError};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Minimal HTTP server: answers each request with the next status, returns raw requests.
async fn mock(statuses: Vec<u16>) -> (String, tokio::task::JoinHandle<Vec<String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "http://{}/front/inventory.php",
        listener.local_addr().unwrap()
    );
    let h = tokio::spawn(async move {
        let mut seen = vec![];
        for status in statuses {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut tmp = [0u8; 4096];
            loop {
                let n = s.read(&mut tmp).await.unwrap();
                buf.extend_from_slice(&tmp[..n]);
                let text = String::from_utf8_lossy(&buf).to_string();
                if let Some((head, body)) = text.split_once("\r\n\r\n") {
                    let len = head
                        .lines()
                        .find_map(|l| {
                            l.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .map(|v| v.trim().parse::<usize>().unwrap())
                        })
                        .unwrap_or(0);
                    if body.len() >= len {
                        break;
                    }
                }
                if n == 0 {
                    break;
                }
            }
            seen.push(String::from_utf8_lossy(&buf).to_string());
            let resp = format!(
                "HTTP/1.1 {status} X\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
            );
            s.write_all(resp.as_bytes()).await.unwrap();
        }
        seen
    });
    (url, h)
}

#[tokio::test]
async fn posts_native_inventory() {
    let (url, h) = mock(vec![200]).await;
    let c = InventoryClient::new(&url, Secret::new("tok"), 3, Duration::from_millis(10)).unwrap();
    let doc = collect_inventory("dev1");
    assert_eq!(c.send(&doc).await.unwrap(), 200);
    let req = h.await.unwrap().remove(0);
    let lower = req.to_ascii_lowercase();
    assert!(req.starts_with("POST /front/inventory.php"));
    assert!(lower.contains(&format!(
        "user-agent: glpi-agent-rs/{}",
        env!("CARGO_PKG_VERSION")
    )));
    assert!(lower.contains("content-type: application/json"));
    let body: serde_json::Value =
        serde_json::from_str(req.split_once("\r\n\r\n").unwrap().1).unwrap();
    assert_eq!(body["action"], "inventory");
    assert_eq!(body["deviceid"], "dev1");
    assert_eq!(body["itemtype"], "Computer");
}

#[tokio::test]
async fn retries_on_5xx_then_succeeds() {
    let (url, h) = mock(vec![503, 502, 200]).await;
    let c = InventoryClient::new(&url, Secret::default(), 5, Duration::from_millis(5)).unwrap();
    assert_eq!(c.send(&collect_inventory("d")).await.unwrap(), 200);
    assert_eq!(h.await.unwrap().len(), 3);
}

#[tokio::test]
async fn client_error_is_not_retried() {
    let (url, h) = mock(vec![403]).await;
    let c = InventoryClient::new(&url, Secret::default(), 5, Duration::from_millis(5)).unwrap();
    let err = c.send(&collect_inventory("d")).await.unwrap_err();
    assert!(matches!(err, InventoryError::Rejected(403)));
    assert_eq!(h.await.unwrap().len(), 1);
}
