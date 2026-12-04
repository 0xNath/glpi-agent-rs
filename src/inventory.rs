//! GLPI native inventory HTTP client with retry and backoff.

use std::time::Duration;

use crate::collector::InventoryDocument;
use crate::config::Secret;

#[derive(Debug, thiserror::Error)]
pub enum InventoryError {
    #[error("HTTP client: {0}")]
    Client(String),
    #[error("GLPI rejected the inventory: HTTP {0}")]
    Rejected(u16),
    #[error("inventory failed after {attempts} attempts: {last}")]
    Exhausted { attempts: u32, last: String },
}

pub struct InventoryClient {
    http: reqwest::Client,
    url: String,
    token: Secret,
    attempts: u32,
    base_delay: Duration,
}

pub fn user_agent() -> String {
    format!("glpi-agent-rs/{}", env!("CARGO_PKG_VERSION"))
}

impl InventoryClient {
    pub fn new(
        url: &str,
        token: Secret,
        attempts: u32,
        base_delay: Duration,
    ) -> Result<Self, InventoryError> {
        let http = reqwest::Client::builder()
            .user_agent(user_agent())
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| InventoryError::Client(e.to_string()))?;
        Ok(Self {
            http,
            url: url.to_string(),
            token,
            attempts: attempts.max(1),
            base_delay,
        })
    }

    /// POSTs the inventory; retries network errors and 5xx with exponential backoff,
    /// fails at once on 4xx.
    pub async fn send(&self, doc: &InventoryDocument) -> Result<u16, InventoryError> {
        let mut last = String::new();
        for attempt in 0..self.attempts {
            if attempt > 0 {
                tokio::time::sleep(self.base_delay * 2u32.pow(attempt - 1)).await;
            }
            let mut req = self
                .http
                .post(&self.url)
                .header("Content-Type", "application/json")
                .json(doc);
            if !self.token.is_empty() {
                req = req.bearer_auth(self.token.expose());
            }
            match req.send().await {
                Ok(r) if r.status().is_success() => return Ok(r.status().as_u16()),
                Ok(r) if r.status().is_client_error() => {
                    return Err(InventoryError::Rejected(r.status().as_u16()));
                }
                Ok(r) => last = format!("HTTP {}", r.status().as_u16()),
                Err(e) => last = e.without_url().to_string(),
            }
            tracing::warn!(attempt = attempt + 1, error = %last, "inventory attempt failed");
        }
        Err(InventoryError::Exhausted {
            attempts: self.attempts,
            last,
        })
    }
}
