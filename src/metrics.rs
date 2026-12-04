//! Local Prometheus text-format metrics renderer and optional loopback `/metrics` server.

use std::fmt::Write as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

/// Lock-free atomic metrics registry for `glpi-agent-rs`.
#[derive(Debug, Default)]
pub struct AgentMetrics {
    pub inventory_sent_total: AtomicU64,
    pub inventory_errors_total: AtomicU64,
    pub inventory_deltas_total: AtomicU64,
    pub ws_reconnects_total: AtomicU64,
    pub ws_connected: AtomicU64,
    pub probes_executed_total: AtomicU64,
    pub probes_rejected_total: AtomicU64,
    pub probes_rate_limited_total: AtomicU64,
    pub spool_queued_items: AtomicU64,
    pub spool_queued_bytes: AtomicU64,
    pub spool_dropped_total: AtomicU64,
    pub spool_flushed_total: AtomicU64,
    /// Stored as `f64::to_bits()`.
    load1_bits: AtomicU64,
    /// Stored as `f64::to_bits()`.
    mem_used_percent_bits: AtomicU64,
}

impl AgentMetrics {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn set_telemetry_gauges(&self, load1: f64, mem_used_percent: f64) {
        self.load1_bits.store(load1.to_bits(), Ordering::Relaxed);
        self.mem_used_percent_bits
            .store(mem_used_percent.to_bits(), Ordering::Relaxed);
    }

    pub fn set_spool_gauges(&self, items: usize, bytes: usize) {
        self.spool_queued_items
            .store(items as u64, Ordering::Relaxed);
        self.spool_queued_bytes
            .store(bytes as u64, Ordering::Relaxed);
    }

    /// Renders all metrics in Prometheus text exposition format (0.0.4).
    pub fn render_prometheus(&self) -> String {
        let mut out = String::with_capacity(1024);
        let load1 = f64::from_bits(self.load1_bits.load(Ordering::Relaxed));
        let mem_pct = f64::from_bits(self.mem_used_percent_bits.load(Ordering::Relaxed));

        let _ = writeln!(
            out,
            "# HELP glpi_agent_info Agent version information.\n\
             # TYPE glpi_agent_info gauge\n\
             glpi_agent_info{{version=\"{}\"}} 1",
            env!("CARGO_PKG_VERSION")
        );
        push_counter(
            &mut out,
            "glpi_agent_inventory_sent_total",
            "Total GLPI native inventories successfully sent.",
            self.inventory_sent_total.load(Ordering::Relaxed),
        );
        push_counter(
            &mut out,
            "glpi_agent_inventory_errors_total",
            "Total GLPI inventory transmission errors.",
            self.inventory_errors_total.load(Ordering::Relaxed),
        );
        push_counter(
            &mut out,
            "glpi_agent_inventory_deltas_total",
            "Total incremental inventory.delta events emitted.",
            self.inventory_deltas_total.load(Ordering::Relaxed),
        );
        push_counter(
            &mut out,
            "glpi_agent_ws_reconnects_total",
            "Total WebSocket reconnection attempts.",
            self.ws_reconnects_total.load(Ordering::Relaxed),
        );
        push_gauge_u64(
            &mut out,
            "glpi_agent_ws_connected",
            "Whether the WebSocket link is currently connected and welcomed (1 or 0).",
            self.ws_connected.load(Ordering::Relaxed),
        );
        push_counter(
            &mut out,
            "glpi_agent_probes_executed_total",
            "Total allowlisted remote probes executed.",
            self.probes_executed_total.load(Ordering::Relaxed),
        );
        push_counter(
            &mut out,
            "glpi_agent_probes_rejected_total",
            "Total remote probe requests rejected by allowlist or validation.",
            self.probes_rejected_total.load(Ordering::Relaxed),
        );
        push_counter(
            &mut out,
            "glpi_agent_probes_rate_limited_total",
            "Total remote probe requests rejected by token bucket rate limiter.",
            self.probes_rate_limited_total.load(Ordering::Relaxed),
        );
        push_gauge_u64(
            &mut out,
            "glpi_agent_spool_queued_items",
            "Current number of frames queued in the offline spool.",
            self.spool_queued_items.load(Ordering::Relaxed),
        );
        push_gauge_u64(
            &mut out,
            "glpi_agent_spool_queued_bytes",
            "Current size in bytes of the offline spool.",
            self.spool_queued_bytes.load(Ordering::Relaxed),
        );
        push_counter(
            &mut out,
            "glpi_agent_spool_dropped_total",
            "Total offline spool frames dropped due to max_bytes cap.",
            self.spool_dropped_total.load(Ordering::Relaxed),
        );
        push_counter(
            &mut out,
            "glpi_agent_spool_flushed_total",
            "Total offline spool frames flushed on reconnect.",
            self.spool_flushed_total.load(Ordering::Relaxed),
        );
        let _ = writeln!(
            out,
            "# HELP glpi_agent_load1 Last observed 1-minute system load average.\n\
             # TYPE glpi_agent_load1 gauge\n\
             glpi_agent_load1 {load1:.2}"
        );
        let _ = writeln!(
            out,
            "# HELP glpi_agent_mem_used_percent Last observed memory usage percentage.\n\
             # TYPE glpi_agent_mem_used_percent gauge\n\
             glpi_agent_mem_used_percent {mem_pct:.2}"
        );
        out
    }
}

fn push_counter(out: &mut String, name: &str, help: &str, value: u64) {
    let _ = writeln!(
        out,
        "# HELP {name} {help}\n# TYPE {name} counter\n{name} {value}"
    );
}

fn push_gauge_u64(out: &mut String, name: &str, help: &str, value: u64) {
    let _ = writeln!(
        out,
        "# HELP {name} {help}\n# TYPE {name} gauge\n{name} {value}"
    );
}

/// Minimal read-only HTTP server exposing `GET /metrics` in Prometheus text format.
pub async fn serve_metrics(
    addr: &str,
    metrics: Arc<AgentMetrics>,
    mut shutdown: watch::Receiver<bool>,
) -> std::io::Result<()> {
    let listener = TcpListener::bind(addr).await?;
    tracing::info!(%addr, "Prometheus metrics endpoint listening");
    loop {
        tokio::select! {
            _ = shutdown.changed() => return Ok(()),
            accepted = listener.accept() => {
                let (mut stream, _) = accepted?;
                let m = Arc::clone(&metrics);
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let Ok(n) = stream.read(&mut buf).await else {
                        return;
                    };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    let response = if first_line.starts_with("GET /metrics") {
                        let body = m.render_prometheus();
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        )
                    } else {
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found\n".to_string()
                    };
                    let _ = stream.write_all(response.as_bytes()).await;
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_prometheus_exposition_format() {
        let m = AgentMetrics::new();
        m.inventory_sent_total.fetch_add(3, Ordering::Relaxed);
        m.inventory_deltas_total.fetch_add(2, Ordering::Relaxed);
        m.probes_executed_total.fetch_add(5, Ordering::Relaxed);
        m.probes_rejected_total.fetch_add(1, Ordering::Relaxed);
        m.ws_connected.store(1, Ordering::Relaxed);
        m.set_spool_gauges(4, 512);
        m.set_telemetry_gauges(1.25, 64.5);

        let text = m.render_prometheus();
        assert!(text.contains("# TYPE glpi_agent_inventory_sent_total counter"));
        assert!(text.contains("glpi_agent_inventory_sent_total 3"));
        assert!(text.contains("glpi_agent_inventory_deltas_total 2"));
        assert!(text.contains("glpi_agent_probes_executed_total 5"));
        assert!(text.contains("glpi_agent_probes_rejected_total 1"));
        assert!(text.contains("glpi_agent_ws_connected 1"));
        assert!(text.contains("glpi_agent_spool_queued_items 4"));
        assert!(text.contains("glpi_agent_spool_queued_bytes 512"));
        assert!(text.contains("glpi_agent_load1 1.25"));
        assert!(text.contains("glpi_agent_mem_used_percent 64.50"));
    }
}
