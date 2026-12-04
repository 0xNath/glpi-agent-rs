//! Local Prometheus text-format metrics renderer and optional loopback `/metrics` server.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

/// Cumulative histogram upper bounds (in milliseconds) for WebSocket heartbeat RTT.
pub const WS_RTT_BUCKETS_MS: [f64; 10] = [
    1.0, 5.0, 10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1000.0, 2500.0,
];

/// Lock-free atomic (plus small label map) metrics registry for `glpi-agent-rs`.
#[derive(Debug, Default)]
pub struct AgentMetrics {
    pub inventory_sent_total: AtomicU64,
    pub inventory_errors_total: AtomicU64,
    pub ferrum_sent_total: AtomicU64,
    pub ferrum_errors_total: AtomicU64,
    pub ferrum_spooled_total: AtomicU64,
    pub inventory_deltas_total: AtomicU64,
    pub diff_events_total: AtomicU64,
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
    /// Non-cumulative per-bucket counters for WebSocket RTT (cumulative computed at render time).
    ws_rtt_buckets: [AtomicU64; 10],
    ws_rtt_count: AtomicU64,
    /// Sum of observed RTTs in microseconds (rendered in milliseconds).
    ws_rtt_sum_us: AtomicU64,
    /// Counter per `(kind, severity)` for proactive watchdog alerts.
    watchdog_alerts: Mutex<BTreeMap<(String, String), u64>>,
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

    /// Records a WebSocket heartbeat round-trip latency sample in milliseconds.
    pub fn observe_ws_rtt_ms(&self, rtt_ms: f64) {
        let clamped = if rtt_ms.is_finite() && rtt_ms >= 0.0 {
            rtt_ms
        } else {
            0.0
        };
        for (idx, &bound) in WS_RTT_BUCKETS_MS.iter().enumerate() {
            if clamped <= bound {
                self.ws_rtt_buckets[idx].fetch_add(1, Ordering::Relaxed);
            }
        }
        self.ws_rtt_count.fetch_add(1, Ordering::Relaxed);
        let us = (clamped * 1000.0).round() as u64;
        self.ws_rtt_sum_us.fetch_add(us, Ordering::Relaxed);
    }

    /// Increments `glpi_agent_watchdog_alerts_total{kind,severity}`.
    pub fn record_watchdog_alert(&self, kind: &str, severity: &str) {
        if let Ok(mut map) = self.watchdog_alerts.lock() {
            *map.entry((kind.to_string(), severity.to_string()))
                .or_insert(0) += 1;
        }
    }

    /// Increments both `inventory_deltas_total` and `diff_events_total`.
    pub fn record_diff_event(&self) {
        self.inventory_deltas_total.fetch_add(1, Ordering::Relaxed);
        self.diff_events_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Renders all metrics in Prometheus text exposition format (0.0.4).
    pub fn render_prometheus(&self) -> String {
        let mut out = String::with_capacity(2048);
        let load1 = f64::from_bits(self.load1_bits.load(Ordering::Relaxed));
        let mem_pct = f64::from_bits(self.mem_used_percent_bits.load(Ordering::Relaxed));
        let spool_bytes = self.spool_queued_bytes.load(Ordering::Relaxed);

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
            "glpi_agent_ferrum_sent_total",
            "Total native Ferrum CMDB telemetry payloads successfully sent.",
            self.ferrum_sent_total.load(Ordering::Relaxed),
        );
        push_counter(
            &mut out,
            "glpi_agent_ferrum_errors_total",
            "Total native Ferrum CMDB telemetry transmission errors.",
            self.ferrum_errors_total.load(Ordering::Relaxed),
        );
        push_counter(
            &mut out,
            "glpi_agent_ferrum_spooled_total",
            "Total native Ferrum CMDB telemetry payloads queued in offline spool.",
            self.ferrum_spooled_total.load(Ordering::Relaxed),
        );
        push_counter(
            &mut out,
            "glpi_agent_inventory_deltas_total",
            "Total incremental inventory.delta events emitted.",
            self.inventory_deltas_total.load(Ordering::Relaxed),
        );
        push_counter(
            &mut out,
            "glpi_agent_diff_events_total",
            "Total inventory diff events emitted to the realtime stream.",
            self.diff_events_total.load(Ordering::Relaxed),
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

        // WebSocket heartbeat RTT histogram
        let rtt_count = self.ws_rtt_count.load(Ordering::Relaxed);
        let rtt_sum_ms = self.ws_rtt_sum_us.load(Ordering::Relaxed) as f64 / 1000.0;
        let _ = writeln!(
            out,
            "# HELP glpi_agent_ws_rtt_ms WebSocket heartbeat round-trip latency in milliseconds.\n\
             # TYPE glpi_agent_ws_rtt_ms histogram"
        );
        for (idx, &bound) in WS_RTT_BUCKETS_MS.iter().enumerate() {
            let count = self.ws_rtt_buckets[idx].load(Ordering::Relaxed);
            let _ = writeln!(out, "glpi_agent_ws_rtt_ms_bucket{{le=\"{bound}\"}} {count}");
        }
        let _ = writeln!(
            out,
            "glpi_agent_ws_rtt_ms_bucket{{le=\"+Inf\"}} {rtt_count}\n\
             glpi_agent_ws_rtt_ms_sum {rtt_sum_ms:.3}\n\
             glpi_agent_ws_rtt_ms_count {rtt_count}"
        );

        // Watchdog alerts counter by {kind, severity}
        let _ = writeln!(
            out,
            "# HELP glpi_agent_watchdog_alerts_total Total proactive watchdog alerts emitted by kind and severity.\n\
             # TYPE glpi_agent_watchdog_alerts_total counter"
        );
        if let Ok(map) = self.watchdog_alerts.lock() {
            for ((kind, severity), count) in map.iter() {
                let _ = writeln!(
                    out,
                    "glpi_agent_watchdog_alerts_total{{kind=\"{kind}\",severity=\"{severity}\"}} {count}"
                );
            }
        }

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
            spool_bytes,
        );
        push_gauge_u64(
            &mut out,
            "glpi_agent_spool_depth_bytes",
            "Current offline spool depth in bytes.",
            spool_bytes,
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
        m.record_diff_event();
        m.record_diff_event();
        m.probes_executed_total.fetch_add(5, Ordering::Relaxed);
        m.probes_rejected_total.fetch_add(1, Ordering::Relaxed);
        m.ws_connected.store(1, Ordering::Relaxed);
        m.set_spool_gauges(4, 512);
        m.set_telemetry_gauges(1.25, 64.5);
        m.observe_ws_rtt_ms(12.5);
        m.observe_ws_rtt_ms(120.0);
        m.record_watchdog_alert("cert_expiring", "critical");
        m.record_watchdog_alert("resource_pressure", "warning");

        let text = m.render_prometheus();
        assert!(text.contains("# TYPE glpi_agent_inventory_sent_total counter"));
        assert!(text.contains("glpi_agent_inventory_sent_total 3"));
        assert!(text.contains("glpi_agent_inventory_deltas_total 2"));
        assert!(text.contains("glpi_agent_diff_events_total 2"));
        assert!(text.contains("glpi_agent_probes_executed_total 5"));
        assert!(text.contains("glpi_agent_probes_rejected_total 1"));
        assert!(text.contains("glpi_agent_ws_connected 1"));
        assert!(text.contains("glpi_agent_spool_queued_items 4"));
        assert!(text.contains("glpi_agent_spool_queued_bytes 512"));
        assert!(text.contains("glpi_agent_spool_depth_bytes 512"));
        assert!(text.contains("glpi_agent_ws_rtt_ms_bucket{le=\"25\"} 1"));
        assert!(text.contains("glpi_agent_ws_rtt_ms_bucket{le=\"250\"} 2"));
        assert!(text.contains("glpi_agent_ws_rtt_ms_bucket{le=\"+Inf\"} 2"));
        assert!(text.contains("glpi_agent_ws_rtt_ms_count 2"));
        assert!(text.contains(
            "glpi_agent_watchdog_alerts_total{kind=\"cert_expiring\",severity=\"critical\"} 1"
        ));
        assert!(text.contains(
            "glpi_agent_watchdog_alerts_total{kind=\"resource_pressure\",severity=\"warning\"} 1"
        ));
        assert!(text.contains("glpi_agent_load1 1.25"));
        assert!(text.contains("glpi_agent_mem_used_percent 64.50"));
    }
}
