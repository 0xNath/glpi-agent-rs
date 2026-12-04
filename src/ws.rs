//! WebSocket client: register, push telemetry/alerts/`inventory.delta`, answer allowlisted
//! probes with rate-limiting & audit events, spool offline frames, and reconnect with
//! full-jitter exponential backoff.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use tokio::sync::watch;
use tokio_tungstenite::tungstenite::Message;

use crate::collector;
use crate::config::Config;
use crate::diff::{self, HostSnapshot};
use crate::metrics::AgentMetrics;
use crate::probes::{self, ProbeOutcome, TokenBucket};
use crate::protocol::{self, Incoming, Outgoing, PROTOCOL_VERSION};
use crate::spool::{self, OfflineSpool, SpoolPushOutcome};
use crate::watchdog::Watchdog;

/// Delay before reconnect attempt `attempt` (0-based): 1 s doubling to 60 s, plus up to
/// 25 % jitter derived from `jitter_seed` (any u64).
pub fn backoff_delay(attempt: u32, jitter_seed: u64) -> Duration {
    let base_ms = (1000u64 << attempt.min(6)).min(60_000);
    let jitter = jitter_seed % (base_ms / 4 + 1);
    Duration::from_millis(base_ms + jitter)
}

fn jitter_seed() -> u64 {
    let b = uuid::Uuid::new_v4().as_u128();
    b as u64
}

async fn send_raw<S>(sink: &mut S, text: String) -> anyhow::Result<()>
where
    S: futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error> + Unpin,
{
    sink.send(Message::text(text)).await?;
    Ok(())
}

async fn send<S>(sink: &mut S, msg: &Outgoing) -> anyhow::Result<()>
where
    S: futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error> + Unpin,
{
    send_raw(sink, serde_json::to_string(msg)?).await
}

fn enqueue_frame(spool: &mut OfflineSpool, metrics: &AgentMetrics, msg: &Outgoing) {
    if let Ok(text) = serde_json::to_string(msg) {
        match spool.push(text) {
            SpoolPushOutcome::Queued => {}
            SpoolPushOutcome::EvictedAndQueued { evicted } => {
                metrics
                    .spool_dropped_total
                    .fetch_add(evicted as u64, Ordering::Relaxed);
            }
            SpoolPushOutcome::TooLarge => {
                metrics.spool_dropped_total.fetch_add(1, Ordering::Relaxed);
            }
        }
        metrics.set_spool_gauges(spool.len(), spool.current_bytes());
    }
}

async fn flush_spool<S>(
    sink: &mut S,
    spool: &mut OfflineSpool,
    metrics: &AgentMetrics,
) -> anyhow::Result<()>
where
    S: futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error> + Unpin,
{
    while let Some(front) = spool.peek_front().map(str::to_string) {
        send_raw(sink, front).await?;
        let _ = spool.pop_front();
        metrics.spool_flushed_total.fetch_add(1, Ordering::Relaxed);
        metrics.set_spool_gauges(spool.len(), spool.current_bytes());
    }
    Ok(())
}

/// One connection: returns when it closes or fails. `Ok(true)` when the server welcomed
/// us (so the backoff may reset).
pub async fn run_session(config: &Config, url: &str) -> anyhow::Result<bool> {
    let mut spool = OfflineSpool::in_memory(config.spool.max_bytes);
    let metrics = AgentMetrics::new();
    let mut last_snapshot = None;
    run_session_with_state(config, url, &mut spool, &metrics, &mut last_snapshot).await
}

async fn run_session_with_state(
    config: &Config,
    url: &str,
    spool: &mut OfflineSpool,
    metrics: &AgentMetrics,
    last_snapshot: &mut Option<HostSnapshot>,
) -> anyhow::Result<bool> {
    let (ws, _) = tokio_tungstenite::connect_async(url).await?;
    let (mut sink, mut stream) = ws.split();
    send(&mut sink, &protocol::register(config)).await?;

    let mut welcomed = false;
    let mut limiter = TokenBucket::new(
        config.probes.rate_limit_burst,
        config.probes.rate_limit_per_sec,
    );
    let mut watchdog = Watchdog::new(
        config.watchdog.cooldown_secs,
        config.watchdog.warn_days,
        config.watchdog.critical_days,
    );
    let mut ticker = tokio::time::interval(Duration::from_secs(config.telemetry.interval_secs));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let mut watchdog_ticker =
        tokio::time::interval(Duration::from_secs(config.watchdog.interval_secs.max(1)));
    watchdog_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let mut heartbeat_ticker = tokio::time::interval_at(
        tokio::time::Instant::now() + Duration::from_secs(30),
        Duration::from_secs(30),
    );
    heartbeat_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last_ping_sent: Option<Instant> = None;

    let result: anyhow::Result<bool> = 'session: loop {
        tokio::select! {
            _ = ticker.tick(), if welcomed => {
                let sample = collector::collect_telemetry(&config.thresholds);
                metrics.set_telemetry_gauges(sample.load1, sample.mem_used_percent);

                let tel_msg = Outgoing::Telemetry {
                    v: PROTOCOL_VERSION,
                    device_id: config.agent.device_id.clone(),
                    sample: sample.clone(),
                };
                if let Err(e) = send(&mut sink, &tel_msg).await {
                    enqueue_frame(spool, metrics, &tel_msg);
                    break 'session Err(e);
                }

                if sample.alerts.any() {
                    let alert_msg = Outgoing::Alert {
                        v: PROTOCOL_VERSION,
                        device_id: config.agent.device_id.clone(),
                        alerts: sample.alerts,
                        sample,
                    };
                    if let Err(e) = send(&mut sink, &alert_msg).await {
                        enqueue_frame(spool, metrics, &alert_msg);
                        break 'session Err(e);
                    }
                }

                // Check for incremental inventory drift and emit `inventory.delta` immediately.
                let current_snap = HostSnapshot::collect(config);
                if let Some(prev) = last_snapshot.as_ref() {
                    let delta = diff::compute_diff(prev, &current_snap);
                    if !delta.is_empty() {
                        let delta_msg = Outgoing::InventoryDelta {
                            v: PROTOCOL_VERSION,
                            delta,
                        };
                        metrics.record_diff_event();
                        if let Err(e) = send(&mut sink, &delta_msg).await {
                            enqueue_frame(spool, metrics, &delta_msg);
                            *last_snapshot = Some(current_snap);
                            break 'session Err(e);
                        }
                    }
                }
                *last_snapshot = Some(current_snap);
            }
            _ = watchdog_ticker.tick(), if welcomed && config.watchdog.enabled => {
                let now_u64 = probes::now_unix_secs();
                let cert_alerts = watchdog.check_certificates(
                    &config.agent.device_id,
                    &config.watchdog.cert_paths,
                    now_u64 as i64,
                );
                for alert in cert_alerts {
                    metrics.record_watchdog_alert("cert_expiring", alert.severity.as_str());
                    let msg = Outgoing::AlertCertExpiring {
                        v: PROTOCOL_VERSION,
                        alert,
                    };
                    if let Err(e) = send(&mut sink, &msg).await {
                        enqueue_frame(spool, metrics, &msg);
                        break 'session Err(e);
                    }
                }
                let health = probes::collect_health_summary(config);
                let res_alerts = watchdog.check_resources(
                    &config.agent.device_id,
                    health.load1,
                    health.mem_used_percent,
                    health.disk_free_percent,
                    &config.thresholds,
                    now_u64,
                );
                for alert in res_alerts {
                    metrics.record_watchdog_alert("resource_pressure", alert.severity.as_str());
                    let msg = Outgoing::AlertResourcePressure {
                        v: PROTOCOL_VERSION,
                        alert,
                    };
                    if let Err(e) = send(&mut sink, &msg).await {
                        enqueue_frame(spool, metrics, &msg);
                        break 'session Err(e);
                    }
                }
            }
            _ = heartbeat_ticker.tick(), if welcomed => {
                last_ping_sent = Some(Instant::now());
                if let Err(e) = sink.send(Message::Ping(b"glpi-hb".to_vec().into())).await {
                    break 'session Err(e.into());
                }
            }
            frame = stream.next() => {
                let Some(frame) = frame else { break Ok(welcomed) };
                match frame {
                    Ok(Message::Text(text)) => match Incoming::parse(&text) {
                        Ok(Incoming::Welcome { .. }) => {
                            welcomed = true;
                            metrics.ws_connected.store(1, Ordering::Relaxed);
                            if let Err(e) = flush_spool(&mut sink, spool, metrics).await {
                                break Err(e);
                            }
                        }
                        Ok(Incoming::Ping { .. }) => {
                            if let Err(e) = send(&mut sink, &Outgoing::Pong { v: PROTOCOL_VERSION }).await {
                                break Err(e);
                            }
                        }
                        Ok(Incoming::Command { id, kind, service, baseline, limit, sort_by, .. }) => {
                            let (reply, audit) = protocol::handle_command_with_audit(
                                config,
                                &id,
                                &kind,
                                service.as_deref(),
                                baseline.as_deref(),
                                limit,
                                sort_by.as_deref(),
                                Some(&mut limiter),
                            );
                            match audit.outcome {
                                ProbeOutcome::Allowed => {
                                    metrics.probes_executed_total.fetch_add(1, Ordering::Relaxed);
                                }
                                ProbeOutcome::Rejected => {
                                    metrics.probes_rejected_total.fetch_add(1, Ordering::Relaxed);
                                }
                                ProbeOutcome::RateLimited => {
                                    metrics.probes_rate_limited_total.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                            if let Err(e) = send(&mut sink, &reply).await {
                                break Err(e);
                            }
                            let audit_msg = Outgoing::ProbeAudit {
                                v: PROTOCOL_VERSION,
                                event: audit,
                            };
                            if let Err(e) = send(&mut sink, &audit_msg).await {
                                enqueue_frame(spool, metrics, &audit_msg);
                                break Err(e);
                            }
                        }
                        Err(e) => tracing::warn!(error = %e, "ignoring invalid frame"),
                    },
                    Ok(Message::Ping(p)) => {
                        if let Err(e) = sink.send(Message::Pong(p)).await {
                            break Err(e.into());
                        }
                    }
                    Ok(Message::Pong(_)) => {
                        if let Some(sent_at) = last_ping_sent.take() {
                            metrics.observe_ws_rtt_ms(sent_at.elapsed().as_secs_f64() * 1000.0);
                        }
                    }
                    Ok(Message::Close(_)) => break Ok(welcomed),
                    Ok(_) => {}
                    Err(e) => break Err(e.into()),
                }
            }
        }
    };

    metrics.ws_connected.store(0, Ordering::Relaxed);
    result
}

/// Connects forever (until `shutdown` flips) with full-jitter exponential backoff and offline spool.
pub async fn run(config: Config, shutdown: watch::Receiver<bool>) {
    run_with_metrics(config, shutdown, AgentMetrics::new()).await;
}

/// Connects forever with shared Prometheus metrics registry.
pub async fn run_with_metrics(
    config: Config,
    mut shutdown: watch::Receiver<bool>,
    metrics: Arc<AgentMetrics>,
) {
    let Some(url) = config.realtime.ws_url.clone() else {
        tracing::info!("realtime.ws_url not set: WebSocket link disabled");
        return;
    };
    let mut spool = OfflineSpool::from_config(config.spool.dir.clone(), config.spool.max_bytes);
    metrics.set_spool_gauges(spool.len(), spool.current_bytes());
    let mut last_snapshot: Option<HostSnapshot> = None;
    let mut attempt = 0u32;

    loop {
        tokio::select! {
            _ = shutdown.changed() => return,
            res = run_session_with_state(&config, &url, &mut spool, &metrics, &mut last_snapshot) => {
                match res {
                    Ok(true) => attempt = 0,
                    Ok(false) => {}
                    Err(e) => {
                        tracing::warn!(error = %e, "WebSocket session ended");
                        // Capture a telemetry sample into the offline spool so outages don't lose state.
                        let sample = collector::collect_telemetry(&config.thresholds);
                        metrics.set_telemetry_gauges(sample.load1, sample.mem_used_percent);
                        enqueue_frame(
                            &mut spool,
                            &metrics,
                            &Outgoing::Telemetry {
                                v: PROTOCOL_VERSION,
                                device_id: config.agent.device_id.clone(),
                                sample,
                            },
                        );
                    }
                }
            }
        }
        let delay = spool::full_jitter_backoff(
            attempt,
            Duration::from_secs(1),
            Duration::from_secs(60),
            jitter_seed(),
        )
        .max(Duration::from_millis(200));
        attempt = attempt.saturating_add(1);
        metrics.ws_reconnects_total.fetch_add(1, Ordering::Relaxed);
        tracing::info!(?delay, queued = spool.len(), "reconnecting");
        tokio::select! {
            _ = shutdown.changed() => return,
            _ = tokio::time::sleep(delay) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_grows_and_caps() {
        assert_eq!(backoff_delay(0, 0), Duration::from_millis(1000));
        assert_eq!(backoff_delay(3, 0), Duration::from_millis(8000));
        assert_eq!(backoff_delay(20, 0), Duration::from_millis(60_000));
        let d = backoff_delay(2, u64::MAX);
        assert!(d >= Duration::from_millis(4000) && d <= Duration::from_millis(5000));
    }
}
