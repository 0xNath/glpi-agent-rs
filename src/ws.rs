//! WebSocket client: register, push telemetry/alerts, answer commands; reconnects with
//! exponential backoff and jitter.

use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio::sync::watch;
use tokio_tungstenite::tungstenite::Message;

use crate::collector;
use crate::config::Config;
use crate::protocol::{self, Incoming, Outgoing, PROTOCOL_VERSION};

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

async fn send<S>(sink: &mut S, msg: &Outgoing) -> anyhow::Result<()>
where
    S: futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error> + Unpin,
{
    sink.send(Message::text(serde_json::to_string(msg)?))
        .await?;
    Ok(())
}

/// One connection: returns when it closes or fails. `Ok(true)` when the server welcomed
/// us (so the backoff may reset).
pub async fn run_session(config: &Config, url: &str) -> anyhow::Result<bool> {
    let (ws, _) = tokio_tungstenite::connect_async(url).await?;
    let (mut sink, mut stream) = ws.split();
    send(&mut sink, &protocol::register(config)).await?;
    let mut welcomed = false;
    let mut ticker = tokio::time::interval(Duration::from_secs(config.telemetry.interval_secs));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = ticker.tick(), if welcomed => {
                let sample = collector::collect_telemetry(&config.thresholds);
                send(&mut sink, &Outgoing::Telemetry {
                    v: PROTOCOL_VERSION,
                    device_id: config.agent.device_id.clone(),
                    sample: sample.clone(),
                }).await?;
                if sample.alerts.any() {
                    send(&mut sink, &Outgoing::Alert {
                        v: PROTOCOL_VERSION,
                        device_id: config.agent.device_id.clone(),
                        alerts: sample.alerts,
                        sample,
                    }).await?;
                }
            }
            frame = stream.next() => {
                let Some(frame) = frame else { return Ok(welcomed) };
                match frame? {
                    Message::Text(text) => match Incoming::parse(&text) {
                        Ok(Incoming::Welcome { .. }) => welcomed = true,
                        Ok(Incoming::Ping { .. }) => {
                            send(&mut sink, &Outgoing::Pong { v: PROTOCOL_VERSION }).await?;
                        }
                        Ok(Incoming::Command { id, kind, service, baseline, .. }) => {
                            let reply = protocol::handle_command(
                                config, &id, &kind, service.as_deref(), baseline.as_deref(),
                            );
                            send(&mut sink, &reply).await?;
                        }
                        Err(e) => tracing::warn!(error = %e, "ignoring invalid frame"),
                    },
                    Message::Ping(p) => sink.send(Message::Pong(p)).await?,
                    Message::Close(_) => return Ok(welcomed),
                    _ => {}
                }
            }
        }
    }
}

/// Connects forever (until `shutdown` flips) with backoff.
pub async fn run(config: Config, mut shutdown: watch::Receiver<bool>) {
    let Some(url) = config.realtime.ws_url.clone() else {
        tracing::info!("realtime.ws_url not set: WebSocket link disabled");
        return;
    };
    let mut attempt = 0u32;
    loop {
        tokio::select! {
            _ = shutdown.changed() => return,
            res = run_session(&config, &url) => {
                match res {
                    Ok(true) => attempt = 0,
                    Ok(false) => {}
                    Err(e) => tracing::warn!(error = %e, "WebSocket session ended"),
                }
            }
        }
        let delay = backoff_delay(attempt, jitter_seed());
        attempt = attempt.saturating_add(1);
        tracing::info!(?delay, "reconnecting");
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
