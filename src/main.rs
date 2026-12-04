#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::time::Duration;

use anyhow::{Context, bail};
use clap::Parser;
use glpi_agent_rs::cmdb_snapshot::{self, CmdbDriftSnapshot};
use glpi_agent_rs::config::Config;
use glpi_agent_rs::ferrum::{self, FerrumClient, FerrumTelemetryPayload};
use glpi_agent_rs::inventory::InventoryClient;
use glpi_agent_rs::metrics::AgentMetrics;
use glpi_agent_rs::probes;
use glpi_agent_rs::{collector, metrics, ws};

#[derive(Parser)]
#[command(
    version,
    about = "Dual-mode Rust agent for GLPI inventory/WS and native Ferrum ITSM CMDB telemetry"
)]
struct Cli {
    /// TOML configuration file.
    #[arg(long, short)]
    config: Option<PathBuf>,
    /// Validate the configuration and exit.
    #[arg(long)]
    check: bool,
    /// Print the inventory JSON and exit.
    #[arg(long)]
    print_inventory: bool,
    /// Print a `glpi-cmdb-drift` AgentRsAdapter JSON snapshot (signed if signing_secret is set) and exit.
    #[arg(long)]
    print_cmdb_snapshot: bool,
    /// Print the native Ferrum ITSM CMDB telemetry JSON payload and exit.
    #[arg(long)]
    print_ferrum_payload: bool,
    /// Send one inventory to GLPI and exit.
    #[arg(long)]
    inventory_once: bool,
    /// Push one signed telemetry payload to Ferrum ITSM (`POST /api/v1/cmdb/ingest`) and exit.
    #[arg(long)]
    push_ferrum_once: bool,
    /// Run: periodic GLPI inventory, WebSocket link, native Ferrum CMDB push, and optional /metrics.
    #[arg(long)]
    daemon: bool,
}

fn client(config: &Config) -> anyhow::Result<InventoryClient> {
    let url = config
        .glpi
        .inventory_url
        .as_deref()
        .context("glpi.inventory_url is not set")?;
    Ok(InventoryClient::new(
        url,
        config.agent.token.clone(),
        5,
        Duration::from_secs(2),
    )?)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();
    let cli = Cli::parse();
    let config = Config::load(cli.config.as_deref())?;

    if cli.check {
        println!(
            "configuration OK (device_id={}, ferrum_enabled={})",
            config.agent.device_id, config.ferrum.enabled
        );
        return Ok(());
    }
    if cli.print_inventory {
        let doc = collector::collect_inventory(&config.agent.device_id);
        println!("{}", serde_json::to_string_pretty(&doc)?);
        return Ok(());
    }
    if cli.print_cmdb_snapshot {
        let snap = CmdbDriftSnapshot::collect(&config);
        if config.cmdb_drift.signing_secret.is_empty() {
            println!("{}", serde_json::to_string_pretty(&snap)?);
        } else {
            let signed = cmdb_snapshot::sign_snapshot(
                &snap,
                config.cmdb_drift.signing_secret.expose().as_bytes(),
                probes::now_unix_secs(),
            )?;
            println!("{}", serde_json::to_string_pretty(&signed)?);
        }
        return Ok(());
    }
    if cli.print_ferrum_payload {
        let payload = FerrumTelemetryPayload::collect(&config);
        println!("{}", serde_json::to_string_pretty(&payload)?);
        return Ok(());
    }
    if cli.inventory_once {
        let doc = collector::collect_inventory(&config.agent.device_id);
        let status = client(&config)?.send(&doc).await?;
        println!("inventory sent: HTTP {status}");
        return Ok(());
    }
    if cli.push_ferrum_once {
        let payload = FerrumTelemetryPayload::collect(&config);
        let status = FerrumClient::from_config(&config)?.send(&payload).await?;
        println!("ferrum telemetry sent: HTTP {status}");
        return Ok(());
    }
    if cli.daemon {
        let (tx, rx) = tokio::sync::watch::channel(false);
        let agent_metrics = AgentMetrics::new();

        let metrics_task = config.metrics.listen_addr.clone().map(|addr| {
            let m = agent_metrics.clone();
            let rx_m = rx.clone();
            tokio::spawn(async move {
                if let Err(e) = metrics::serve_metrics(&addr, m, rx_m).await {
                    tracing::error!(%addr, error = %e, "metrics server stopped");
                }
            })
        });

        let ws_task = tokio::spawn(ws::run_with_metrics(
            config.clone(),
            rx.clone(),
            agent_metrics.clone(),
        ));
        let ferrum_task = config.ferrum.enabled.then(|| {
            tokio::spawn(ferrum::run_ferrum_loop(
                config.clone(),
                rx.clone(),
                agent_metrics.clone(),
            ))
        });
        let inv = async {
            let Ok(c) = client(&config) else {
                return std::future::pending::<()>().await;
            };
            let mut t = tokio::time::interval(Duration::from_secs(
                config.glpi.inventory_interval_secs.max(60),
            ));
            loop {
                t.tick().await;
                let doc = collector::collect_inventory(&config.agent.device_id);
                match c.send(&doc).await {
                    Ok(s) => {
                        agent_metrics
                            .inventory_sent_total
                            .fetch_add(1, Ordering::Relaxed);
                        tracing::info!(status = s, "inventory sent");
                    }
                    Err(e) => {
                        agent_metrics
                            .inventory_errors_total
                            .fetch_add(1, Ordering::Relaxed);
                        tracing::error!(error = %e, "inventory failed");
                    }
                }
            }
        };
        tokio::select! {
            _ = inv => {}
            _ = tokio::signal::ctrl_c() => {}
        }
        let _ = tx.send(true);
        let _ = ws_task.await;
        if let Some(ft) = ferrum_task {
            let _ = ft.await;
        }
        if let Some(mt) = metrics_task {
            let _ = mt.await;
        }
        return Ok(());
    }
    bail!(
        "nothing to do: pass --check, --print-inventory, --print-cmdb-snapshot, --print-ferrum-payload, --inventory-once, --push-ferrum-once or --daemon"
    )
}
