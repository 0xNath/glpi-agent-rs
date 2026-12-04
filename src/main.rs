#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, bail};
use clap::Parser;
use glpi_agent_rs::config::Config;
use glpi_agent_rs::inventory::InventoryClient;
use glpi_agent_rs::{collector, ws};

#[derive(Parser)]
#[command(version, about = "Rust GLPI agent with real-time telemetry")]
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
    /// Send one inventory to GLPI and exit.
    #[arg(long)]
    inventory_once: bool,
    /// Run: periodic inventory plus the WebSocket link.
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
        println!("configuration OK (device_id={})", config.agent.device_id);
        return Ok(());
    }
    if cli.print_inventory {
        let doc = collector::collect_inventory(&config.agent.device_id);
        println!("{}", serde_json::to_string_pretty(&doc)?);
        return Ok(());
    }
    if cli.inventory_once {
        let doc = collector::collect_inventory(&config.agent.device_id);
        let status = client(&config)?.send(&doc).await?;
        println!("inventory sent: HTTP {status}");
        return Ok(());
    }
    if cli.daemon {
        let (tx, rx) = tokio::sync::watch::channel(false);
        let ws_task = tokio::spawn(ws::run(config.clone(), rx));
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
                    Ok(s) => tracing::info!(status = s, "inventory sent"),
                    Err(e) => tracing::error!(error = %e, "inventory failed"),
                }
            }
        };
        tokio::select! {
            _ = inv => {}
            _ = tokio::signal::ctrl_c() => {}
        }
        let _ = tx.send(true);
        let _ = ws_task.await;
        return Ok(());
    }
    bail!("nothing to do: pass --check, --print-inventory, --inventory-once or --daemon")
}
