#![forbid(unsafe_code)]
//! glpi-agent-rs: GLPI inventory plus a real-time WebSocket link, incremental drift diffing,
//! signed CMDB snapshots, allowlisted live probes, storage & container runtime collectors,
//! proactive certificate/resource watchdog, TLS/mTLS policy validation, offline spooling,
//! and Prometheus metrics.

pub mod cmdb_snapshot;
pub mod collector;
pub mod collectors;
pub mod config;
pub mod diff;
pub mod ferrum;
pub mod inventory;
pub mod metrics;
pub mod probes;
pub mod protocol;
pub mod spool;
pub mod tls_policy;
pub mod watchdog;
pub mod ws;
