#![forbid(unsafe_code)]
//! glpi-agent-rs: GLPI inventory plus a real-time WebSocket link, incremental drift diffing,
//! signed CMDB snapshots, allowlisted live probes, offline spooling, and Prometheus metrics.

pub mod cmdb_snapshot;
pub mod collector;
pub mod config;
pub mod diff;
pub mod inventory;
pub mod metrics;
pub mod probes;
pub mod protocol;
pub mod spool;
pub mod ws;
