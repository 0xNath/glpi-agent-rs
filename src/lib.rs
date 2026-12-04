#![forbid(unsafe_code)]
//! glpi-agent-rs: GLPI inventory plus a real-time WebSocket link.

pub mod collector;
pub mod config;
pub mod inventory;
pub mod protocol;
pub mod ws;
