//! Symoi – Linux server monitoring backend.
//!
//! Data is gathered by running one Ansible playbook per task kind
//! (see `ansible/playbooks`), stored in PostgreSQL and exposed via a JSON API.

pub mod analysis;
pub mod ansible;
pub mod api;
pub mod auth;
pub mod capture;
pub mod config;
pub mod console;
pub mod db;
pub mod discovery;
pub mod error;
pub mod executor;
pub mod kinds;
pub mod llm;
pub mod logs;
pub mod macs;
pub mod models;
pub mod notify;
pub mod scheduler;
pub mod settings;
pub mod snmp;
pub mod sshkeys;
pub mod status;
pub mod vulns;

use std::sync::Arc;

#[derive(Clone)]
pub struct AppState {
    pub pool: sqlx::PgPool,
    pub config: Arc<config::Config>,
    pub executor: executor::Executor,
    /// live packet captures of the Network Analysis page
    pub net: capture::CaptureManager,
}
