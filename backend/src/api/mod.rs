//! HTTP API (see docs/API.md).

mod auth;
mod config;
mod console;
mod data;
mod groups;
mod keys;
mod macs;
mod mutes;
mod net_analysis;
mod notifications;
mod servers;
mod settings;
mod tasks;
mod topology;

use crate::{error::AppError, AppState};
use axum::{
    extract::{rejection::JsonRejection, FromRequest, State},
    http::StatusCode,
    response::IntoResponse,
    middleware,
    routing::{delete, get, post, put},
    Json, Router,
};
pub use auth::CurrentUser;
use serde_json::json;
use tower_http::{
    services::{ServeDir, ServeFile},
    trace::TraceLayer,
};

/// JSON extractor that reports malformed bodies as `{ "error": ... }`.
#[derive(FromRequest)]
#[from_request(via(axum::Json), rejection(AppError))]
pub struct ApiJson<T>(pub T);

impl From<JsonRejection> for AppError {
    fn from(r: JsonRejection) -> Self {
        AppError::BadRequest(r.body_text())
    }
}

async fn health() -> Json<serde_json::Value> {
    Json(json!({ "status": "ok", "version": env!("CARGO_PKG_VERSION") }))
}

async fn version(State(st): State<AppState>) -> Json<serde_json::Value> {
    Json(json!({
        "name": env!("CARGO_PKG_NAME"),
        "version": env!("CARGO_PKG_VERSION"),
        // git commit of the build (build.rs); null when unknown
        "commit": Some(env!("SYMO_GIT_COMMIT")).filter(|c| !c.is_empty()),
        // features of this installation the UI adapts to
        "features": { "custom_playbooks": st.config.custom_playbooks },
    }))
}

async fn api_not_found() -> impl IntoResponse {
    (StatusCode::NOT_FOUND, Json(json!({ "error": "no such API endpoint" })))
}

/// All API routes. Every route needs an access level in `crate::auth::access`
/// (checked by a test); the middleware enforces it.
pub fn api_router(state: AppState) -> Router<AppState> {
    Router::new()
        .route("/health", get(health))
        .route("/version", get(version))
        // login, users, audit log
        .route("/auth/login", post(auth::login))
        .route("/auth/logout", post(auth::logout))
        .route("/auth/me", get(auth::me))
        .route("/auth/password", post(auth::change_password))
        .route("/users", get(auth::list_users).post(auth::create_user))
        .route("/users/{id}", put(auth::update_user).delete(auth::delete_user))
        .route("/users/{id}/reset-password", post(auth::reset_user_password))
        .route("/audit", get(auth::audit_log))
        // muted alarms
        .route("/mutes", get(mutes::list).post(mutes::create))
        .route("/mutes/{id}", delete(mutes::delete))
        // ssh keys
        .route("/ssh-keys", get(keys::list).post(keys::import))
        .route("/ssh-keys/generate", post(keys::generate))
        .route("/ssh-keys/{id}", delete(keys::delete))
        // servers
        .route("/servers", get(servers::list).post(servers::create))
        .route("/servers/{id}", get(servers::get).put(servers::update).delete(servers::delete))
        .route("/servers/probe", post(servers::probe))
        .route("/servers/{id}/test", post(servers::test))
        // server groups
        .route("/groups", get(groups::list).post(groups::create))
        .route("/groups/{id}", get(groups::get).put(groups::update).delete(groups::delete))
        .route("/groups/{id}/run", post(groups::run))
        .route("/servers/{id}/run", post(servers::run_all))
        .route("/servers/{id}/tasks/{task_id}", put(tasks::set_server))
        .route("/servers/{id}/status", get(data::server_status))
        .route("/servers/{id}/results", get(data::results))
        .route("/servers/{id}/packages", get(data::packages))
        .route("/servers/{id}/logs", get(data::server_logs))
        .route("/logs/{id}", get(data::log_file))
        .route("/servers/{id}/mac-history", get(macs::history))
        .route("/mac-trace", get(macs::trace))
        // topology graph and discovery (LLDP)
        .route("/topology", get(topology::topology))
        .route("/topology/discover", post(topology::discover))
        .route("/topology/discovery", get(topology::latest_discovery))
        // tasks
        .route("/task-kinds", get(tasks::kinds))
        .route("/task-kinds/{kind}/playbook", get(tasks::playbook))
        .route("/tasks", get(tasks::list).post(tasks::create))
        .route("/tasks/{id}", get(tasks::get).put(tasks::update).delete(tasks::delete))
        .route("/tasks/{id}/run", post(tasks::run))
        .route("/playbooks/check", post(tasks::check_playbook))
        // runs, status, settings
        .route("/runs", get(data::runs))
        .route("/runs/{id}", get(data::run))
        .route("/status", get(data::status_all))
        .route("/settings", get(settings::get).put(settings::put))
        .route("/config/export", get(config::export))
        .route("/config/import", post(config::import))
        .route("/settings/llm", get(settings::get_llm).put(settings::put_llm))
        .route("/settings/llm/test", post(settings::test_llm))
        .route("/settings/llm/models", post(settings::list_llm_models))
        .route("/settings/snmp", get(settings::get_snmp).put(settings::put_snmp))
        // notifications
        .route("/notifications/channels", get(notifications::list).post(notifications::create))
        .route("/notifications/channels/{id}", put(notifications::update).delete(notifications::delete))
        .route("/notifications/channels/{id}/test", post(notifications::test))
        .route("/notifications/log", get(notifications::log))
        // network analysis (live capture)
        .route("/net-analysis/prefs", get(net_analysis::prefs))
        .route("/net-analysis/prefs/{id}", put(net_analysis::put_prefs))
        .route("/net-analysis/probe/{id}", post(net_analysis::probe))
        .route("/net-analysis/start", post(net_analysis::start))
        .route("/net-analysis/stop", post(net_analysis::stop))
        .route("/net-analysis/state", get(net_analysis::state))
        .route("/net-analysis/stream", get(net_analysis::stream))
        // browser console (ssh / mosh over a WebSocket)
        .route("/console/{id}", get(console::info))
        .route("/console/{id}/ws", get(console::ws))
        .route_layer(middleware::from_fn_with_state(state, auth::require_auth))
        .fallback(api_not_found)
}

pub fn router(state: AppState) -> Router {
    let static_dir = state.config.static_dir.clone();
    let index = static_dir.join("index.html");
    let spa = ServeDir::new(&static_dir).fallback(ServeFile::new(index));
    Router::new()
        .nest("/api", api_router(state.clone()))
        .fallback_service(spa)
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}
