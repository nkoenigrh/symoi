//! Topology graph and discovery (SPECIFICATION § 12.4): `GET /api/topology`
//! merges the LLDP results of all devices into `{nodes, edges}`;
//! `POST /api/topology/discover` crawls the network from seed switches along
//! LLDP neighbors. Discovered devices are only reported – the user adds them
//! in the UI.

use crate::{
    discovery::{self, DiscoveryParams, PlaybookCollect},
    error::{AppError, AppResult},
    kinds::NetTopologyData,
    AppState,
};
use axum::{extract::State, Extension, Json};
use serde::Deserialize;
use serde_json::{json, Value};

/// GET /api/topology – the graph built from the latest LLDP result of every
/// device.
pub async fn topology(State(st): State<AppState>) -> AppResult<Json<discovery::Topology>> {
    let rows: Vec<(i64, String, String, Value)> = sqlx::query_as(
        "SELECT s.id, s.name, s.hostname, r.data FROM servers s
         CROSS JOIN LATERAL (SELECT data FROM results
                             WHERE server_id = s.id AND kind = 'net_topology'
                             ORDER BY collected_at DESC LIMIT 1) r
         WHERE s.enabled",
    )
    .fetch_all(&st.pool)
    .await?;
    let devices = rows
        .into_iter()
        .filter_map(|(id, name, hostname, data)| {
            serde_json::from_value::<NetTopologyData>(data).ok().map(|d| (id, name, hostname, d))
        })
        .collect::<Vec<_>>();
    Ok(Json(discovery::build_topology(&devices)))
}

#[derive(Deserialize)]
pub struct DiscoverBody {
    /// server ids of the seed switches
    seeds: Vec<i64>,
    max_depth: Option<u32>,
    /// CIDR networks; only addresses inside are contacted (default: the /24 of every seed address)
    allowed_networks: Option<Vec<String>>,
    /// per device (5–120)
    #[serde(default)]
    timeout_secs: Option<u32>,
}

impl DiscoverBody {
    fn params(&self) -> DiscoveryParams {
        DiscoveryParams {
            seeds: self.seeds.clone(),
            max_depth: self.max_depth.unwrap_or(5),
            allowed_networks: self.allowed_networks.clone().unwrap_or_default(),
            timeout_secs: self.timeout_secs.unwrap_or(30),
        }
    }
}

/// POST /api/topology/discover – run the crawl. The request runs until the
/// crawl is done (several minutes with many hops); the report is also stored.
pub async fn discover(
    State(st): State<AppState>,
    Extension(user): axum::Extension<crate::api::CurrentUser>,
    body: axum::body::Bytes,
) -> AppResult<Json<Value>> {
    let body: DiscoverBody = serde_json::from_slice(&body)
        .map_err(|e| AppError::BadRequest(format!("invalid request body: {e}")))?;
    let params = body.params();
    params.validate().map_err(AppError::BadRequest)?;
    let seeds = discovery::seed_targets(&st.pool, &params.seeds).await.map_err(AppError::BadRequest)?;
    let known = discovery::known_devices(&st.pool).await?;
    let collect = PlaybookCollect {
        runner: st.executor.runner().clone(),
        params: json!({}),
        timeout: std::time::Duration::from_secs(params.timeout_secs as u64),
    };
    let report = discovery::crawl(&seeds, &params, &known, &collect).await;
    discovery::store_report(&st.pool, &user.username, &params, &report)
        .await
        .map_err(|e| AppError::Other(e))?;
    Ok(Json(json!({ "created_by": user.username, "report": report })))
}

/// GET /api/topology/discovery – the latest stored report, if any.
pub async fn latest_discovery(State(st): State<AppState>) -> AppResult<Json<Value>> {
    match discovery::latest_report(&st.pool).await? {
        None => Ok(Json(Value::Null)),
        Some((by, _params, report)) => Ok(Json(json!({ "created_by": by, "report": report }))),
    }
}
