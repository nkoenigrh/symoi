//! Topology discovery: crawl the network from seed switches along LLDP
//! neighbors (SPECIFICATION § 12.4). Every hop collects the LLDP data with
//! the native `net_topology.yml` playbook; the backend orchestrates the hops
//! (which host to contact next, dedup, limits). Discovered devices are only
//! *reported* – the user adds them in the UI (no `auto_add` yet).

use crate::ansible::{Runner, Target};
use crate::kinds::{LldpNeighbor, NetTopologyData, TaskKind};
use crate::models::ServerRow;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::PgPool;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

/// One hop of the crawl: a host to log in to, with the credentials of the
/// device it was found on.
#[derive(Clone)]
struct FrontierNode {
    address: String,
    /// LLDP system name of the neighbor, for the report
    name_hint: Option<String>,
    /// (address, local port) of the device it was found on (None = seed)
    via: Option<(String, String)>,
    target: Target,
}

/// Collect LLDP data from one host: the real one runs `net_topology.yml`.
#[async_trait::async_trait]
pub trait Collect: Send + Sync {
    /// `Err` = could not log in (or the run failed); the host stays unmanaged.
    async fn collect(&self, node: &FrontierNode) -> Result<NetTopologyData, String>;
}

pub struct PlaybookCollect {
    pub runner: Runner,
    pub params: Value,
    pub timeout: std::time::Duration,
}

#[async_trait::async_trait]
impl Collect for PlaybookCollect {
    async fn collect(&self, node: &FrontierNode) -> Result<NetTopologyData, String> {
        let mut target = node.target.clone();
        target.host = node.address.clone();
        target.connection = None;
        let o = self
            .runner
            .run_playbook(crate::ansible::Playbook::File("net_topology.yml"), &target, &self.params, self.timeout)
            .await
            .map_err(|e| format!("run failed: {e:#}"))?;
        if !o.success {
            return Err(o.error.unwrap_or_else(|| "no result".into()));
        }
        let v = TaskKind::NetTopology
            .normalize_output(o.result.ok_or("playbook did not produce a result")?)
            .map_err(|e| format!("unexpected playbook output: {e}"))?;
        serde_json::from_value(v).map_err(|e| format!("unexpected playbook output: {e}"))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DiscoveryParams {
    /// server ids of the seed devices (switches with SSH)
    pub seeds: Vec<i64>,
    /// hops away from the seeds (1–10)
    pub max_depth: u32,
    /// only addresses inside these networks are contacted (empty: the /24
    /// of every seed address)
    pub allowed_networks: Vec<String>,
    /// per device
    pub timeout_secs: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum LoginState {
    /// logged in, LLDP data collected
    Ok,
    /// logged in, but the platform is not supported by the CLI yet
    Unsupported,
    /// login failed – unmanaged
    Failed(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DiscoveredDevice {
    pub address: String,
    /// device name from "show version" (None if the login failed)
    pub name: Option<String>,
    pub platform: Option<String>,
    pub login: LoginState,
    pub lldp_enabled: Option<bool>,
    /// already a Symoi device with this address
    pub known: bool,
    /// (address, local port) of the device it was found on; None = seed
    pub via: Option<(String, String)>,
    pub neighbor_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UnmanagedHost {
    /// LLDP system name
    pub name: String,
    /// management address, if the neighbor announced one
    pub address: Option<String>,
    /// (address, local port) of the device it was found on
    pub via: (String, String),
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DiscoveredLink {
    /// address of the device the LLDP entry was seen on
    pub from: String,
    pub from_port: String,
    /// LLDP system name of the neighbor
    pub to: String,
    /// management address of the neighbor, if announced
    pub to_address: Option<String>,
    pub to_port: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DiscoveryReport {
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub params: DiscoveryParams,
    /// seeds and crawled devices, in contact order
    pub devices: Vec<DiscoveredDevice>,
    /// LLDP neighbors that were not contacted or not logged in to
    pub unmanaged: Vec<UnmanagedHost>,
    /// LLDP links as seen from the crawled devices
    pub links: Vec<DiscoveredLink>,
}

impl DiscoveryParams {
    pub fn validate(&self) -> Result<(), String> {
        if self.seeds.is_empty() {
            return Err("no seed devices given".into());
        }
        if !(1..=10).contains(&self.max_depth) {
            return Err("max_depth must be between 1 and 10".into());
        }
        if !(5..=120).contains(&self.timeout_secs) {
            return Err("timeout must be between 5 and 120 seconds".into());
        }
        for n in &self.allowed_networks {
            parse_network(n).ok_or_else(|| format!("not a valid network: {n}"))?;
        }
        Ok(())
    }

    /// Default allowed networks: the /24 of every seed address.
    pub fn allowed_networks_or_default(&self, seed_addresses: &[String]) -> Vec<String> {
        if !self.allowed_networks.is_empty() {
            return self.allowed_networks.clone();
        }
        seed_addresses
            .iter()
            .filter_map(|a| {
                let ip: IpAddr = a.parse().ok()?;
                match ip {
                    IpAddr::V4(v4) => {
                        let o = u32::from(v4);
                        Some(format!("{}.{}.{}.0/24", (o >> 24) & 0xff, (o >> 16) & 0xff, (o >> 8) & 0xff))
                    }
                    IpAddr::V6(_) => None,
                }
            })
            .collect()
    }
}

/// `a.b.c.d/len` -> (network bits as u128, prefix len); IPv4 only.
fn parse_network(s: &str) -> Option<(u128, u32)> {
    let (addr, len) = s.split_once('/')?;
    let len: u32 = len.parse().ok()?;
    let ip: std::net::Ipv4Addr = addr.parse().ok()?;
    if len > 32 {
        return None;
    }
    Some((u32::from(ip) as u128, len))
}

fn allowed(addr: &str, networks: &[(u128, u32)]) -> bool {
    let Ok(ip) = addr.parse::<std::net::Ipv4Addr>() else { return false };
    let a = u32::from(ip);
    networks.iter().any(|(n, len)| {
        let mask = if *len == 0 { 0 } else { u32::MAX << (32 - *len) };
        (a & mask) == ((*n as u32) & mask)
    })
}

/// The crawl. `seeds` are (server row, target) pairs; `collect` is the LLDP
/// collector (playbook, or a fake in tests).
pub async fn crawl(
    seeds: &[(ServerRow, Target)],
    params: &DiscoveryParams,
    known: &HashMap<String, String>, // address (lower case) -> device name
    collect: &dyn Collect,
) -> DiscoveryReport {
    let started_at = Utc::now();
    let mut report = DiscoveryReport {
        started_at,
        finished_at: started_at,
        params: params.clone(),
        devices: Vec::new(),
        unmanaged: Vec::new(),
        links: Vec::new(),
    };
    let seed_addresses: Vec<String> = seeds.iter().map(|(s, _)| s.hostname.clone()).collect();
    let networks: Vec<(u128, u32)> = params
        .allowed_networks_or_default(&seed_addresses)
        .iter()
        .filter_map(|n| parse_network(n))
        .collect();
    let mut visited: HashSet<String> = HashSet::new();
    let mut unmanaged_seen: HashSet<(String, Option<String>)> = HashSet::new();
    let mut frontier: Vec<FrontierNode> = seeds
        .iter()
        .map(|(s, t)| {
            visited.insert(s.hostname.to_ascii_lowercase());
            FrontierNode { address: s.hostname.clone(), name_hint: Some(s.name.clone()), via: None, target: t.clone() }
        })
        .collect();

    for _depth in 0..params.max_depth {
        if frontier.is_empty() {
            break;
        }
        let mut next: Vec<FrontierNode> = Vec::new();
        let mut results = Vec::with_capacity(frontier.len());
        for node in &frontier {
            results.push(collect.collect(node).await);
        }
        for (node, res) in frontier.iter().zip(results) {
            let known_here = known.contains_key(&node.address.to_ascii_lowercase());
            let (login, data) = match res {
                Ok(d) if d.available => (LoginState::Ok, Some(d)),
                Ok(d) => (LoginState::Unsupported, Some(d)),
                Err(e) => (LoginState::Failed(e.clone()), None),
            };
            if let LoginState::Failed(e) = &login {
                report.unmanaged.push(UnmanagedHost {
                    name: node.name_hint.clone().unwrap_or_else(|| node.address.clone()),
                    address: Some(node.address.clone()),
                    via: node.via.clone().unwrap_or_else(|| (node.address.clone(), String::new())),
                    reason: format!("login failed: {e}"),
                });
            }
            let lldp_on = data.as_ref().is_some_and(|d| d.lldp_enabled);
            let neighbors: Vec<LldpNeighbor> = data.as_ref().map(|d| d.neighbors.clone()).unwrap_or_default();
            report.devices.push(DiscoveredDevice {
                address: node.address.clone(),
                name: data.as_ref().and_then(|d| d.device_name.clone()).or_else(|| node.name_hint.clone()),
                platform: data.as_ref().and_then(|d| d.platform.clone()),
                lldp_enabled: data.as_ref().map(|d| d.lldp_enabled),
                login,
                known: known_here,
                via: node.via.clone(),
                neighbor_count: neighbors.len(),
            });
            if !lldp_on {
                continue; // no links, no neighbors to follow
            }
            for n in &neighbors {
                let via = (node.address.clone(), n.local_port.clone());
                report.links.push(DiscoveredLink {
                    from: node.address.clone(),
                    from_port: n.local_port.clone(),
                    to: n.device_id.clone(),
                    to_address: n.mgmt_addresses.first().cloned(),
                    to_port: n.port_id.clone(),
                });
                // follow the neighbor: first management address that may be contacted
                let mut followed = false;
                for a in &n.mgmt_addresses {
                    let key = a.to_ascii_lowercase();
                    if known.contains_key(&key) {
                        followed = true; // already monitored: link only
                        break;
                    }
                    if !allowed(a, &networks) {
                        continue;
                    }
                    if visited.insert(key) {
                        next.push(FrontierNode {
                            address: a.clone(),
                            name_hint: Some(n.device_id.clone()),
                            via: Some(via.clone()),
                            target: node.target.clone(),
                        });
                        followed = true;
                        break;
                    }
                    followed = true; // already visited in an earlier hop
                    break;
                }
                if !followed && unmanaged_seen.insert((n.device_id.clone(), n.mgmt_addresses.first().cloned())) {
                    let reason = if n.mgmt_addresses.is_empty() {
                        "no management address announced".to_string()
                    } else {
                        let a = n.mgmt_addresses.first().unwrap();
                        if allowed(a, &networks) {
                            // already visited (listed with the device that found it first)
                            continue;
                        }
                        format!("outside the allowed networks ({a})")
                    };
                    report.unmanaged.push(UnmanagedHost { name: n.device_id.clone(), address: n.mgmt_addresses.first().cloned(), via, reason });
                }
            }
        }
        frontier = next;
    }
    report.finished_at = Utc::now();
    report
}

/// Load seed rows and their SSH targets; every seed must be a device with an
/// SSH login (the crawl logs in over SSH).
pub async fn seed_targets(pool: &PgPool, ids: &[i64]) -> Result<Vec<(ServerRow, Target)>, String> {
    let mut out = Vec::new();
    for &id in ids {
        let s = crate::db::server_row(pool, id)
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("device {id} not found"))?;
        if s.device_type != "switch" {
            return Err(format!("{} is not a switch", s.name));
        }
        if s.username.trim().is_empty() {
            return Err(format!("{} has no SSH login", s.name));
        }
        let t = crate::db::target_for(pool, &s).await.map_err(|e| e.to_string())?;
        out.push((s, t));
    }
    Ok(out)
}

/// Address -> name of every enabled device (who is already monitored).
pub async fn known_devices(pool: &PgPool) -> sqlx::Result<HashMap<String, String>> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT hostname, name FROM servers WHERE enabled",
    )
    .fetch_all(pool)
    .await?;
    Ok(rows.into_iter().map(|(h, n)| (h.to_ascii_lowercase(), n)).collect())
}

/// Store a report; only the latest is kept (one row).
pub async fn store_report(pool: &PgPool, by: &str, params: &DiscoveryParams, report: &DiscoveryReport) -> anyhow::Result<()> {
    let report = serde_json::to_value(report)?;
    let params = serde_json::to_value(params)?;
    let mut tx = pool.begin().await?;
    sqlx::query("DELETE FROM discovery_reports").execute(&mut *tx).await?;
    sqlx::query("INSERT INTO discovery_reports (created_by, params, report) VALUES ($1, $2, $3)")
        .bind(by)
        .bind(params)
        .bind(&report)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

/// The latest stored report, if any.
pub async fn latest_report(pool: &PgPool) -> anyhow::Result<Option<(String, DiscoveryParams, DiscoveryReport)>> {
    let row: Option<(String, Value, Value)> =
        sqlx::query_as("SELECT created_by, params, report FROM discovery_reports ORDER BY id DESC LIMIT 1").fetch_optional(pool).await?;
    row.map(|(by, p, r)| Ok((by, serde_json::from_value(p)?, serde_json::from_value(r)?)))
        .transpose()
}

// ---------------------------------------------------------------------------
// Topology graph from the stored LLDP results (GET /api/topology)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TopologyNode {
    /// device id for Symoi devices, LLDP system name for unmanaged nodes
    pub id: String,
    pub label: String,
    /// "device" (with server_id) or "unmanaged"
    pub kind: String,
    pub server_id: Option<i64>,
    /// LLDP management address, if the neighbor announced one
    pub address: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TopologyEdge {
    pub a: String,
    pub a_port: String,
    pub b: String,
    pub b_port: String,
    /// seen from both sides (one-sided links are dashed in the graph)
    pub both_seen: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct Topology {
    pub nodes: Vec<TopologyNode>,
    pub edges: Vec<TopologyEdge>,
}

/// Merge the LLDP neighbors of all devices into a graph. A neighbor matches
/// a device by its LLDP system name (the device's `device_name` or the
/// server name) or by its announced management address (the device's
/// address); everything else becomes an unmanaged node.
pub fn build_topology(devices: &[(i64, String, String, NetTopologyData)]) -> Topology {
    // identity of a device: address and LLDP system name, lower case
    let mut by_identity: HashMap<String, String> = HashMap::new(); // identity -> node id
    let mut nodes: Vec<TopologyNode> = Vec::new();
    for (id, name, hostname, d) in devices {
        let node_id = format!("d{id}");
        by_identity.entry(hostname.to_ascii_lowercase()).or_insert_with(|| node_id.clone());
        let identity = d.device_name.clone().unwrap_or_else(|| name.clone()).to_ascii_lowercase();
        by_identity.entry(identity).or_insert_with(|| node_id.clone());
        nodes.push(TopologyNode {
            id: node_id,
            label: d.device_name.clone().unwrap_or_else(|| name.clone()),
            kind: "device".into(),
            server_id: Some(*id),
            address: Some(hostname.clone()),
        });
    }
    // directed links: (from node, to node, from port, to port)
    let mut links: Vec<(String, String, String, String)> = Vec::new();
    let mut unmanaged: HashMap<String, TopologyNode> = HashMap::new();
    for (id, _name, _hostname, d) in devices {
        if !d.lldp_enabled {
            continue;
        }
        for n in &d.neighbors {
            let target = n
                .mgmt_addresses
                .iter()
                .find_map(|a| by_identity.get(&a.to_ascii_lowercase()))
                .or_else(|| by_identity.get(&n.device_id.to_ascii_lowercase()))
                .cloned()
                .unwrap_or_else(|| {
                    // unmanaged node, keyed by its LLDP system name
                    let key = format!("u:{}", n.device_id.to_ascii_lowercase());
                    unmanaged.entry(key.clone()).or_insert_with(|| TopologyNode {
                        id: key.clone(),
                        label: n.device_id.clone(),
                        kind: "unmanaged".into(),
                        server_id: None,
                        address: n.mgmt_addresses.first().cloned(),
                    });
                    key
                });
            links.push((format!("d{id}"), target, n.local_port.clone(), n.port_id.clone()));
        }
    }
    // merge A->B and B->A into one edge; one-sided links stay dashed
    let mut grouped: HashMap<(String, String), Vec<(String, String, String, String)>> = HashMap::new();
    for (from, to, from_port, to_port) in links {
        let key = if from <= to { (from.clone(), to.clone()) } else { (to.clone(), from.clone()) };
        grouped.entry(key).or_default().push((from, to, from_port, to_port));
    }
    let mut edges: Vec<TopologyEdge> = grouped
        .into_iter()
        .map(|((a, b), ls)| {
            // ports as seen from a's side; if only b reported the link, swap
            let from_a = ls.iter().find(|(f, _, _, _)| f == &a);
            let from_b = ls.iter().find(|(f, _, _, _)| f == &b);
            // the port on a node is best read from that node's own link
            let a_port = from_a
                .map(|(_, _, fp, _)| fp.clone())
                .or_else(|| from_b.map(|(_, _, _, tp)| tp.clone()))
                .expect("a link in its own group");
            let b_port = from_b
                .map(|(_, _, fp, _)| fp.clone())
                .or_else(|| from_a.map(|(_, _, _, tp)| tp.clone()))
                .expect("a link in its own group");
            TopologyEdge { a, a_port, b, b_port, both_seen: from_a.is_some() && from_b.is_some() }
        })
        .collect();
    edges.sort_by(|x, y| (&x.a, &x.b).cmp(&(&y.a, &y.b)));
    nodes.extend(unmanaged.into_values());
    nodes.sort_by(|x, y| (&x.kind, &x.id).cmp(&(&y.kind, &y.id)));
    Topology { nodes, edges }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(address: &str, via: Option<(&str, &str)>) -> FrontierNode {
        FrontierNode {
            address: address.into(),
            name_hint: Some("hint".into()),
            via: via.map(|(a, p)| (a.into(), p.into())),
            target: Target::local(),
        }
    }

    struct FakeCollect {
        /// address -> result; addresses ending in ".fail" fail the login
        map: HashMap<String, NetTopologyData>,
    }

    #[async_trait::async_trait]
    impl Collect for FakeCollect {
        async fn collect(&self, node: &FrontierNode) -> Result<NetTopologyData, String> {
            if let Some(d) = self.map.get(&node.address) {
                Ok(d.clone())
            } else {
                Err("ssh: connection refused".into())
            }
        }
    }

    fn data(neighbors: Vec<LldpNeighbor>) -> NetTopologyData {
        NetTopologyData { available: true, platform: Some("lenovo_cnos".into()), error: None, lldp_enabled: true, device_name: Some("dev".into()), neighbors }
    }

    fn neighbor(port: &str, name: &str, mgmt: Option<&str>) -> LldpNeighbor {
        LldpNeighbor {
            local_port: port.into(),
            device_id: name.into(),
            port_id: "eth0".into(),
            hold_time: Some(120),
            capabilities: "B".into(),
            chassis_id: None,
            mgmt_addresses: mgmt.map(|m| vec![m.to_string()]).unwrap_or_default(),
            system_description: None,
        }
    }

    fn server(id: i64, name: &str, address: &str) -> (ServerRow, Target) {
        (
            ServerRow {
                id,
                name: name.into(),
                hostname: address.into(),
                port: 22,
                username: "admin".into(),
                auth_method: "password".into(),
                password: None,
                ssh_key_id: None,
                use_become: false,
                enabled: true,
                description: String::new(),
                created_at: Utc::now(),
                updated_at: Utc::now(),
                group_ids: vec![],
                capabilities: None,
                device_type: "switch".into(),
                platform: String::new(),
                snmp: None,
            },
            Target::local(),
        )
    }

    fn params(networks: Vec<&str>, depth: u32) -> DiscoveryParams {
        DiscoveryParams { seeds: vec![1], max_depth: depth, allowed_networks: networks.into_iter().map(String::from).collect(), timeout_secs: 30 }
    }

    #[tokio::test]
    async fn crawl_follows_lldp_within_networks() {
        let mut map = HashMap::new();
        map.insert("10.0.0.1".into(), data(vec![neighbor("Ethernet1/1", "sw-b", Some("10.0.0.2")), neighbor("Ethernet1/2", "outside", Some("192.168.5.5"))]));
        map.insert("10.0.0.2".into(), data(vec![neighbor("Ethernet1/1", "sw-a", Some("10.0.0.1")), neighbor("Ethernet1/3", "phone", None)]));
        let collect = FakeCollect { map };
        let seeds = [server(1, "sw-a", "10.0.0.1")];
        let known = HashMap::new();
        let r = crawl(&seeds, &params(vec!["10.0.0.0/24"], 5), &known, &collect).await;
        // both switches crawled, links in both directions
        let addresses: Vec<&str> = r.devices.iter().map(|d| d.address.as_str()).collect();
        assert_eq!(addresses, ["10.0.0.1", "10.0.0.2"]);
        assert!(r.devices.iter().all(|d| d.login == LoginState::Ok));
        assert_eq!(r.links.len(), 4);
        // outside + no-mgmt neighbors are unmanaged, not contacted
        let un: Vec<(&str, &str)> = r.unmanaged.iter().map(|u| (u.name.as_str(), u.reason.as_str())).collect();
        assert!(un.contains(&("outside", "outside the allowed networks (192.168.5.5)")), "{un:?}");
        assert!(un.iter().any(|(n, _)| *n == "phone"), "{un:?}");
        assert!(!addresses.contains(&"192.168.5.5"));
    }

    #[tokio::test]
    async fn crawl_depth_known_and_failed_login() {
        let mut map = HashMap::new();
        // sw-b is 1 hop away and would find sw-c at 2 hops (max_depth 1 stops before)
        map.insert("10.0.0.1".into(), data(vec![neighbor("Ethernet1/1", "sw-b", Some("10.0.0.2")), neighbor("Ethernet1/9", "known-sw", Some("10.0.0.9"))]));
        map.insert("10.0.0.2".into(), data(vec![neighbor("Ethernet1/1", "sw-c", Some("10.0.0.3"))]));
        let collect = FakeCollect { map };
        let mut known = HashMap::new();
        known.insert("10.0.0.9".to_ascii_lowercase(), "known-sw".to_string());
        let seeds = [server(1, "sw-a", "10.0.0.1")];
        let r = crawl(&seeds, &params(vec!["10.0.0.0/24"], 1), &known, &collect).await;
        // only the seed: 10.0.0.2 is queued but max_depth 1 means no second hop...
        // (depth counts hops from the seeds: the seed run is hop 1)
        assert_eq!(r.devices.len(), 1, "crawl stops at max_depth");
        // the known device is not contacted again, and the failed login stays unmanaged
        let r = crawl(&seeds, &params(vec!["10.0.0.0/24"], 2), &known, &collect).await;
        let addresses: Vec<&str> = r.devices.iter().map(|d| d.address.as_str()).collect();
        assert_eq!(addresses, ["10.0.0.1", "10.0.0.2"], "10.0.0.3 is 3 hops away, 10.0.0.9 is known");
        assert!(r.devices.iter().all(|d| !d.known || d.address == "10.0.0.1"));
        assert!(!r.unmanaged.iter().any(|u| u.name == "known-sw"), "known devices are not unmanaged");
        // failed login (10.0.0.3 has no entry in the fake) -> unmanaged
        let mut map = HashMap::new();
        map.insert("10.0.0.1".into(), data(vec![neighbor("Ethernet1/1", "locked", Some("10.0.0.7"))]));
        let r = crawl(&seeds, &params(vec!["10.0.0.0/24"], 2), &HashMap::new(), &FakeCollect { map }).await;
        let failed = r.devices.iter().find(|d| d.address == "10.0.0.7").unwrap();
        assert!(matches!(failed.login, LoginState::Failed(_)));
        assert!(r.unmanaged.iter().any(|u| u.address.as_deref() == Some("10.0.0.7")), "login-failed host is unmanaged");
    }

    #[test]
    fn topology_graph_merges_links() {
        let mk = |id: i64, name: &str, addr: &str, neighbors: Vec<LldpNeighbor>| {
            let mut d = data(neighbors);
            d.device_name = Some(name.to_string());
            (id, name.to_string(), addr.to_string(), d)
        };
        let a = mk(1, "sw-a", "10.0.0.1", vec![neighbor("Ethernet1/52", "sw-b", Some("10.0.0.2")), neighbor("Ethernet1/10", "printer", None)]);
        let b = mk(2, "sw-b", "10.0.0.2", vec![neighbor("Ethernet1/50", "sw-a", None)]);
        let t = build_topology(&[a, b.clone()]);
        // 2 devices + 1 unmanaged node (printer), matched by system name
        assert_eq!(t.nodes.len(), 3);
        assert_eq!(t.nodes.iter().filter(|n| n.kind == "device").count(), 2);
        let printer = t.nodes.iter().find(|n| n.label == "printer").unwrap();
        assert_eq!((printer.kind.as_str(), printer.server_id, printer.address.clone()), ("unmanaged", None, None));
        assert_eq!(t.nodes.iter().find(|n| n.label == "sw-a").unwrap().server_id, Some(1));
        // sw-a <-> sw-b seen from both sides: one solid edge with both ports;
        // sw-a -> printer one-sided: dashed
        assert_eq!(t.edges.len(), 2);
        let to_printer = t.edges.iter().find(|e| e.a == printer.id || e.b == printer.id).unwrap();
        assert!(!to_printer.both_seen, "one-sided link to the printer");
        let ab = t.edges.iter().find(|e| e.a != printer.id && e.b != printer.id).unwrap();
        assert!(ab.both_seen, "sw-a and sw-b see each other");
        assert_eq!((ab.a.as_str(), ab.a_port.as_str(), ab.b.as_str(), ab.b_port.as_str()), ("d1", "Ethernet1/52", "d2", "Ethernet1/50"));
        // a neighbor is matched by its management address as well
        let c = mk(3, "sw-c", "10.0.0.3", vec![neighbor("Te1/1", "unknown-name-but-known-address", Some("10.0.0.2"))]);
        let t = build_topology(&[c, b.clone()]);
        assert!(t.edges.iter().any(|e| (e.a == "d3" && e.b == "d2") || (e.a == "d2" && e.b == "d3")), "matched via mgmt address: {:?}", t.edges);
        // b's neighbor "sw-a" is not part of this graph -> unmanaged
        assert_eq!(t.nodes.iter().filter(|n| n.kind == "unmanaged" && n.label == "sw-a").count(), 1);
        // LLDP off: no links at all
        let mut off = data(vec![]);
        off.lldp_enabled = false;
        off.device_name = Some("sw-off".into());
        let t = build_topology(&[(4, "sw-off".to_string(), "10.0.0.4".to_string(), off)]);
        assert!(t.edges.is_empty());
    }

    #[test]
    fn params_validation_and_networks() {
        let p = params(vec![], 5);
        p.validate().unwrap();
        assert!(params(vec![], 0).validate().is_err());
        assert!(params(vec![], 11).validate().is_err());
        let mut bad = params(vec!["10.0.0.0/24"], 5);
        bad.timeout_secs = 1;
        assert!(bad.validate().is_err());
        bad.allowed_networks = vec!["nope".into()];
        assert!(bad.validate().is_err());
        // default networks: /24 of the seeds
        let nets = p.allowed_networks_or_default(&["10.1.2.3".into(), "10.9.9.9".into(), "not-an-ip".into()]);
        assert_eq!(nets, ["10.1.2.0/24", "10.9.9.0/24"]);
        assert!(allowed("10.1.2.77", &[(parse_network("10.1.2.0/24").unwrap().0, 24)]));
        assert!(!allowed("10.1.3.77", &[(parse_network("10.1.2.0/24").unwrap().0, 24)]));
        assert!(allowed("10.1.2.77", &[(0, 0)]), "0.0.0.0/0 allows everything");
    }
}
