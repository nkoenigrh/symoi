//! API integration test against a real PostgreSQL database.
//!
//! Set `TEST_DATABASE_URL` (a throw-away database – its schema is wiped!), e.g.
//!   TEST_DATABASE_URL=postgres://symo:symo@localhost:55433/symoi_test cargo test --test api
//! The test is skipped when the variable is not set.

mod common;

use axum::http::StatusCode;
use common::{call, setup};
use serde_json::{json, Value};
use std::{path::PathBuf, sync::Arc};
use symoi::db;

#[tokio::test]
async fn api_end_to_end() {
    let Some((app, pool, executor)) = setup().await else { return };

    // ---- meta ----
    let (s, v) = call(&app, "GET", "/api/health", None).await;
    assert_eq!((s, v["status"].as_str()), (StatusCode::OK, Some("ok")));
    let (_, v) = call(&app, "GET", "/api/version", None).await;
    assert_eq!(v["version"], env!("CARGO_PKG_VERSION"));
    // git commit of the build (build.rs), null without git
    match env!("SYMO_GIT_COMMIT") {
        "" => assert!(v["commit"].is_null(), "{v}"),
        c => assert_eq!(v["commit"], c),
    }
    let (s, v) = call(&app, "GET", "/api/nope", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert!(v["error"].is_string());
    let (_, kinds) = call(&app, "GET", "/api/task-kinds", None).await;
    assert_eq!(kinds.as_array().unwrap().len(), 35);
    let kind = |k: &str| kinds.as_array().unwrap().iter().find(|x| x["kind"] == k).unwrap().clone();
    assert_eq!(kind("net_topology")["requires"].clone(), json!(["ssh"]), "LLDP neighbors over the switch CLI");
    assert_eq!((kind("pbs")["requires"].clone(), kind("pbs")["playbook"].as_str()), (json!(["pbs"]), Some("pbs.yml")));
    assert_eq!((kind("backup_coverage")["requires"].clone(), kind("backup_coverage")["playbook"].as_str()),
        (json!(["proxmox"]), Some("backup_coverage.yml")), "a native playbook");
    assert!(kind("log_analysis")["playbook"].is_null(), "runs inside the backend");
    let ws = kinds.as_array().unwrap().iter().find(|k| k["kind"] == "webserver").unwrap();
    assert_eq!(ws["requires"], json!(["apache", "nginx"]));
    let cl = kinds.as_array().unwrap().iter().find(|k| k["kind"] == "cleanup").unwrap();
    assert_eq!((cl["group"].as_str(), cl["changes_server"].as_bool(), cl["requires"].clone()), (Some("maintenance"), Some(true), json!(["linux"])));
    let ar = kinds.as_array().unwrap().iter().find(|k| k["kind"] == "autoremove").unwrap();
    assert_eq!((ar["group"].as_str(), ar["changes_server"].as_bool(), ar["playbook"].as_str()), (Some("maintenance"), Some(true), Some("autoremove.yml")));
    let la = kinds.as_array().unwrap().iter().find(|k| k["kind"] == "log_analysis").unwrap();
    assert_eq!((la["group"].as_str(), la["category"].as_str(), la["playbook"].is_null()), (Some("analyze"), Some("analyze"), true));
    let rb = kinds.as_array().unwrap().iter().find(|k| k["kind"] == "reboot").unwrap();
    assert_eq!((rb["group"].as_str(), rb["changes_server"].as_bool()), (Some("maintenance"), Some(true)));
    assert_eq!(call(&app, "GET", "/api/task-kinds/log_analysis/playbook", None).await.0, StatusCode::NOT_FOUND);
    assert_eq!(call(&app, "GET", "/api/task-kinds/reboot/playbook", None).await.0, StatusCode::OK);
    let upg = kinds.as_array().unwrap().iter().find(|k| k["kind"] == "upgrade").unwrap();
    assert_eq!(upg["category"], "maintenance");
    assert_eq!(upg["group"], "maintenance");
    assert_eq!(upg["playbook"], "upgrade.yml");
    let net = kinds.as_array().unwrap().iter().find(|k| k["kind"] == "network").unwrap();
    assert_eq!(net["category"], "health");
    assert_eq!(net["playbook"], "network.yml");
    assert!(net["params"].as_array().unwrap().iter().any(|p| p["key"] == "target_host"));
    let (s, pb) = call(&app, "GET", "/api/task-kinds/network/playbook", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(pb["playbook"], "network.yml");
    assert!(pb["path"].as_str().unwrap().ends_with("ansible/playbooks/network.yml"));
    assert!(pb["content"].as_str().unwrap().contains("Check network connectivity"));
    assert_eq!(call(&app, "GET", "/api/task-kinds/bogus/playbook", None).await.0, StatusCode::NOT_FOUND);
    assert_eq!(call(&app, "GET", "/api/task-kinds/..%2F..%2Fetc%2Fpasswd/playbook", None).await.0, StatusCode::NOT_FOUND);

    // ---- seeded tasks ----
    let (_, tasks) = call(&app, "GET", "/api/tasks", None).await;
    let tasks = tasks.as_array().unwrap().clone();
    assert_eq!(tasks.len(), 34);
    for k in ["disk_io", "net_io", "containers", "libvirt", "lvm", "services", "disk_health", "vulnerabilities", "lxc", "proxmox", "pfsense", "opnsense", "webserver"] {
        assert_eq!(tasks.iter().find(|t| t["kind"] == k).unwrap()["periodic"], true, "{k} is a periodic monitoring task");
    }
    for k in ["reboot", "log_analysis", "autoremove", "cleanup", "release_upgrade"] {
        assert_eq!(tasks.iter().find(|t| t["kind"] == k).unwrap()["periodic"], false, "{k} is seeded as manual task");
    }
    let upgrade_task = tasks.iter().find(|t| t["kind"] == "upgrade").unwrap().clone();
    assert_eq!(upgrade_task["periodic"], false, "server updates are not run periodically by default");
    assert_eq!(upgrade_task["parameters"]["reboot_if_required"], false);
    let ru = tasks.iter().find(|t| t["kind"] == "release_upgrade").unwrap();
    assert_eq!(ru["parameters"]["check_only"], true, "release upgrade checks by default");
    let cpu_task = tasks.iter().find(|t| t["kind"] == "cpu").unwrap();
    assert_eq!(cpu_task["periodic"], true);
    assert_eq!(cpu_task["interval_seconds"], Value::Null);
    assert_eq!(cpu_task["effective_interval_seconds"], 600);
    assert_eq!(tasks.iter().find(|t| t["kind"] == "packages").unwrap()["effective_interval_seconds"], 3600);

    // ---- settings ----
    let (_, st) = call(&app, "GET", "/api/settings", None).await;
    assert_eq!(st["default_interval_seconds"], 600);
    assert_eq!(st["mute_durations_seconds"], json!([300, 86400, 604800, 0]));
    let mut bad = st.clone();
    bad["mute_durations_seconds"] = json!([]);
    assert_eq!(call(&app, "PUT", "/api/settings", Some(bad)).await.0, StatusCode::BAD_REQUEST);
    let mut bad = st.clone();
    bad["disk_warn"] = json!(99);
    bad["disk_crit"] = json!(90);
    assert_eq!(call(&app, "PUT", "/api/settings", Some(bad)).await.0, StatusCode::BAD_REQUEST);
    // vulnerability filter: defaults and validation
    assert_eq!((st["vuln_min_severity"].as_str(), st["vuln_only_fixable"].as_bool()), (Some("high"), Some(true)));
    let mut bad = st.clone();
    bad["vuln_min_severity"] = json!("severe");
    assert_eq!(call(&app, "PUT", "/api/settings", Some(bad)).await.0, StatusCode::BAD_REQUEST);
    let mut good = st.clone();
    good["default_interval_seconds"] = json!(300);
    let (s, v) = call(&app, "PUT", "/api/settings", Some(good)).await;
    assert_eq!((s, v["default_interval_seconds"].as_i64()), (StatusCode::OK, Some(300)));
    let (_, t) = call(&app, "GET", &format!("/api/tasks/{}", cpu_task["id"]), None).await;
    assert_eq!(t["effective_interval_seconds"], 300, "default interval applies to tasks without own interval");

    // ---- ssh keys ----
    let (s, key) =
        call(&app, "POST", "/api/ssh-keys/generate", Some(json!({"name": "deploy", "key_type": "ed25519"}))).await;
    assert_eq!(s, StatusCode::CREATED, "{key}");
    assert!(key.get("private_key").is_none(), "private key must never be returned");
    assert_eq!(key["key_type"], "ssh-ed25519");
    assert_eq!(key["used_by"], 0);
    let (s, _) = call(&app, "POST", "/api/ssh-keys", Some(json!({"name": "junk", "private_key": "nope"}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) =
        call(&app, "POST", "/api/ssh-keys/generate", Some(json!({"name": "deploy", "key_type": "ed25519"}))).await;
    assert_eq!(s, StatusCode::CONFLICT, "duplicate name");

    // ---- servers ----
    let (s, v) = call(&app, "POST", "/api/servers",
        Some(json!({"name": "web1", "hostname": "web1.example", "username": "root", "auth_method": "password"}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "password required: {v}");
    let (s, _) = call(&app, "POST", "/api/servers",
        Some(json!({"name": "x", "hostname": "-oProxyCommand=evil", "username": "root", "auth_method": "password", "password": "p"}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "option injection via hostname rejected");
    let (s, web1) = call(&app, "POST", "/api/servers", Some(json!({
        "name": "web1", "hostname": "web1.example", "username": "admin", "auth_method": "password",
        "password": "s3cret", "use_become": true}))).await;
    assert_eq!(s, StatusCode::CREATED);
    assert_eq!(web1["has_password"], true);
    assert_eq!(web1["port"], 22);
    assert!(web1.get("password").is_none(), "password must never be returned");
    let (s, db1) = call(&app, "POST", "/api/servers", Some(json!({
        "name": "db1", "hostname": "db1.invalid", "port": 2222, "username": "admin",
        "auth_method": "key", "ssh_key_id": key["id"]}))).await;
    assert_eq!(s, StatusCode::CREATED, "{db1}");
    assert_eq!(db1["has_password"], false);

    let (s, _) = call(&app, "DELETE", &format!("/api/ssh-keys/{}", key["id"]), None).await;
    assert_eq!(s, StatusCode::CONFLICT, "key in use");
    let (_, keys) = call(&app, "GET", "/api/ssh-keys", None).await;
    assert_eq!(keys[0]["used_by"], 1);

    // edit without password keeps it
    let web1_id = web1["id"].as_i64().unwrap();
    let (s, v) = call(&app, "PUT", &format!("/api/servers/{web1_id}"), Some(json!({
        "name": "web1", "hostname": "web1.example.org", "username": "admin", "auth_method": "password",
        "password": "", "use_become": true, "description": "frontend"}))).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["hostname"], "web1.example.org");
    assert_eq!(v["has_password"], true);
    let (pw,): (Option<String>,) =
        sqlx::query_as("SELECT password FROM servers WHERE id = $1").bind(web1_id).fetch_one(&pool).await.unwrap();
    assert_eq!(pw.as_deref(), Some("s3cret"));

    // ---- topology graph and discovery ----
    // empty graph, no report yet
    let (s, v) = call(&app, "GET", "/api/topology", None).await;
    assert_eq!((s, v), (StatusCode::OK, json!({"nodes": [], "edges": []})));
    let (s, v) = call(&app, "GET", "/api/topology/discovery", None).await;
    assert_eq!((s, v), (StatusCode::OK, Value::Null));
    // validation: no seeds, unknown seed, not a switch, bad params
    let (s, v) = call(&app, "POST", "/api/topology/discover", Some(json!({"seeds": []}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(v["error"].as_str().unwrap().contains("seed"), "{v}");
    let (s, v) = call(&app, "POST", "/api/topology/discover", Some(json!({"seeds": [9999]}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(v["error"].as_str().unwrap().contains("not found"), "{v}");
    let (s, v) = call(&app, "POST", "/api/topology/discover", Some(json!({"seeds": [web1_id]}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(v["error"].as_str().unwrap().contains("not a switch"), "{v}");
    for bad in [json!({"seeds": [1], "max_depth": 0}), json!({"seeds": [1], "timeout_secs": 1}), json!({"seeds": [1], "allowed_networks": ["nope"]})] {
        let (s, v) = call(&app, "POST", "/api/topology/discover", Some(bad)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    }
    // a switch without SSH login cannot be a seed
    let (s, sw) = call(&app, "POST", "/api/servers", Some(json!({
        "name": "sw-snmp", "hostname": "10.0.0.1", "username": "", "auth_method": "password",
        "device_type": "switch", "snmp": {"enabled": true, "version": "2c", "community": "public"}}))).await;
    assert_eq!(s, StatusCode::CREATED, "{sw}");
    let (s, v) = call(&app, "POST", "/api/topology/discover", Some(json!({"seeds": [sw["id"]]}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(v["error"].as_str().unwrap().contains("no SSH login"), "{v}");

    // a graph from a stored LLDP result: the switch sees two neighbors, one of
    // them an unmanaged printer
    let lldp = json!({"available": true, "platform": "lenovo_cnos", "error": null, "lldp_enabled": true,
        "device_name": "sw-snmp", "neighbors": [
            {"local_port": "Ethernet1/1", "device_id": "printer", "port_id": "eth0", "hold_time": 120, "capabilities": "S",
             "chassis_id": null, "mgmt_addresses": [], "system_description": null}]});
    sqlx::query("INSERT INTO results (server_id, kind, data) VALUES ($1, 'net_topology', $2)")
        .bind(sw["id"].as_i64().unwrap())
        .bind(&lldp)
        .execute(&pool)
        .await
        .unwrap();
    let (s, v) = call(&app, "GET", "/api/topology", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["nodes"].as_array().unwrap().len(), 2, "{v}");
    assert!(v["nodes"].as_array().unwrap().iter().any(|n| n["kind"] == "device" && n["server_id"] == sw["id"]));
    let printer = v["nodes"].as_array().unwrap().iter().find(|n| n["label"] == "printer").unwrap();
    assert_eq!(printer["kind"], "unmanaged");
    assert_eq!(v["edges"].as_array().unwrap().len(), 1, "{v}");
    assert!(!v["edges"][0]["both_seen"].as_bool().unwrap(), "one-sided link");

    // ---- network analysis (live capture) ----
    let (s, v) = call(&app, "GET", "/api/net-analysis/prefs", None).await;
    assert_eq!((s, v.as_array().unwrap().len()), (StatusCode::OK, 0), "{v}");
    let (s, _) = call(&app, "PUT", "/api/net-analysis/prefs/99999", Some(json!({"filter": "port 443"}))).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "unknown server");
    let (s, _) = call(&app, "PUT", &format!("/api/net-analysis/prefs/{web1_id}"), Some(json!({"tool": "nmap"}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "invalid tool");
    let (s, _) = call(&app, "PUT", &format!("/api/net-analysis/prefs/{web1_id}"), Some(json!({"filter": "a\nb"}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "filter with control characters");
    let (s, v) = call(&app, "PUT", &format!("/api/net-analysis/prefs/{web1_id}"),
        Some(json!({"filter": "port 443", "interface": "eth0", "tool": "auto"}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!((v["filter"].as_str(), v["interface"].as_str(), v["tool"].as_str()), (Some("port 443"), Some("eth0"), Some("auto")));
    let (s, v) = call(&app, "PUT", &format!("/api/net-analysis/prefs/{web1_id}"), Some(json!({"tool": "tcpdump"}))).await;
    assert_eq!((s, v["filter"].as_str(), v["tool"].as_str()), (StatusCode::OK, Some("port 443"), Some("tcpdump")), "omitted = keep");
    let (s, v) = call(&app, "GET", "/api/net-analysis/prefs", None).await;
    assert_eq!(v.as_array().unwrap().len(), 1);

    // start: no interface selected is rejected before connecting anywhere
    let (s, _) = call(&app, "PUT", &format!("/api/net-analysis/prefs/{web1_id}"), Some(json!({"interface": ""}))).await;
    assert_eq!(s, StatusCode::OK);
    let (s, v) = call(&app, "POST", "/api/net-analysis/start", Some(json!({"servers": [{"server_id": web1_id}]}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert!(v["errors"][0]["error"].as_str().unwrap().contains("no interface"), "{v}");
    let (s, v) = call(&app, "POST", "/api/net-analysis/start", Some(json!({"servers": [{"server_id": web1_id, "filter": "bad\nfilter"}]}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "invalid filter");
    // real start against web1.example.org (never resolves): sshpass may or
    // may not be installed on the machine running the tests – either the
    // capture starts (and fails in the background) or spawning it fails
    let (s, v) = call(&app, "POST", "/api/net-analysis/start",
        Some(json!({"servers": [{"server_id": web1_id, "interface": "eth0", "tool": "tcpdump"}]}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let started_count = v["started"].as_array().unwrap().len();
    assert!(
        started_count == 1
            || v["errors"].as_array().unwrap().iter().any(|e| e["error"].as_str().unwrap().contains("sshpass")),
        "{v}"
    );
    let (s, v) = call(&app, "POST", "/api/net-analysis/stop", Some(json!({"server_ids": []}))).await;
    assert_eq!((s, v["stopped"].as_array().unwrap().len()), (StatusCode::OK, started_count), "{v}");
    let (s, v) = call(&app, "GET", "/api/net-analysis/state", None).await;
    assert_eq!((s, v.as_array().unwrap().len()), (StatusCode::OK, 0), "{v}");

    // ---- tasks CRUD ----
    let (s, v) = call(&app, "POST", "/api/tasks", Some(json!({
        "name": "evil", "kind": "cpu", "parameters": {"ansible_ssh_common_args": "-oProxyCommand=x"}}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    let (s, _) = call(&app, "POST", "/api/tasks", Some(json!({"name": "fast", "kind": "cpu", "interval_seconds": 5}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, t) = call(&app, "POST", "/api/tasks", Some(json!({
        "name": "Ping gateway", "kind": "network", "parameters": {"target_host": "10.0.0.1", "check_port": "443"},
        "server_ids": [web1_id, web1_id]}))).await;
    assert_eq!(s, StatusCode::CREATED, "{t}");
    assert_eq!(t["periodic"], true, "periodic by default");
    assert_eq!(t["parameters"], json!({"target_host": "10.0.0.1", "ping_count": 3, "check_port": 443}));
    assert_eq!(t["server_ids"], json!([web1_id]));
    assert_eq!((t["all_servers"].as_bool(), t["excluded_server_ids"].clone()), (Some(false), json!([])));
    let tid = t["id"].as_i64().unwrap();
    let (s, t2) = call(&app, "PUT", &format!("/api/tasks/{tid}"), Some(json!({
        "name": "Ping gateway", "kind": "network", "parameters": {"target_host": "10.0.0.254"},
        "periodic": false, "interval_seconds": 120}))).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(t2["periodic"], false);
    assert_eq!(t2["effective_interval_seconds"], 120);
    assert_eq!(t2["server_ids"], json!([]));
    assert_eq!(t2["all_servers"], true, "no targets given (old clients): all servers");
    let db1_id = db1["id"].as_i64().unwrap();
    let body = |all: bool, servers: Value, excluded: Value| json!({"name": "Ping gateway", "kind": "network",
        "all_servers": all, "server_ids": servers, "excluded_server_ids": excluded});
    let (s, t3) = call(&app, "PUT", &format!("/api/tasks/{tid}"), Some(body(false, json!([]), json!([])))).await;
    assert_eq!((s, t3["all_servers"].as_bool()), (StatusCode::OK, Some(false)), "explicitly nowhere");
    let (s, t3) = call(&app, "PUT", &format!("/api/tasks/{tid}"), Some(body(true, json!([]), json!([db1_id])))).await;
    assert_eq!((s, t3["excluded_server_ids"].clone()), (StatusCode::OK, json!([db1_id])));
    let (s, v) = call(&app, "PUT", &format!("/api/tasks/{tid}"), Some(body(false, json!([999999]), json!([])))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    let (s, _) = call(&app, "PUT", &format!("/api/tasks/{tid}"), Some(body(true, json!([]), json!([999999])))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);

    // ---- per-server task selection (same targets as the task dialog) ----
    let set = |server: i64, runs: bool| {
        let app = app.clone();
        async move { call(&app, "PUT", &format!("/api/servers/{server}/tasks/{tid}"), Some(json!({"runs": runs}))).await }
    };
    let (s, v) = set(web1_id, false).await; // all servers except db1 -> also except web1
    assert_eq!((s, v["all_servers"].as_bool(), v["excluded_server_ids"].clone()), (StatusCode::OK, Some(true), json!([web1_id, db1_id])), "{v}");
    let (_, v) = set(db1_id, true).await;
    assert_eq!(v["excluded_server_ids"], json!([web1_id]), "re-included: exclusion removed");
    call(&app, "PUT", &format!("/api/tasks/{tid}"), Some(body(false, json!([]), json!([])))).await;
    let (_, v) = set(web1_id, true).await;
    assert_eq!((v["server_ids"].clone(), v["all_servers"].as_bool()), (json!([web1_id]), Some(false)), "explicit entry");
    let (_, v) = set(web1_id, false).await;
    assert_eq!((v["server_ids"].clone(), v["excluded_server_ids"].clone()), (json!([]), json!([])), "back to nowhere");
    assert_eq!(set(999999, true).await.0, StatusCode::NOT_FOUND);
    assert_eq!(call(&app, "PUT", &format!("/api/servers/{web1_id}/tasks/999999"), Some(json!({"runs": true}))).await.0, StatusCode::NOT_FOUND);
    assert_eq!(call(&app, "DELETE", &format!("/api/tasks/{tid}"), None).await.0, StatusCode::NO_CONTENT);
    assert_eq!(call(&app, "GET", &format!("/api/tasks/{tid}"), None).await.0, StatusCode::NOT_FOUND);

    // ---- own playbooks ----
    let (_, ver) = call(&app, "GET", "/api/version", None).await;
    assert_eq!(ver["features"]["custom_playbooks"], true);
    let custom_pb = "- hosts: all\n  gather_facts: false\n  tasks:\n    - ansible.builtin.copy:\n        content: '{\"status\": \"ok\"}'\n        dest: \"{{ output_file }}\"\n      delegate_to: localhost\n";
    let (s, v) = call(&app, "POST", "/api/tasks", Some(json!({"name": "c0", "kind": "custom"}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "custom needs a playbook: {v}");
    let (s, v) = call(&app, "POST", "/api/tasks", Some(json!({"name": "c1", "kind": "custom", "playbook": "- hosts: all\n  tasks: [oops"}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(v["error"].as_str().unwrap().contains("syntax"), "{v}");
    let (s, c) = call(&app, "POST", "/api/tasks", Some(json!({"name": "c2", "kind": "custom", "playbook": custom_pb}))).await;
    assert_eq!(s, StatusCode::CREATED, "{c}");
    assert_eq!(c["playbook"], custom_pb);
    let builtin = std::fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../ansible/playbooks/cpu.yml")).unwrap();
    let (s, t) = call(&app, "POST", "/api/tasks", Some(json!({"name": "cpu copy", "kind": "cpu", "playbook": format!("{builtin}\n\n")}))).await;
    assert_eq!((s, t["playbook"].clone()), (StatusCode::CREATED, Value::Null), "unchanged copy = built-in");
    let edited = builtin.replace("Collect", "Collect (edited)");
    assert_ne!(edited, builtin);
    let (s, t2) = call(&app, "PUT", &format!("/api/tasks/{}", t["id"]), Some(json!({"name": "cpu copy", "kind": "cpu", "playbook": edited}))).await;
    assert_eq!((s, t2["playbook"].as_str()), (StatusCode::OK, Some(edited.as_str())), "{t2}");
    let (s, v) = call(&app, "POST", "/api/tasks", Some(json!({"name": "la", "kind": "log_analysis", "playbook": custom_pb}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "internal kinds have no playbook: {v}");
    let (_, chk) = call(&app, "POST", "/api/playbooks/check", Some(json!({"content": custom_pb}))).await;
    assert_eq!(chk["ok"], true, "{chk}");
    let (_, chk) = call(&app, "POST", "/api/playbooks/check", Some(json!({"content": "- hosts: all\n  tasks:\n    - nosuchmodule_xyz: {}\n"}))).await;
    assert_eq!(chk["ok"], false, "{chk}");
    assert_eq!(call(&app, "GET", "/api/task-kinds/custom/playbook", None).await.0, StatusCode::NOT_FOUND);
    for id in [&c["id"], &t["id"]] {
        assert_eq!(call(&app, "DELETE", &format!("/api/tasks/{id}"), None).await.0, StatusCode::NO_CONTENT);
    }

    // ---- status ----
    let (_, all) = call(&app, "GET", "/api/status", None).await;
    assert!(all.as_array().unwrap().iter().all(|s| s["status"] == "unknown"), "never contacted => unknown");

    // simulate collected data for web1: a successful run + results
    let cpu_tid = cpu_task["id"].as_i64().unwrap();
    let insert_result = |kind: &'static str, data: Value| {
        let pool = pool.clone();
        async move {
            let (run_id,): (i64,) = sqlx::query_as(
                "INSERT INTO task_runs (task_id, server_id, kind, status, finished_at, duration_ms)
                 VALUES ($1, $2, $3, 'success', now(), 1) RETURNING id",
            )
            .bind(cpu_tid)
            .bind(web1_id)
            .bind(kind)
            .fetch_one(&pool)
            .await
            .unwrap();
            sqlx::query("INSERT INTO results (server_id, task_id, run_id, kind, data) VALUES ($1, $2, $3, $4, $5)")
                .bind(web1_id)
                .bind(cpu_tid)
                .bind(run_id)
                .bind(kind)
                .bind(data)
                .execute(&pool)
                .await
                .unwrap();
        }
    };
    insert_result("cpu", json!({"load1": 0.1, "load5": 0.2, "load15": 0.1, "cpu_count": 2, "running_procs": 1, "total_procs": 50})).await;
    let (_, st) = call(&app, "GET", &format!("/api/servers/{web1_id}/status"), None).await;
    assert_eq!(st["status"], "green", "{st}");
    assert_eq!(st["summary"]["cpu_load_per_core"], 0.1);
    assert!(st["last_contact"].is_string());

    insert_result("updates", json!({"pkg_mgr": "apt", "upgradable": [{"name": "openssl", "version": "3.0.13", "repo": "security"}], "removable": []})).await;
    let (_, st) = call(&app, "GET", &format!("/api/servers/{web1_id}/status"), None).await;
    assert_eq!(st["status"], "yellow");
    assert_eq!(st["summary"]["upgradable_count"], 1);

    insert_result("cpu", json!({"load1": 9.0, "load5": 9.0, "load15": 9.0, "cpu_count": 2, "running_procs": 9, "total_procs": 50})).await;
    let (_, st) = call(&app, "GET", &format!("/api/servers/{web1_id}/status"), None).await;
    assert_eq!(st["status"], "red");
    assert_eq!(st["issues"][0]["severity"], "critical");
    assert_eq!(st["latest"]["cpu"]["data"]["load5"], 9.0);

    // vulnerabilities: the saved filter decides which entries become issues
    insert_result("vulnerabilities", json!({
        "available": true, "source": "osv", "ecosystem": "Debian:12", "error": null, "checked_packages": 2, "not_covered": [],
        "vulns": [
            {"id": "CVE-2024-1", "aliases": ["CVE-2024-1"], "package": "openssl", "installed": "1", "fixed": "2", "severity": "high"},
            {"id": "CVE-2024-2", "aliases": ["CVE-2024-2"], "package": "bash", "installed": "1", "fixed": "2", "severity": "medium"}
        ],
        "filter": {"min_severity": null, "only_fixable": null}
    })).await;
    let vuln_issues = |st: &Value| -> Vec<(String, String)> {
        st["issues"].as_array().unwrap().iter().filter(|i| i["category"] == "vulnerabilities")
            .map(|i| (i["subject"].as_str().unwrap().to_string(), i["severity"].as_str().unwrap().to_string())).collect()
    };
    let (_, st) = call(&app, "GET", &format!("/api/servers/{web1_id}/status"), None).await;
    assert_eq!(vuln_issues(&st), [("openssl".to_string(), "critical".to_string())], "default: high and above with a fix");
    let (_, mut gs) = call(&app, "GET", "/api/settings", None).await;
    gs["vuln_min_severity"] = json!("medium");
    assert_eq!(call(&app, "PUT", "/api/settings", Some(gs.clone())).await.0, StatusCode::OK);
    let (_, st) = call(&app, "GET", &format!("/api/servers/{web1_id}/status"), None).await;
    assert_eq!(vuln_issues(&st).len(), 2, "medium admitted: {:?}", vuln_issues(&st));
    assert!(vuln_issues(&st).contains(&("bash".to_string(), "warning".to_string())));
    gs["vuln_min_severity"] = json!("critical");
    call(&app, "PUT", "/api/settings", Some(gs)).await;
    let (_, st) = call(&app, "GET", &format!("/api/servers/{web1_id}/status"), None).await;
    assert!(vuln_issues(&st).is_empty());
    assert_eq!(st["latest"]["vulnerabilities"]["data"]["vulns"].as_array().unwrap().len(), 2, "the list keeps everything");

    insert_result("packages", json!({"count": 2, "packages": [{"name": "a", "version": "1", "arch": "x"}, {"name": "b", "version": "2", "arch": "x"}]})).await;
    let (_, st) = call(&app, "GET", &format!("/api/servers/{web1_id}/status"), None).await;
    assert_eq!(st["latest"]["packages"]["data"], json!({"count": 2}), "package list not inlined in status");
    let (_, pk) = call(&app, "GET", &format!("/api/servers/{web1_id}/packages"), None).await;
    assert_eq!(pk["data"]["packages"].as_array().unwrap().len(), 2);

    // a failed newer cpu run: the old (critical) cpu data must no longer drive the status
    sqlx::query(
        "INSERT INTO task_runs (task_id, server_id, kind, status, error, started_at, finished_at)
         VALUES ($1, $2, 'cpu', 'failed', 'boom', now() + interval '1 second', now() + interval '1 second')",
    )
    .bind(cpu_tid)
    .bind(web1_id)
    .execute(&pool)
    .await
    .unwrap();
    let (_, st) = call(&app, "GET", &format!("/api/servers/{web1_id}/status"), None).await;
    assert_eq!(st["status"], "yellow", "{st}");
    assert!(st["issues"].as_array().unwrap().iter().any(|i| i["message"] == "Last CPU load run failed: boom"));
    assert_eq!(st["latest"]["cpu"]["data"]["load5"], 9.0, "outdated data is still shown");

    // history oldest first
    let (_, hist) = call(&app, "GET", &format!("/api/servers/{web1_id}/results?kind=cpu"), None).await;
    let hist = hist.as_array().unwrap();
    assert_eq!(hist.len(), 2);
    assert_eq!(hist[0]["data"]["load5"], 0.2);
    assert_eq!(hist[1]["data"]["load5"], 9.0);
    assert_eq!(call(&app, "GET", &format!("/api/servers/{web1_id}/results?kind=bogus"), None).await.0, StatusCode::BAD_REQUEST);

    // unreachable run turns status red with a contact issue
    sqlx::query(
        "INSERT INTO task_runs (task_id, server_id, kind, status, unreachable, error, started_at, finished_at)
         VALUES ($1, $2, 'cpu', 'failed', true, 'Connection refused', now() + interval '1 second', now() + interval '1 second')",
    )
    .bind(cpu_tid)
    .bind(db1["id"].as_i64().unwrap())
    .execute(&pool)
    .await
    .unwrap();
    let (_, all) = call(&app, "GET", "/api/status", None).await;
    let db1_status = all.as_array().unwrap().iter().find(|s| s["server"]["name"] == "db1").unwrap();
    assert_eq!(db1_status["status"], "red");
    assert_eq!(db1_status["issues"][0]["category"], "contact");

    // runs endpoint
    let (_, runs) = call(&app, "GET", &format!("/api/runs?server_id={web1_id}&limit=2"), None).await;
    assert_eq!(runs.as_array().unwrap().len(), 2);
    assert_eq!(runs[0]["server_name"], "web1");
    let (s, run) = call(&app, "GET", &format!("/api/runs/{}", runs[0]["id"]), None).await;
    assert_eq!(s, StatusCode::OK);
    assert!(run["output"].is_string());

    // ---- logs ----
    let (log_id,): (i64,) = sqlx::query_as(
        "INSERT INTO log_files (server_id, path, size_bytes, error_count, warning_count, findings, content)
         VALUES ($1, '/var/log/syslog', 20, 1, 0, $2, 'ok\nERROR boom\n') RETURNING id",
    )
    .bind(web1_id)
    .bind(json!([{"line_no": 2, "severity": "error", "line": "ERROR boom"}]))
    .fetch_one(&pool)
    .await
    .unwrap();
    let (_, logs) = call(&app, "GET", &format!("/api/servers/{web1_id}/logs"), None).await;
    assert_eq!(logs[0]["path"], "/var/log/syslog");
    assert!(logs[0].get("content").is_none());
    let (_, lf) = call(&app, "GET", &format!("/api/logs/{log_id}"), None).await;
    assert_eq!(lf["findings"][0]["line_no"], 2);
    assert!(lf["content"].as_str().unwrap().contains("ERROR boom"));

    // ---- run endpoints validation ----
    let (s, _) = call(&app, "POST", "/api/tasks/999999/run", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // ---- mutes ----
    // web1 is yellow now: upgradable packages + failed cpu run
    let status_of = |id: i64| {
        let app = app.clone();
        async move { call(&app, "GET", &format!("/api/servers/{id}/status"), None).await.1 }
    };
    assert_eq!(status_of(web1_id).await["status"], "yellow");
    for bad in [
        json!({"server_id": web1_id, "category": "bogus", "duration_seconds": 300}),
        json!({"server_id": web1_id, "category": "updates", "duration_seconds": -1}),
    ] {
        assert_eq!(call(&app, "POST", "/api/mutes", Some(bad)).await.0, StatusCode::BAD_REQUEST);
    }
    let (s, _) = call(&app, "POST", "/api/mutes", Some(json!({"server_id": 999999, "category": "*"}))).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // a mute of one entry (subject) leaves the other entries of the category active
    let (s, me) = call(&app, "POST", "/api/mutes",
        Some(json!({"server_id": web1_id, "category": "updates", "subject": "removable", "duration_seconds": 300}))).await;
    assert_eq!((s, me["subject"].as_str()), (StatusCode::CREATED, Some("removable")), "{me}");
    let st = status_of(web1_id).await;
    let upd = st["issues"].as_array().unwrap().iter().find(|i| i["category"] == "updates").unwrap().clone();
    assert_eq!((upd["subject"].as_str(), upd["muted"].as_bool()), (Some("upgradable"), Some(false)), "{st}");
    let (s, _) = call(&app, "POST", "/api/mutes", Some(json!({"server_id": web1_id, "category": "*", "subject": "x"}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "'*' takes no subject");
    assert_eq!(call(&app, "DELETE", &format!("/api/mutes/{}", me["id"]), None).await.0, StatusCode::NO_CONTENT);

    let (s, m1) = call(&app, "POST", "/api/mutes",
        Some(json!({"server_id": web1_id, "category": "updates", "duration_seconds": 300, "reason": "patch window"}))).await;
    assert_eq!(s, StatusCode::CREATED, "{m1}");
    assert!(m1["muted_until"].is_string());
    assert_eq!(m1["reason"], "patch window");
    let st = status_of(web1_id).await;
    assert_eq!(st["status"], "yellow", "cpu run failure still active: {st}");
    assert_eq!(st["mutes"].as_array().unwrap().len(), 1);
    let upd = st["issues"].as_array().unwrap().iter().find(|i| i["category"] == "updates").unwrap().clone();
    assert_eq!(upd["muted"], true);

    // mute everything indefinitely => green
    let (_, m2) = call(&app, "POST", "/api/mutes", Some(json!({"server_id": web1_id, "category": "*", "duration_seconds": 0}))).await;
    assert_eq!(m2["muted_until"], Value::Null, "0 = indefinitely");
    assert_eq!(status_of(web1_id).await["status"], "green");
    let (_, all) = call(&app, "GET", "/api/status", None).await;
    let w = all.as_array().unwrap().iter().find(|s| s["server"]["id"] == web1_id).unwrap();
    assert_eq!(w["status"], "green");

    // re-muting replaces (extends) the existing mute
    let (_, m3) = call(&app, "POST", "/api/mutes", Some(json!({"server_id": web1_id, "category": "*", "duration_seconds": 86400}))).await;
    assert_eq!(m3["id"], m2["id"]);
    assert!(m3["muted_until"].is_string());
    let (_, list) = call(&app, "GET", &format!("/api/mutes?server_id={web1_id}"), None).await;
    assert_eq!(list.as_array().unwrap().len(), 2);

    // expired mutes are ignored
    sqlx::query("UPDATE mutes SET muted_until = now() - interval '1 minute' WHERE id = $1")
        .bind(m3["id"].as_i64().unwrap())
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(status_of(web1_id).await["status"], "yellow");
    let (_, list) = call(&app, "GET", "/api/mutes", None).await;
    assert_eq!(list.as_array().unwrap().len(), 1);

    // unmute
    assert_eq!(call(&app, "DELETE", &format!("/api/mutes/{}", m1["id"]), None).await.0, StatusCode::NO_CONTENT);
    assert_eq!(call(&app, "DELETE", &format!("/api/mutes/{}", m1["id"]), None).await.0, StatusCode::NOT_FOUND);
    let st = status_of(web1_id).await;
    assert!(st["issues"].as_array().unwrap().iter().all(|i| i["muted"] == false));
    assert!(st["mutes"].as_array().unwrap().is_empty());

    // ---- run tasks on a server (db1.invalid never resolves: runs fail without network access) ----
    let db1_id = db1["id"].as_i64().unwrap();
    let upgrade_id = upgrade_task["id"].as_i64().unwrap();
    let run = |body: Option<Value>| {
        let app = app.clone();
        async move { call(&app, "POST", &format!("/api/servers/{db1_id}/run"), body).await }
    };
    // no selection: all enabled monitoring tasks, never the server update –
    // capabilities are not detected yet, so no capability specific tasks
    let (_, srv) = call(&app, "GET", &format!("/api/servers/{db1_id}"), None).await;
    assert_eq!(srv["capabilities"], Value::Null, "{srv}");
    let monitoring_sql = "SELECT count(*) FROM tasks WHERE enabled AND kind NOT IN ('upgrade', 'autoremove', 'cleanup', 'reboot', 'log_analysis', 'release_upgrade', \
        'containers', 'libvirt', 'lvm', 'lxc', 'proxmox', 'pfsense', 'opnsense', 'webserver', 'pbs', 'backup_coverage', 'snmp', 'mac_table', 'net_info', 'net_topology') AND (all_servers OR $1 = ANY(server_ids)) AND NOT $1 = ANY(excluded_server_ids)";
    let enabled_monitoring = sqlx::query_as::<_, (i64,)>(monitoring_sql)
    .bind(db1_id)
    .fetch_one(&pool)
    .await
    .unwrap()
    .0;
    let (s, v) = run(None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["queued"], enabled_monitoring, "{v}");
    // explicit selection, including the update task
    let (s, v) = run(Some(json!({"task_ids": [upgrade_id, upgrade_id]}))).await;
    assert_eq!((s, v["queued"].as_i64()), (StatusCode::OK, Some(1)), "{v}");
    assert_eq!(run(Some(json!({"task_ids": []}))).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(run(Some(json!({"task_ids": [999999]}))).await.0, StatusCode::NOT_FOUND);
    let (_, only_web1) = call(&app, "POST", "/api/tasks",
        Some(json!({"name": "web1 only", "kind": "cpu", "server_ids": [web1_id]}))).await;
    let (s, v) = run(Some(json!({"task_ids": [only_web1["id"]]}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");

    // ---- capabilities (from the latest os_info result), on a fresh server ----
    let (s, fw1) = call(&app, "POST", "/api/servers", Some(json!({
        "name": "fw1", "hostname": "fw1.invalid", "username": "admin", "auth_method": "password", "password": "x"}))).await;
    assert_eq!(s, StatusCode::CREATED, "{fw1}");
    let fw1_id = fw1["id"].as_i64().unwrap();
    assert_eq!(fw1["capabilities"], Value::Null, "not detected yet");
    let run_fw = |body: Option<Value>| {
        let app = app.clone();
        async move { call(&app, "POST", &format!("/api/servers/{fw1_id}/run"), body).await }
    };
    let task_id = |kind: &str| tasks.iter().find(|t| t["kind"] == kind).unwrap()["id"].as_i64().unwrap();
    let (s, v) = run_fw(Some(json!({"task_ids": [task_id("webserver")]}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "not detected yet: {v}");
    assert!(v["error"].as_str().unwrap_or_default().contains("OS information"), "{v}");
    // capabilities set in the server dialog (manually or probed); omitted on update = kept
    let fw_input = |caps: Option<Value>| {
        let mut v = json!({"name": "fw1", "hostname": "fw1.invalid", "username": "admin", "auth_method": "password"});
        if let Some(c) = caps {
            v["capabilities"] = c;
        }
        v
    };
    let (s, v) = call(&app, "PUT", &format!("/api/servers/{fw1_id}"), Some(fw_input(Some(json!(["Bad Cap"]))))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    let (s, srv) = call(&app, "PUT", &format!("/api/servers/{fw1_id}"), Some(fw_input(Some(json!(["pfsense", "freebsd", "bsd", "bsd"]))))).await;
    assert_eq!((s, srv["capabilities"].clone()), (StatusCode::OK, json!(["bsd", "freebsd", "pfsense"])), "sorted, deduplicated");
    let (_, srv) = call(&app, "PUT", &format!("/api/servers/{fw1_id}"), Some(fw_input(None))).await;
    assert_eq!(srv["capabilities"], json!(["bsd", "freebsd", "pfsense"]), "omitted: kept");
    let (s, created) = call(&app, "POST", "/api/servers", Some(json!({"name": "web9", "hostname": "web9.invalid", "username": "u",
        "auth_method": "password", "password": "x", "capabilities": ["linux", "nginx"]}))).await;
    assert_eq!((s, created["capabilities"].clone()), (StatusCode::CREATED, json!(["linux", "nginx"])));
    assert_eq!(call(&app, "DELETE", &format!("/api/servers/{}", created["id"]), None).await.0, StatusCode::NO_CONTENT);
    // probe: unsaved values, nothing stored; an unreachable host is a failed probe, not an error
    let (s, v) = call(&app, "POST", "/api/servers/probe", Some(json!({"name": "x", "hostname": "probe.invalid", "username": "u",
        "auth_method": "password", "password": "x"}))).await;
    assert_eq!((s, v["success"].as_bool(), v["capabilities"].clone()), (StatusCode::OK, Some(false), Value::Null), "{v}");
    assert!(!v["message"].as_str().unwrap_or_default().is_empty());
    let (s, _) = call(&app, "POST", "/api/servers/probe", Some(json!({"name": "x", "hostname": "h", "username": "u", "auth_method": "password"}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "password required for a new server");
    let (s, v) = call(&app, "POST", "/api/servers/probe", Some(json!({"name": "x", "hostname": "fw1.invalid", "username": "admin",
        "auth_method": "password", "server_id": fw1_id}))).await;
    assert_eq!((s, v["success"].as_bool()), (StatusCode::OK, Some(false)), "stored password of an existing server is used: {v}");
    let (s, v) = run_fw(Some(json!({"task_ids": [task_id("webserver")]}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(v["error"].as_str().unwrap_or_default().contains("detected: bsd, freebsd, pfsense"), "{v}");
    let (s, v) = call(&app, "POST", &format!("/api/tasks/{}/run", task_id("disk_io")), Some(json!({"server_id": fw1_id}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "Linux only: {v}");
    let (s, v) = run_fw(None).await;
    let generic: (i64,) = sqlx::query_as(
        "SELECT count(*) FROM tasks WHERE enabled AND all_servers AND excluded_server_ids = '{}' \
         AND kind IN ('cpu', 'memory', 'disk', 'network', 'os_info', 'packages', 'logs', 'vulnerabilities', 'pfsense')")
        .fetch_one(&pool).await.unwrap();
    assert_eq!((s, v["queued"].as_i64()), (StatusCode::OK, Some(generic.0)), "generic tasks + pfSense on a pfSense box: {v}");

    // ---- seeding on upgrade from <= 0.0.8 (only the flag `seeded`, 9 kinds) ----
    // new kinds are added once, deleted tasks are not recreated
    sqlx::query("DELETE FROM settings WHERE key = 'seeded_kinds'").execute(&pool).await.unwrap();
    sqlx::query("DELETE FROM tasks WHERE kind IN ('upgrade', 'disk')").execute(&pool).await.unwrap();
    db::seed_default_tasks(&pool).await.unwrap();
    let kinds_now: Vec<(String, bool)> = sqlx::query_as("SELECT kind, periodic FROM tasks ORDER BY kind").fetch_all(&pool).await.unwrap();
    assert!(kinds_now.iter().any(|(k, p)| k == "upgrade" && !p), "upgrade task added, not periodic");
    assert!(!kinds_now.iter().any(|(k, _)| k == "disk"), "deleted task must not come back");
    db::seed_default_tasks(&pool).await.unwrap();
    let n: (i64,) = sqlx::query_as("SELECT count(*) FROM tasks WHERE kind = 'upgrade'").fetch_one(&pool).await.unwrap();
    assert_eq!(n.0, 1, "seeding is idempotent");

    // ---- server groups ----
    let (s, v) = call(&app, "POST", "/api/groups", Some(json!({"name": " "}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    let (s, _) = call(&app, "POST", "/api/groups", Some(json!({"name": "x", "server_ids": [999999]}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "unknown member");
    let (s, dbs) = call(&app, "POST", "/api/groups",
        Some(json!({"name": "databases", "description": "all DB servers", "server_ids": [db1_id, db1_id]}))).await;
    assert_eq!(s, StatusCode::CREATED, "{dbs}");
    assert_eq!(dbs["server_ids"], json!([db1_id]));
    let dbs_id = dbs["id"].as_i64().unwrap();
    assert_eq!(call(&app, "POST", "/api/groups", Some(json!({"name": "databases"}))).await.0, StatusCode::CONFLICT);
    let (_, web) = call(&app, "POST", "/api/groups", Some(json!({"name": "web"}))).await;
    let web_id = web["id"].as_i64().unwrap();
    // membership via the server
    let (s, srv) = call(&app, "GET", &format!("/api/servers/{db1_id}"), None).await;
    assert_eq!((s, srv["group_ids"].clone()), (StatusCode::OK, json!([dbs_id])));
    let mut db1_input = json!({"name": "db1", "hostname": "db1.invalid", "port": 2222, "username": "admin",
        "auth_method": "key", "ssh_key_id": key["id"], "group_ids": [dbs_id, web_id]});
    let (s, srv) = call(&app, "PUT", &format!("/api/servers/{db1_id}"), Some(db1_input.clone())).await;
    assert_eq!((s, srv["group_ids"].clone()), (StatusCode::OK, json!([dbs_id, web_id])), "{srv}");
    db1_input.as_object_mut().unwrap().remove("group_ids");
    let (_, srv) = call(&app, "PUT", &format!("/api/servers/{db1_id}"), Some(db1_input)).await;
    assert_eq!(srv["group_ids"], json!([dbs_id, web_id]), "omitted group_ids keep the membership");
    let (_, g) = call(&app, "GET", &format!("/api/groups/{web_id}"), None).await;
    assert_eq!(g["server_ids"], json!([db1_id]));
    let (s, g) = call(&app, "PUT", &format!("/api/groups/{web_id}"), Some(json!({"name": "web", "server_ids": []}))).await;
    assert_eq!((s, g["server_ids"].clone()), (StatusCode::OK, json!([])));
    let (_, list) = call(&app, "GET", "/api/groups", None).await;
    assert_eq!(list.as_array().unwrap().len(), 2);

    // tasks targeting groups
    assert_eq!(call(&app, "POST", "/api/tasks", Some(json!({"name": "g?", "kind": "cpu", "group_ids": [999999]}))).await.0,
        StatusCode::BAD_REQUEST);
    let (s, gt) = call(&app, "POST", "/api/tasks", Some(json!({"name": "DB cpu", "kind": "cpu", "group_ids": [dbs_id]}))).await;
    assert_eq!((s, gt["group_ids"].clone()), (StatusCode::CREATED, json!([dbs_id])), "{gt}");

    // run on a group (db1.invalid never resolves)
    let (s, v) = call(&app, "POST", &format!("/api/groups/{web_id}/run"), None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "empty group: {v}");
    let reboot_id = tasks.iter().find(|t| t["kind"] == "reboot").unwrap()["id"].as_i64().unwrap();
    let (s, v) = call(&app, "POST", &format!("/api/groups/{dbs_id}/run"), Some(json!({"task_ids": [reboot_id, gt["id"]]}))).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!((v["servers"].as_i64(), v["queued"].as_i64()), (Some(1), Some(2)));
    let (s, _) = call(&app, "POST", &format!("/api/groups/{dbs_id}/run"), Some(json!({"task_ids": [only_web1["id"]]}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "task not assigned to any server of the group");
    // per-run overrides: only parameters a selected task accepts for a run
    let (s, v) = call(&app, "POST", &format!("/api/groups/{dbs_id}/run"),
        Some(json!({"task_ids": [gt["id"]], "overrides": {"check_only": false}}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "cpu task has no check_only: {v}");
    assert!(v["error"].as_str().unwrap().contains("check_only"), "{v}");

    // deleting a group removes it from task targets
    assert_eq!(call(&app, "DELETE", &format!("/api/groups/{dbs_id}"), None).await.0, StatusCode::NO_CONTENT);
    let (_, gt2) = call(&app, "GET", &format!("/api/tasks/{}", gt["id"]), None).await;
    assert_eq!(gt2["group_ids"], json!([]));
    let (_, srv) = call(&app, "GET", &format!("/api/servers/{db1_id}"), None).await;
    assert_eq!(srv["group_ids"], json!([]), "deleted group and emptied group: no memberships left");

    // ---- LLM settings ----
    let (_, llm) = call(&app, "GET", "/api/settings/llm", None).await;
    assert_eq!((llm["enabled"].as_bool(), llm["has_api_key"].as_bool(), llm["model"].as_str()), (Some(false), Some(false), Some("claude-opus-5-5")));
    assert!(llm.get("api_key").is_none());
    let (s, v) = call(&app, "PUT", "/api/settings/llm", Some(json!({"enabled": true, "provider": "bogus", "model": "m",
        "max_input_chars": 10000, "max_output_tokens": 2000, "timeout_seconds": 30}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");

    // mock LLM (Anthropic Messages API shape) – captures the request
    let captured: Arc<std::sync::Mutex<Vec<Value>>> = Arc::default();
    let mock = {
        let captured = captured.clone();
        axum::Router::new()
        .route("/v1/models", axum::routing::get(|| async {
            axum::Json(json!({"data": [{"id": "claude-opus-5-5", "display_name": "Claude Opus 5.5"},
                                       {"id": "claude-sonnet-5-5", "display_name": "Claude Sonnet 5.5"}], "has_more": false}))
        }))
        .route("/v1/messages", axum::routing::post(move |axum::Json(body): axum::Json<Value>| {
            let captured = captured.clone();
            async move {
                captured.lock().unwrap().push(body);
                axum::Json(json!({"model": "claude-opus-5-5", "stop_reason": "end_turn",
                    "content": [{"type": "text", "text": json!({
                        "severity": "warning",
                        "summary": "Repeated failed SSH logins for root.",
                        "findings": [{"severity": "warning", "title": "SSH brute force", "description": "Many failed root logins.",
                                      "evidence": ["sshd: Failed password for root from 203.0.113.7"], "recommendation": "Block the address."}]
                    }).to_string()}],
                    "usage": {"input_tokens": 120, "output_tokens": 40}}))
            }
        }))
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, mock).await.unwrap() });

    let llm_input = json!({"enabled": true, "provider": "anthropic", "base_url": mock_url, "model": "claude-opus-5-5",
        "api_key": "sk-test-secret", "effort": "low", "max_input_chars": 20000, "max_output_tokens": 4000, "timeout_seconds": 30});
    let (s, v) = call(&app, "PUT", "/api/settings/llm", Some(llm_input.clone())).await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(v["has_api_key"], true);
    assert!(!v.to_string().contains("sk-test-secret"), "key never returned");
    let mut keep = llm_input.clone();
    keep.as_object_mut().unwrap().remove("api_key");
    let (_, v) = call(&app, "PUT", "/api/settings/llm", Some(keep)).await;
    assert_eq!(v["has_api_key"], true, "omitted key is kept");
    let (_, t) = call(&app, "POST", "/api/settings/llm/test", None).await;
    assert_eq!(t["success"], true, "{t}");
    let (s, m) = call(&app, "POST", "/api/settings/llm/models", None).await;
    assert_eq!(s, StatusCode::OK, "{m}");
    assert_eq!(m["models"][1], json!({"id": "claude-sonnet-5-5", "name": "Claude Sonnet 5.5"}));
    // unsaved form values: an unreachable base URL gives a clear error
    let mut bad = llm_input.clone();
    bad["base_url"] = json!("http://127.0.0.1:9");
    let (s, m) = call(&app, "POST", "/api/settings/llm/models", Some(bad)).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(m["error"].as_str().unwrap().contains("LLM request failed"), "{m}");

    // log analysis through the executor: stored logs -> LLM -> result + status
    for (path, ago, lines) in [
        ("/var/log/auth.log", "2 hours", vec!["sshd: Failed password for root from 203.0.113.7", "sshd: Failed password for root from 203.0.113.7"]),
        ("/var/log/auth.log", "1 hour", vec!["sshd: Failed password for root from 203.0.113.7", "sshd: error: maximum authentication attempts exceeded"]),
        ("/var/log/syslog", "48 hours", vec!["old error outside the period"]),
    ] {
        let findings: Vec<Value> = lines.iter().enumerate().map(|(i, l)| json!({"line_no": i + 1, "severity": "error", "line": l})).collect();
        sqlx::query(&format!(
            "INSERT INTO log_files (server_id, path, collected_at, size_bytes, error_count, findings, content)
             VALUES ($1, $2, now() - interval '{ago}', 10, 1, $3, $4)"))
            .bind(db1_id).bind(path).bind(json!(findings)).bind(lines.join("\n"))
            .execute(&pool).await.unwrap();
    }
    let la_task = db::task_rows(&pool).await.unwrap().into_iter().find(|t| t.kind == "log_analysis").unwrap();
    let db1_row = db::server_row(&pool, db1_id).await.unwrap().unwrap();
    let run_id = executor.execute(&la_task, &db1_row).await.unwrap();
    let (_, run) = call(&app, "GET", &format!("/api/runs/{run_id}"), None).await;
    assert_eq!(run["status"], "success", "{run}");
    assert!(run["output"].as_str().unwrap().contains("excerpt: 2 line(s)"), "{}", run["output"]);

    let req = captured.lock().unwrap().last().cloned().unwrap();
    let prompt = req["messages"][0]["content"].as_str().unwrap();
    assert_eq!(prompt.matches("Failed password for root").count(), 1, "repeated lines deduplicated");
    assert!(prompt.contains("maximum authentication attempts exceeded"));
    assert!(!prompt.contains("outside the period"), "period respected");
    assert_eq!(req["output_config"]["format"]["type"], "json_schema");
    assert_eq!(req["output_config"]["effort"], "low");

    let (_, st) = call(&app, "GET", &format!("/api/servers/{db1_id}/status"), None).await;
    let a = &st["latest"]["log_analysis"]["data"];
    assert_eq!((a["severity"].as_str(), a["input_tokens"].as_i64()), (Some("warning"), Some(120)));
    assert_eq!(a["findings"][0]["title"], "SSH brute force");
    assert_eq!(st["summary"]["log_analysis"], "warning");
    assert!(st["issues"].as_array().unwrap().iter().any(|i| i["category"] == "log_analysis"), "{st}");

    // not configured -> clear failure
    let mut off = llm_input.clone();
    off["enabled"] = json!(false);
    call(&app, "PUT", "/api/settings/llm", Some(off)).await;
    let run_id = executor.execute(&la_task, &db1_row).await.unwrap();
    let (_, run) = call(&app, "GET", &format!("/api/runs/{run_id}"), None).await;
    assert_eq!(run["status"], "failed");
    assert!(run["error"].as_str().unwrap().contains("disabled"), "{run}");

    // ---- delete server cascades ----
    assert_eq!(call(&app, "DELETE", &format!("/api/servers/{web1_id}"), None).await.0, StatusCode::NO_CONTENT);
    let (n,): (i64,) = sqlx::query_as("SELECT count(*) FROM results WHERE server_id = $1")
        .bind(web1_id).fetch_one(&pool).await.unwrap();
    assert_eq!(n, 0, "results of the deleted server are gone");
    let (_, t) = call(&app, "GET", &format!("/api/tasks/{}", only_web1["id"]), None).await;
    assert_eq!((t["server_ids"].clone(), t["all_servers"].as_bool()), (json!([]), Some(false)), "the only target deleted: runs nowhere, not everywhere");
    assert_eq!(call(&app, "GET", &format!("/api/servers/{web1_id}"), None).await.0, StatusCode::NOT_FOUND);

    // ---- configuration export / import ----
    let (s, full) = call(&app, "GET", "/api/config/export", None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!((full["format"].as_str(), full["includes_secrets"].as_bool()), (Some("symoi-config"), Some(true)));
    let db1_e = full["servers"].as_array().unwrap().iter().find(|x| x["name"] == "db1").unwrap().clone();
    assert_eq!(db1_e["ssh_key"], "deploy", "references by name");
    assert!(full["ssh_keys"][0]["private_key"].as_str().unwrap().contains("PRIVATE KEY"));
    let (_, nosec) = call(&app, "GET", "/api/config/export?secrets=false", None).await;
    assert_eq!(nosec["includes_secrets"], false);
    assert!(nosec["ssh_keys"][0].get("private_key").is_none());
    assert!(nosec["servers"].as_array().unwrap().iter().all(|x| x.get("password").is_none()));
    let import = |config: Value, mode: &str, dry: bool| {
        let app = app.clone();
        let body = json!({"config": config, "mode": mode, "dry_run": dry});
        async move { call(&app, "POST", "/api/config/import", Some(body)).await }
    };
    // re-importing the own export changes nothing visible
    let tasks_before = call(&app, "GET", "/api/tasks", None).await.1.as_array().unwrap().len();
    let (s, rep) = import(full.clone(), "replace", false).await;
    assert_eq!(s, StatusCode::OK, "{rep}");
    for t in ["servers", "tasks", "groups", "ssh_keys", "mutes"] {
        assert_eq!(rep["changes"][t], json!({"created": 0, "updated": 0, "deleted": 0}), "{t}: {rep}");
    }
    assert_eq!((rep["settings_changed"].as_bool(), rep["llm_changed"].as_bool()), (Some(false), Some(false)), "{rep}");
    // settings written by an older version (fields missing = defaults) are not "changed"
    sqlx::query("UPDATE settings SET value = value - 'net_util_warn' - 'net_util_crit' WHERE key = 'general'")
        .execute(&pool).await.unwrap();
    // tasks created before newer parameters existed (stored without their defaults) neither
    sqlx::query("UPDATE tasks SET parameters = '{}' WHERE kind = 'webserver'").execute(&pool).await.unwrap();
    let (_, rep) = import(full.clone(), "merge", true).await;
    assert_eq!(rep["settings_changed"], false, "{rep}");
    assert_eq!(rep["changes"]["tasks"]["updated"], 0, "{rep}");
    assert_eq!(call(&app, "GET", "/api/tasks", None).await.1.as_array().unwrap().len(), tasks_before);
    // dry run of a changed file: reported, nothing changed
    let mut changed = full.clone();
    changed["servers"].as_array_mut().unwrap().push(json!({"name": "new1", "hostname": "new1.invalid", "username": "root",
        "auth_method": "password", "password": "pw", "groups": [], "capabilities": ["linux"]}));
    let first_task = changed["tasks"][0]["name"].as_str().unwrap().to_string();
    changed["tasks"].as_array_mut().unwrap().remove(0);
    changed["settings"]["disk_warn"] = json!(70.0);
    let (s, rep) = import(changed.clone(), "replace", true).await;
    assert_eq!(s, StatusCode::OK, "{rep}");
    assert_eq!((rep["dry_run"].as_bool(), rep["changes"]["servers"]["created"].as_u64(), rep["changes"]["tasks"]["deleted"].as_u64()),
               (Some(true), Some(1), Some(1)), "{rep}");
    assert_eq!(rep["settings_changed"], true);
    let (_, servers) = call(&app, "GET", "/api/servers", None).await;
    assert!(!servers.as_array().unwrap().iter().any(|x| x["name"] == "new1"), "dry run changed nothing");
    // merge: adds, deletes nothing
    let (_, rep) = import(changed.clone(), "merge", false).await;
    assert_eq!((rep["changes"]["servers"]["created"].as_u64(), rep["changes"]["tasks"]["deleted"].as_u64()), (Some(1), Some(0)), "{rep}");
    assert_eq!(call(&app, "GET", "/api/settings", None).await.1["disk_warn"], 70.0);
    let (_, tasks) = call(&app, "GET", "/api/tasks", None).await;
    assert!(tasks.as_array().unwrap().iter().any(|t| t["name"] == first_task.as_str()), "merge keeps tasks not in the file");
    // replace: removes what is not in the file
    let (_, rep) = import(changed.clone(), "replace", false).await;
    assert_eq!(rep["changes"]["tasks"]["deleted"], 1, "{rep}");
    let (_, tasks) = call(&app, "GET", "/api/tasks", None).await;
    assert!(!tasks.as_array().unwrap().iter().any(|t| t["name"] == first_task.as_str()));
    // a file without secrets keeps the stored password
    let (_, rep) = import(nosec.clone(), "merge", false).await;
    assert!(rep["warnings"].to_string().contains("no secrets"), "{rep}");
    let new1_pw: (Option<String>,) = sqlx::query_as("SELECT password FROM servers WHERE name = 'new1'").fetch_one(&pool).await.unwrap();
    assert_eq!(new1_pw.0.as_deref(), Some("pw"));
    // invalid files are rejected as a whole
    let mut broken = full.clone();
    broken["tasks"][0]["servers"] = json!(["ghost"]);
    let (s, v) = import(broken, "merge", false).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(v["error"].as_str().unwrap().contains("ghost"), "{v}");
    let mut wrong = full.clone();
    wrong["format"] = json!("something-else");
    assert_eq!(import(wrong, "merge", false).await.0, StatusCode::BAD_REQUEST);
    // a new key without private key cannot be created
    let mut nokey = nosec.clone();
    nokey["ssh_keys"][0]["name"] = json!("other-key");
    for srv in nokey["servers"].as_array_mut().unwrap() {
        if srv["ssh_key"] == "deploy" {
            srv["ssh_key"] = json!("other-key");
        }
    }
    let (s, v) = import(nokey, "merge", false).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    assert!(v["error"].as_str().unwrap().contains("private key"), "{v}");
}
