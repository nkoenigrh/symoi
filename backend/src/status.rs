//! Pure status evaluation: latest collected data + settings => color + issues.

use crate::{
    kinds::{
        BackupCoverageData, ContainersData, CpuData, PbsData, FirewallData, LvmData, LxcData, ProxmoxData, WebserverData, DiskData, DiskIoData, IoPressureData, LibvirtData, NetIoData, LogAnalysisData, LogsData, MemoryData, NetworkData, OsInfoData, TaskKind,
        ReleaseUpgradeData, UpdatesData, UpgradeData, ServicesData, DiskHealthData, VulnerabilitiesData, SnmpData, NetInfoData, NetTopologyData,
    },
    settings::Settings,
};
use chrono::{DateTime, Utc};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::Value;
use std::collections::{HashMap, HashSet};

/// Mute category meaning "all alarms of the server".
pub const MUTE_ALL: &str = "*";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum StatusColor {
    Green,
    Yellow,
    Red,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IssueSeverity {
    Warning,
    Critical,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Issue {
    pub severity: IssueSeverity,
    pub category: String,
    /// The entry the issue is about within its category (mount point,
    /// storage, VM, …), so it can be muted on its own; None = the category
    /// as a whole (CPU, memory, contact, …).
    pub subject: Option<String>,
    pub message: String,
    /// Muted issues are reported but do not influence the status color.
    pub muted: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Summary {
    pub os: Option<String>,
    pub cpu_load_per_core: Option<f64>,
    pub mem_used_percent: Option<f64>,
    pub disk_max_used_percent: Option<f64>,
    pub io_some_avg60: Option<f64>,
    /// IO pressure percent of the interface the server provides: PSI "some"
    /// avg60, or iowait % on servers without PSI.
    pub io_pressure_pct: Option<f64>,
    /// highest disk utilization (busy %) of the last disk IO sample
    pub disk_io_max_util: Option<f64>,
    /// highest link utilization (%) of interfaces that report a speed
    pub net_max_util: Option<f64>,
    pub network_reachable: Option<bool>,
    pub upgradable_count: Option<usize>,
    pub removable_count: Option<usize>,
    pub log_errors: Option<i64>,
    pub log_warnings: Option<i64>,
    pub containers_running: Option<usize>,
    pub containers_total: Option<usize>,
    pub vms_running: Option<usize>,
    pub vms_total: Option<usize>,
    /// severity of the latest LLM log analysis (ok | warning | critical)
    pub log_analysis: Option<String>,
    /// LXC / LXD / Incus containers
    pub lxc_running: Option<usize>,
    pub lxc_total: Option<usize>,
    /// fullest LVM thin pool (data or metadata) in %
    pub lvm_thin_max_percent: Option<f64>,
    /// Proxmox VE guests (VMs + containers, without templates)
    pub pve_guests_running: Option<usize>,
    pub pve_guests_total: Option<usize>,
    /// pf state table usage in % (pfSense / OPNsense)
    pub firewall_states_percent: Option<f64>,
    /// web servers (Apache / nginx) running / installed
    pub web_running: Option<usize>,
    pub web_total: Option<usize>,
    /// days until the first web server TLS certificate expires
    pub cert_min_days_left: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct StatusInput<'a> {
    pub enabled: bool,
    pub now: DateTime<Utc>,
    /// Last successful run of any task.
    pub last_contact: Option<DateTime<Utc>>,
    /// Set when the most recent finished run could not reach the server.
    pub unreachable: Option<String>,
    /// Kinds whose most recent run failed (not counting unreachable), with error.
    pub failed_runs: Vec<(TaskKind, String)>,
    /// Latest result data per kind.
    pub latest: &'a HashMap<TaskKind, Value>,
    /// Active mutes as (category, subject): subject "" = the whole category,
    /// category `MUTE_ALL` = every alarm of the server.
    pub muted: &'a HashSet<(String, String)>,
    /// Latest result of each custom task (task name, data).
    pub custom: &'a [(String, Value)],
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Evaluation {
    pub status: StatusColor,
    pub issues: Vec<Issue>,
    pub summary: Summary,
}

fn get<T: DeserializeOwned>(latest: &HashMap<TaskKind, Value>, k: TaskKind) -> Option<T> {
    latest.get(&k).and_then(|v| serde_json::from_value(v.clone()).ok())
}

fn round1(v: f64) -> f64 {
    (v * 10.0).round() / 10.0
}

fn human_duration(secs: i64) -> String {
    match secs {
        s if s < 120 => format!("{s}s"),
        s if s < 7200 => format!("{} min", s / 60),
        s if s < 172_800 => format!("{} h", s / 3600),
        s => format!("{} days", s / 86_400),
    }
}

/// Is an issue muted: all alarms, its whole category, or exactly its entry.
pub fn is_muted(muted: &HashSet<(String, String)>, category: &str, subject: Option<&str>) -> bool {
    let has = |c: &str, s: &str| muted.contains(&(c.to_string(), s.to_string()));
    has(MUTE_ALL, "") || has(category, "") || subject.is_some_and(|s| !s.is_empty() && has(category, s))
}

pub fn evaluate(s: &Settings, input: &StatusInput) -> Evaluation {
    let mut issues: Vec<Issue> = Vec::new();
    // subject: the entry an issue is about (filesystem, storage, VM, …) so
    // that it can be muted on its own; None = the category as a whole
    let mut push = |sev: IssueSeverity, cat: &str, subject: Option<String>, msg: String| {
        issues.push(Issue { severity: sev, category: cat.into(), subject, message: msg, muted: false })
    };
    let mut summary = Summary::default();
    let latest = input.latest;

    // ---- contact ----
    if let Some(err) = &input.unreachable {
        push(IssueSeverity::Critical, "contact", None, format!("Server unreachable: {err}"));
    }
    if let Some(t) = input.last_contact {
        let age = (input.now - t).num_seconds();
        if age > s.stale_after_seconds {
            push(IssueSeverity::Critical, "contact", None, format!("No successful contact for {}", human_duration(age)));
        }
    }

    // ---- health ----
    if let Some(cpu) = get::<CpuData>(latest, TaskKind::Cpu) {
        let per_core = round1_2(cpu.load5 / f64::from(cpu.cpu_count.max(1)));
        summary.cpu_load_per_core = Some(per_core);
        let msg = || format!("CPU load {:.2} per core (load5 {:.2} on {} CPUs)", per_core, cpu.load5, cpu.cpu_count);
        if per_core >= s.cpu_load_crit {
            push(IssueSeverity::Critical, "cpu", None, msg());
        } else if per_core >= s.cpu_load_warn {
            push(IssueSeverity::Warning, "cpu", None, msg());
        }
    }
    if let Some(mem) = get::<MemoryData>(latest, TaskKind::Memory) {
        summary.mem_used_percent = Some(mem.mem_used_percent);
        let msg = || format!("Memory usage {:.1}%", mem.mem_used_percent);
        if mem.mem_used_percent >= s.memory_crit {
            push(IssueSeverity::Critical, "memory", None, msg());
        } else if mem.mem_used_percent >= s.memory_warn {
            push(IssueSeverity::Warning, "memory", None, msg());
        }
    }
    if let Some(disk) = get::<DiskData>(latest, TaskKind::Disk) {
        summary.disk_max_used_percent =
            disk.filesystems.iter().filter(|f| f.size_kb > 0).map(|f| f.used_percent).reduce(f64::max);
        for fs in disk.filesystems.iter().filter(|f| f.size_kb > 0) {
            let msg = || format!("Filesystem {} is {:.1}% full", fs.mount, fs.used_percent);
            if fs.used_percent >= s.disk_crit {
                push(IssueSeverity::Critical, "disk", Some(fs.mount.clone()), msg());
            } else if fs.used_percent >= s.disk_warn {
                push(IssueSeverity::Warning, "disk", Some(fs.mount.clone()), msg());
            }
        }
    }
    if let Some(io) = get::<IoPressureData>(latest, TaskKind::IoPressure) {
        if let (true, Some(some)) = (io.available, io.some.as_ref()) {
            summary.io_some_avg60 = Some(some.avg60);
            summary.io_pressure_pct = Some(some.avg60);
            let msg = || format!("IO pressure: tasks stalled on IO {:.1}% of the time (avg60)", some.avg60);
            if some.avg60 >= s.io_pressure_crit {
                push(IssueSeverity::Critical, "io_pressure", None, msg());
            } else if some.avg60 >= s.io_pressure_warn {
                push(IssueSeverity::Warning, "io_pressure", None, msg());
            }
        } else if io.available && io.method == "iowait" {
            // kernels without PSI: iowait is the closest equivalent signal
            // and is checked against the same thresholds
            if let Some(pct) = io.iowait_pct {
                summary.io_pressure_pct = Some(pct);
                let msg = || format!("IO pressure: CPU idle waiting for IO {:.1}% of the time (iowait)", pct);
                if pct >= s.io_pressure_crit {
                    push(IssueSeverity::Critical, "io_pressure", None, msg());
                } else if pct >= s.io_pressure_warn {
                    push(IssueSeverity::Warning, "io_pressure", None, msg());
                }
            }
        }
        // method "diskstats" (not even /proc/stat readable) only reports
        // per-disk utilization; a busy disk is not a pressure metric, so it
        // is shown in the UI but never raises issues.
    }
    if let Some(dio) = get::<DiskIoData>(latest, TaskKind::DiskIo) {
        summary.disk_io_max_util = dio.devices.iter().map(|d| d.utilization_percent).reduce(f64::max);
        for d in &dio.devices {
            let msg = || format!("Disk {} is {:.0}% busy (disk IO load)", d.name, d.utilization_percent);
            if d.utilization_percent >= s.disk_io_crit {
                push(IssueSeverity::Critical, "disk_io", Some(d.name.clone()), msg());
            } else if d.utilization_percent >= s.disk_io_warn {
                push(IssueSeverity::Warning, "disk_io", Some(d.name.clone()), msg());
            }
        }
    }
    if let Some(nio) = get::<NetIoData>(latest, TaskKind::NetIo) {
        summary.net_max_util = nio.interfaces.iter().filter_map(|i| i.utilization_percent).reduce(f64::max);
        for i in &nio.interfaces {
            if let Some(u) = i.utilization_percent {
                let msg = || format!("Interface {} is at {:.0}% of its link speed", i.name, u);
                if u >= s.net_util_crit {
                    push(IssueSeverity::Critical, "net_io", Some(i.name.clone()), msg());
                } else if u >= s.net_util_warn {
                    push(IssueSeverity::Warning, "net_io", Some(i.name.clone()), msg());
                }
            }
            let errors = i.rx_errors + i.tx_errors;
            if errors > 0 {
                push(IssueSeverity::Warning, "net_io", Some(format!("{} errors", i.name)), format!("{errors} error(s) on interface {} during the last sample", i.name));
            }
        }
    }
    if let Some(net) = get::<NetworkData>(latest, TaskKind::Network) {
        summary.network_reachable = Some(net.reachable && net.port_open != Some(false));
        if !net.reachable {
            push(IssueSeverity::Critical, "network", None, format!("Target {} is not reachable", net.target));
        } else {
            if let (Some(port), Some(false)) = (net.port, net.port_open) {
                push(IssueSeverity::Critical, "network", None, format!("TCP port {port} on {} is not reachable", net.target));
            }
            if net.packet_loss_percent > 0.0 && net.received > 0 {
                push(
                    IssueSeverity::Warning,
                    "network",
                    None,
                    format!("{}% packet loss to {}", round1(net.packet_loss_percent), net.target),
                );
            }
        }
    }

    // ---- status ----
    if let Some(os) = get::<OsInfoData>(latest, TaskKind::OsInfo) {
        summary.os = Some(format!("{} {}", os.distribution, os.version).trim().to_string());
    }
    if let Some(up) = get::<UpdatesData>(latest, TaskKind::Updates) {
        summary.upgradable_count = Some(up.upgradable.len());
        summary.removable_count = Some(up.removable.len());
        if !up.upgradable.is_empty() {
            push(IssueSeverity::Warning, "updates", Some("upgradable".into()), format!("{} package(s) can be upgraded", up.upgradable.len()));
        }
        if !up.removable.is_empty() {
            push(IssueSeverity::Warning, "updates", Some("removable".into()), format!("{} package(s) can be removed", up.removable.len()));
        }
    }
    if let Some(logs) = get::<LogsData>(latest, TaskKind::Logs) {
        let errors: i64 = logs.files.iter().map(|f| i64::from(f.error_count)).sum();
        let warnings: i64 = logs.files.iter().map(|f| i64::from(f.warning_count)).sum();
        summary.log_errors = Some(errors);
        summary.log_warnings = Some(warnings);
        if errors > 0 {
            let files = logs.files.iter().filter(|f| f.error_count > 0).count();
            push(IssueSeverity::Warning, "logs", None, format!("{errors} error line(s) in {files} log file(s)"));
        }
    }

    // containers
    if let Some(c) = get::<ContainersData>(latest, TaskKind::Containers) {
        let all: Vec<_> = c.engines.iter().flat_map(|e| e.containers.iter().map(move |x| (e.engine.as_str(), x))).collect();
        if c.engines.iter().any(|e| e.available) {
            summary.containers_total = Some(all.len());
            summary.containers_running = Some(all.iter().filter(|(_, x)| x.state == "running").count());
        }
        for e in c.engines.iter().filter(|e| e.available) {
            if let Some(err) = &e.error {
                push(IssueSeverity::Warning, "containers", Some(e.engine.clone()), format!("{}: {}", e.engine, err.chars().take(160).collect::<String>()));
            }
        }
        for (engine, x) in &all {
            if x.health.as_deref() == Some("unhealthy") {
                push(IssueSeverity::Warning, "containers", Some(x.name.clone()), format!("Container {} ({engine}) is unhealthy", x.name));
            }
            if matches!(x.state.as_str(), "restarting" | "dead") {
                push(IssueSeverity::Warning, "containers", Some(x.name.clone()), format!("Container {} ({engine}) is {}", x.name, x.state));
            }
        }
    }

    // libvirt virtual machines
    if let Some(v) = get::<LibvirtData>(latest, TaskKind::Libvirt) {
        if v.available {
            if let Some(err) = &v.error {
                push(IssueSeverity::Warning, "libvirt", None, format!("libvirt ({}): {}", v.uri, err.chars().take(160).collect::<String>()));
            } else {
                summary.vms_total = Some(v.domains.len());
                summary.vms_running = Some(v.domains.iter().filter(|d| d.state == "running").count());
            }
        }
        for d in &v.domains {
            match d.state.as_str() {
                "crashed" => push(IssueSeverity::Critical, "libvirt", Some(format!("VM {}", d.name)), format!("VM {} has crashed", d.name)),
                "paused" => push(IssueSeverity::Warning, "libvirt", Some(format!("VM {}", d.name)), format!("VM {} is paused", d.name)),
                "running" => {}
                other if d.autostart == Some(true) => {
                    push(IssueSeverity::Warning, "libvirt", Some(format!("VM {}", d.name)), format!("VM {} is {other} although it is set to autostart", d.name))
                }
                _ => {}
            }
        }
        for p in &v.pools {
            if p.state != "running" {
                push(IssueSeverity::Warning, "libvirt", Some(format!("pool {}", p.name)), format!("Storage pool {} is {}", p.name, p.state));
            } else if let (Some(cap), Some(alloc)) = (p.capacity_bytes, p.allocation_bytes) {
                if cap > 0 {
                    let used = alloc as f64 * 100.0 / cap as f64;
                    let msg = || format!("Storage pool {} is {used:.1}% full", p.name);
                    if used >= s.disk_crit {
                        push(IssueSeverity::Critical, "libvirt", Some(format!("pool {}", p.name)), msg());
                    } else if used >= s.disk_warn {
                        push(IssueSeverity::Warning, "libvirt", Some(format!("pool {}", p.name)), msg());
                    }
                }
            }
        }
        for n in v.networks.iter().filter(|n| !n.active && n.autostart) {
            push(IssueSeverity::Warning, "libvirt", Some(format!("network {}", n.name)), format!("Network {} is inactive although it is set to autostart", n.name));
        }
    }

    // LXC / LXD / Incus
    if let Some(x) = get::<LxcData>(latest, TaskKind::Lxc) {
        let ok: Vec<_> = x.managers.iter().filter(|m| m.available && m.error.is_none()).collect();
        if !ok.is_empty() {
            summary.lxc_total = Some(ok.iter().map(|m| m.containers.len()).sum());
            summary.lxc_running = Some(ok.iter().flat_map(|m| &m.containers).filter(|c| c.state == "running").count());
        }
        for m in x.managers.iter().filter(|m| m.available) {
            let mgr = match m.manager.as_str() {
                "lxd" => "LXD",
                "incus" => "Incus",
                _ => "LXC",
            };
            if let Some(err) = &m.error {
                push(IssueSeverity::Warning, "lxc", Some(mgr.into()), format!("{mgr}: {}", err.chars().take(160).collect::<String>()));
            }
            for c in &m.containers {
                let what = if c.kind == "vm" { "VM" } else { "Container" };
                match c.state.as_str() {
                    "running" => {}
                    "frozen" => push(IssueSeverity::Warning, "lxc", Some(format!("{mgr} {}", c.name)), format!("{mgr} {what} {} is frozen", c.name)),
                    "error" | "aborting" => push(IssueSeverity::Critical, "lxc", Some(format!("{mgr} {}", c.name)), format!("{mgr} {what} {} is in state {}", c.name, c.state)),
                    other if c.autostart => {
                        push(IssueSeverity::Warning, "lxc", Some(format!("{mgr} {}", c.name)), format!("{mgr} {what} {} is {other} although it is set to autostart", c.name))
                    }
                    _ => {}
                }
            }
        }
    }

    // LVM
    if let Some(l) = get::<LvmData>(latest, TaskKind::Lvm) {
        if let Some(err) = l.error.as_ref().filter(|_| l.available) {
            push(IssueSeverity::Warning, "lvm", None, format!("LVM: {}", err.chars().take(160).collect::<String>()));
        }
        for vg in l.vgs.iter().filter(|v| v.partial) {
            push(IssueSeverity::Critical, "lvm", Some(format!("VG {}", vg.name)), format!("Volume group {} is partial (physical volume missing)", vg.name));
        }
        for pv in l.pvs.iter().filter(|p| p.missing) {
            push(IssueSeverity::Critical, "lvm", Some(format!("PV {}", pv.name)), format!("Physical volume {} of {} is missing", pv.name, if pv.vg.is_empty() { "?" } else { &pv.vg }));
        }
        let level = |pct: f64| {
            if pct >= s.disk_crit {
                Some(IssueSeverity::Critical)
            } else if pct >= s.disk_warn {
                Some(IssueSeverity::Warning)
            } else {
                None
            }
        };
        let mut thin_max: Option<f64> = None;
        for lv in &l.lvs {
            let name = format!("{}/{}", lv.vg, lv.name);
            if lv.kind == "thin-pool" {
                for (part, v) in [("data", lv.data_percent), ("metadata", lv.metadata_percent)] {
                    let Some(v) = v else { continue };
                    thin_max = Some(thin_max.map_or(v, |m: f64| m.max(v)));
                    if let Some(sev) = level(v) {
                        push(sev, "lvm", Some(format!("{name} {part}")), format!("Thin pool {name} {part} is {v:.1}% full"));
                    }
                }
            }
            if lv.state.contains("invalid") || lv.state.contains("merge failed") {
                push(IssueSeverity::Critical, "lvm", Some(name.clone()), format!("Logical volume {name}: {}", lv.state));
            } else if lv.kind == "snapshot" {
                if let Some(sev) = lv.data_percent.and_then(level) {
                    push(sev, "lvm", Some(name.clone()), format!("Snapshot {name} is {:.1}% full", lv.data_percent.unwrap_or(0.0)));
                }
            }
            match lv.health.as_deref() {
                None | Some("writemostly") => {}
                Some(h @ ("partial" | "failed" | "needs repair" | "data space out")) => {
                    push(IssueSeverity::Critical, "lvm", Some(name.clone()), format!("Logical volume {name}: {h}"))
                }
                Some(h) => push(IssueSeverity::Warning, "lvm", Some(name.clone()), format!("Logical volume {name}: {h}")),
            }
        }
        summary.lvm_thin_max_percent = thin_max.map(round1);
    }

    // systemd units
    if let Some(sv) = get::<ServicesData>(latest, TaskKind::Services) {
        for u in sv.failed.iter().filter(|u| !u.ignored) {
            // a required service that failed is reported below as critical
            if !sv.required.iter().any(|r| r.unit == u.unit) {
                push(IssueSeverity::Warning, "services", Some(u.unit.clone()), format!("Unit {} failed{}", u.unit, if u.description.is_empty() { String::new() } else { format!(" ({})", u.description) }));
            }
        }
        for r in &sv.required {
            if r.load == "not-found" {
                push(IssueSeverity::Critical, "services", Some(r.unit.clone()), format!("Required service {} is not installed", r.unit));
            } else if r.load == "masked" {
                push(IssueSeverity::Critical, "services", Some(r.unit.clone()), format!("Required service {} is masked", r.unit));
            } else if r.active != "active" {
                push(IssueSeverity::Critical, "services", Some(r.unit.clone()), format!("Required service {} is {} ({})", r.unit, r.active, r.sub));
            }
        }
    }

    // switch hardware over the CLI
    let net_info = get::<NetInfoData>(latest, TaskKind::NetInfo);
    if let Some(ni) = &net_info {
        if !ni.available {
            push(IssueSeverity::Warning, "hardware", None, format!("No switch hardware data: {}", ni.error.as_deref().unwrap_or("CLI query failed")));
        }
        for p in ni.power_supplies.iter().filter(|p| !p.ok) {
            push(IssueSeverity::Critical, "hardware", Some(p.name.clone()), format!("{}: {}", p.name, p.state));
        }
        for f in ni.fans.iter().filter(|f| !f.ok) {
            push(IssueSeverity::Warning, "hardware", Some(f.name.clone()), format!("Fan {} is not running", f.name));
        }
        for t in ni.temperatures.iter().filter(|t| !t.ok) {
            let sev = if t.state.to_ascii_lowercase().contains("warn") { IssueSeverity::Warning } else { IssueSeverity::Critical };
            let temp = t.celsius.map(|c| format!("{c:.0} °C, ")).unwrap_or_default();
            push(sev, "hardware", Some(t.name.clone()), format!("Temperature {}: {temp}{}", t.name, t.state));
        }
    }

    // LLDP neighbors (topology)
    if let Some(nt) = get::<NetTopologyData>(latest, TaskKind::NetTopology) {
        if !nt.available {
            push(IssueSeverity::Warning, "topology", None, format!("No LLDP data: {}", nt.error.as_deref().unwrap_or("CLI query failed")));
        } else if !nt.lldp_enabled {
            push(IssueSeverity::Warning, "topology", None, "LLDP is off on the switch – no topology links".to_string());
        }
    }

    // SNMP: critical when it is the only way the device is monitored (switches)
    if let Some(sn) = get::<SnmpData>(latest, TaskKind::Snmp) {
        if !sn.available {
            let other_source = latest.contains_key(&TaskKind::OsInfo) || net_info.as_ref().is_some_and(|n| n.available);
            let sev = if other_source { IssueSeverity::Warning } else { IssueSeverity::Critical };
            push(sev, "snmp", None, format!("No SNMP data: {}", sn.error.as_deref().unwrap_or("SNMP query failed")));
        }
        for port in &sn.watch_ports {
            match sn.interfaces.iter().find(|i| i.matches(port)) {
                None if sn.available => push(IssueSeverity::Warning, "snmp", Some(port.clone()), format!("Watched port {port} not found")),
                Some(i) if i.oper != "up" => {
                    let label = if i.alias.is_empty() { i.name.clone() } else { format!("{} ({})", i.name, i.alias) };
                    let admin = if i.admin == "down" { ", disabled" } else { "" };
                    push(IssueSeverity::Warning, "snmp", Some(port.clone()), format!("Port {label} is {}{admin}", i.oper));
                }
                _ => {}
            }
        }
    }

    // disk health
    if let Some(dh) = get::<DiskHealthData>(latest, TaskKind::DiskHealth) {
        for d in &dh.disks {
            let who = match (&d.model, d.name.as_str()) {
                (Some(m), n) => format!("{n} ({m})"),
                (None, n) => n.to_string(),
            };
            let subject = Some(d.name.clone());
            let mut crit = Vec::new();
            let mut warn = Vec::new();
            if d.passed == Some(false) {
                crit.push("SMART health check FAILED".to_string());
            }
            if let Some(w) = d.nvme_critical_warning.filter(|w| *w > 0) {
                crit.push(format!("NVMe critical warning 0x{w:02x}"));
            }
            if let Some(n) = d.pending.filter(|n| *n > 0) {
                crit.push(format!("{n} pending sector(s)"));
            }
            if let Some(n) = d.offline_uncorrectable.filter(|n| *n > 0) {
                crit.push(format!("{n} uncorrectable sector(s)"));
            }
            if let (Some(sp), Some(th)) = (d.available_spare, d.available_spare_threshold) {
                if th > 0.0 && sp <= th {
                    crit.push(format!("spare capacity {sp:.0}% at or below the threshold {th:.0}%"));
                }
            }
            match d.percentage_used {
                Some(u) if u >= 100.0 => crit.push(format!("{u:.0}% of the rated endurance used")),
                Some(u) if u >= 90.0 => warn.push(format!("{u:.0}% of the rated endurance used")),
                _ => {}
            }
            if let Some(n) = d.reallocated.filter(|n| *n > 0) {
                warn.push(format!("{n} reallocated sector(s)"));
            }
            if let Some(n) = d.media_errors.filter(|n| *n > 0) {
                warn.push(format!("{n} media error(s)"));
            }
            if let Some(n) = d.grown_defects.filter(|n| *n > 0) {
                warn.push(format!("{n} grown defect(s)"));
            }
            if let Some(n) = d.crc_errors.filter(|n| *n > 0) {
                warn.push(format!("{n} interface CRC error(s) – check the cable"));
            }
            match d.temperature_c {
                Some(t) if t >= dh.temp_crit_c => crit.push(format!("temperature {t:.0} °C")),
                Some(t) if t >= dh.temp_warn_c => warn.push(format!("temperature {t:.0} °C")),
                _ => {}
            }
            if !crit.is_empty() {
                crit.extend(warn);
                push(IssueSeverity::Critical, "disk_health", subject, format!("Disk {who}: {}", crit.join(", ")));
            } else if !warn.is_empty() {
                push(IssueSeverity::Warning, "disk_health", subject, format!("Disk {who}: {}", warn.join(", ")));
            }
        }
        for md in &dh.md {
            let subject = Some(md.name.clone());
            if md.degraded {
                let failed = if md.failed_devices.is_empty() { String::new() } else { format!(", failed: {}", md.failed_devices.join(", ")) };
                let sync = md.sync_action.as_ref().map(|a| format!(", {a} {:.1}%", md.sync_progress.unwrap_or(0.0))).unwrap_or_default();
                push(IssueSeverity::Critical, "disk_health", subject, format!("RAID {} ({}) is degraded [{}]{failed}{sync}", md.name, md.level.as_deref().unwrap_or("?"), md.status.as_deref().unwrap_or("?")));
            } else if md.state != "active" {
                push(IssueSeverity::Critical, "disk_health", subject, format!("RAID {} is {}", md.name, md.state));
            } else if let Some(a) = md.sync_action.as_deref().filter(|a| matches!(*a, "recovery" | "resync" | "reshape" | "resync pending")) {
                push(IssueSeverity::Warning, "disk_health", subject, format!("RAID {}: {a} {:.1}%", md.name, md.sync_progress.unwrap_or(0.0)));
            }
        }
        for z in &dh.zpools {
            let subject = Some(format!("zpool {}", z.name));
            if z.health != "ONLINE" {
                push(IssueSeverity::Critical, "disk_health", subject, format!("ZFS pool {} is {}", z.name, z.health));
            } else if z.capacity_percent >= s.disk_crit {
                push(IssueSeverity::Critical, "disk_health", subject, format!("ZFS pool {} is {:.0}% full", z.name, z.capacity_percent));
            } else if z.capacity_percent >= s.disk_warn {
                push(IssueSeverity::Warning, "disk_health", subject, format!("ZFS pool {} is {:.0}% full", z.name, z.capacity_percent));
            }
        }
    }

    // vulnerabilities: issues per package from the entries the filter admits
    if let Some(vd) = get::<VulnerabilitiesData>(latest, TaskKind::Vulnerabilities) {
        if let Some(err) = vd.error.as_ref().filter(|_| vd.available) {
            push(IssueSeverity::Warning, "vulnerabilities", None, format!("Vulnerability check failed: {}", err.chars().take(160).collect::<String>()));
        }
        let filter = crate::vulns::Filter::effective(s, &vd);
        let mut by_pkg: std::collections::BTreeMap<&str, Vec<&crate::kinds::Vulnerability>> = Default::default();
        for v in vd.vulns.iter().filter(|v| filter.admits(v)) {
            by_pkg.entry(v.package.as_str()).or_default().push(v);
        }
        for (pkg, vs) in by_pkg {
            use crate::vulns::Severity;
            let worst = vs.iter().map(|v| Severity::parse(&v.severity)).max().unwrap_or(Severity::Unknown);
            let urgent = vs.iter().any(|v| v.fixed.is_some() && Severity::parse(&v.severity) >= Severity::High);
            let ids: Vec<&str> = vs.iter().map(|v| v.aliases.first().map(String::as_str).unwrap_or(v.id.as_str())).take(3).collect();
            let more = if vs.len() > 3 { format!(" +{}", vs.len() - 3) } else { String::new() };
            let fix = vs.iter().filter_map(|v| v.fixed.as_deref()).max_by(|a, b| a.len().cmp(&b.len()).then(a.cmp(b)));
            let msg = format!(
                "{pkg}: {} {} vulnerabilit{} ({}{more}){}",
                vs.len(),
                worst.as_str(),
                if vs.len() == 1 { "y" } else { "ies" },
                ids.join(", "),
                fix.map(|f| format!(", fixed in {f}")).unwrap_or_else(|| ", no fix yet".into()),
            );
            let sev = if urgent { IssueSeverity::Critical } else { IssueSeverity::Warning };
            push(sev, "vulnerabilities", Some(pkg.to_string()), msg);
        }
    }

    // Proxmox VE
    if let Some(p) = get::<ProxmoxData>(latest, TaskKind::Proxmox) {
        if let Some(err) = p.error.as_ref().filter(|_| p.available) {
            push(IssueSeverity::Warning, "proxmox", None, format!("Proxmox VE: {}", err.chars().take(160).collect::<String>()));
        } else if p.available {
            let guests: Vec<_> = p.guests.iter().filter(|g| !g.template).collect();
            summary.pve_guests_total = Some(guests.len());
            summary.pve_guests_running = Some(guests.iter().filter(|g| g.status == "running").count());
        }
        if p.quorate == Some(false) {
            push(IssueSeverity::Critical, "proxmox", Some("quorum".into()), format!("Cluster {} has lost quorum", p.cluster_name.as_deref().unwrap_or("")));
        }
        for n in p.nodes.iter().filter(|n| !n.online) {
            push(IssueSeverity::Critical, "proxmox", Some(format!("node {}", n.name)), format!("Cluster node {} is offline", n.name));
        }
        // shared storages are listed once per node – report each storage once
        let mut seen = HashSet::new();
        for st in &p.storages {
            if !seen.insert((st.name.as_str(), if st.shared { "" } else { st.node.as_str() })) {
                continue;
            }
            let storage = || if st.shared { format!("storage {}", st.name) } else { format!("storage {} on {}", st.name, st.node) };
            if st.status != "available" {
                push(IssueSeverity::Warning, "proxmox", Some(storage()), format!("Storage {} on {} is {}", st.name, st.node, st.status));
            } else if let (Some(total), Some(used)) = (st.total_bytes, st.used_bytes) {
                if total > 0 {
                    let pct = used as f64 * 100.0 / total as f64;
                    let msg = || format!("Storage {} on {} is {pct:.1}% full", st.name, st.node);
                    if pct >= s.disk_crit {
                        push(IssueSeverity::Critical, "proxmox", Some(storage()), msg());
                    } else if pct >= s.disk_warn {
                        push(IssueSeverity::Warning, "proxmox", Some(storage()), msg());
                    }
                }
            }
        }
        if let Some(b) = p.backups.iter().find(|b| b.status != "running") {
            if b.status != "OK" {
                push(IssueSeverity::Warning, "proxmox", Some("backup".into()), format!("Last backup job failed: {}", b.status.chars().take(160).collect::<String>()));
            }
        }
    }

    // Proxmox Backup Server
    if let Some(p) = get::<PbsData>(latest, TaskKind::Pbs) {
        let date = |ts: i64| DateTime::from_timestamp(ts, 0).map(|d| d.format("%Y-%m-%d").to_string()).unwrap_or_default();
        if let Some(err) = p.error.as_ref().filter(|_| p.available) {
            push(IssueSeverity::Warning, "pbs", None, format!("Backup Server: {}", err.chars().take(160).collect::<String>()));
        }
        for d in &p.datastores {
            let ds = || format!("datastore {}", d.name);
            if let Some(e) = &d.error {
                push(IssueSeverity::Critical, "pbs", Some(ds()), format!("Datastore {} is not available: {}", d.name, e.chars().take(160).collect::<String>()));
                continue;
            }
            if let Some(m) = &d.maintenance {
                push(IssueSeverity::Warning, "pbs", Some(ds()), format!("Datastore {} is in maintenance mode ({m})", d.name));
            }
            if let (Some(total), Some(used)) = (d.total_bytes, d.used_bytes) {
                if total > 0 {
                    let pct = used as f64 * 100.0 / total as f64;
                    let msg = || format!("Datastore {} is {pct:.1}% full", d.name);
                    if pct >= s.disk_crit {
                        push(IssueSeverity::Critical, "pbs", Some(ds()), msg());
                    } else if pct >= s.disk_warn {
                        push(IssueSeverity::Warning, "pbs", Some(ds()), msg());
                    }
                }
            }
            if let (true, Some(ts)) = (d.full_soon, d.estimated_full) {
                let msg = if ts <= input.now.timestamp() {
                    format!("Datastore {} is estimated to be full already ({}) – free space or prune", d.name, date(ts))
                } else {
                    format!("Datastore {} is estimated to be full on {}", d.name, date(ts))
                };
                push(IssueSeverity::Warning, "pbs", Some(format!("forecast {}", d.name)), msg);
            }
            let gc = || format!("gc {}", d.name);
            match d.gc_state.as_deref() {
                Some(st) if st != "OK" => push(IssueSeverity::Warning, "pbs", Some(gc()),
                    format!("Garbage collection of {} failed: {}", d.name, st.chars().take(160).collect::<String>())),
                _ if d.gc_too_old => push(IssueSeverity::Warning, "pbs", Some(gc()), match d.gc_last_run {
                    Some(ts) => format!("Last garbage collection of {} ran on {}", d.name, date(ts)),
                    None => format!("Garbage collection of {} has never run", d.name),
                }),
                _ => {}
            }
            if p.check_verify && d.snapshots > 0 && !d.has_verify_job && !d.verify_new {
                push(IssueSeverity::Warning, "pbs", Some(format!("verify {}", d.name)), format!(
                    "Datastore {} has no verify job ({} of {} snapshots never verified)", d.name, d.unverified, d.snapshots));
            }
        }
        for j in p.jobs.iter().filter(|j| !j.disabled) {
            if let Some(st) = j.last_run_state.as_deref().filter(|st| *st != "OK") {
                let sev = if j.kind == "verify" { IssueSeverity::Critical } else { IssueSeverity::Warning };
                push(sev, "pbs", Some(format!("{} {}", j.kind, j.id)), format!(
                    "{} job {} ({}) failed: {}", j.kind, j.id, j.store, st.chars().take(160).collect::<String>()));
            }
        }
        for g in &p.groups {
            let name = if g.ns.is_empty() { format!("{}/{}/{}", g.store, g.kind, g.id) } else { format!("{}/{}/{}/{}", g.store, g.ns, g.kind, g.id) };
            let label = match g.comment.as_deref().filter(|c| !c.is_empty()) {
                Some(c) => format!("{name} ({c})"),
                None => name.clone(),
            };
            if g.verify_state.as_deref() == Some("failed") {
                push(IssueSeverity::Critical, "pbs", Some(format!("group {name}")), format!("Newest backup of {label} failed verification"));
            } else if g.stale && !g.ignored {
                let age = g.last_backup.map(|ts| human_duration(input.now.timestamp() - ts)).unwrap_or_else(|| "?".into());
                push(IssueSeverity::Warning, "pbs", Some(format!("group {name}")), format!("Newest backup of {label} is {age} old"));
            }
        }
        // failed backup tasks, one issue per task type (warnings are only shown)
        let mut by_type: std::collections::BTreeMap<&str, Vec<&crate::kinds::PbsTask>> = Default::default();
        for t in p.failed_tasks.iter().filter(|t| !t.status.starts_with("WARNINGS")) {
            by_type.entry(t.worker_type.as_str()).or_default().push(t);
        }
        for (ty, ts) in by_type {
            let last = ts.iter().max_by_key(|t| t.starttime).unwrap();
            push(IssueSeverity::Warning, "pbs", Some(format!("task {ty}")), format!(
                "{} failed {ty} task(s) in 24 h, last{}: {}", ts.len(),
                last.worker_id.as_deref().map(|w| format!(" ({w})")).unwrap_or_default(),
                last.status.chars().take(160).collect::<String>()));
        }
    }

    // Backup coverage: guests of this node only (cluster data is collected on every node)
    if let Some(c) = get::<BackupCoverageData>(latest, TaskKind::BackupCoverage) {
        let own = |node: &str| c.node.as_deref().is_none_or(|n| n == node);
        for g in c.guests.iter().filter(|g| own(&g.node)) {
            let subject = Some(format!("guest {}", g.vmid));
            let who = format!("{} ({})", g.name, g.vmid);
            match g.state.as_str() {
                "missing" => push(IssueSeverity::Critical, "backup_coverage", subject, format!("No backup of {who}: {}", g.message)),
                "stale" => push(IssueSeverity::Warning, "backup_coverage", subject, format!("Backup of {who} is outdated: {}", g.message)),
                "name_mismatch" => push(IssueSeverity::Warning, "backup_coverage", subject, format!("Backup of {who}: {}", g.message)),
                "not_in_job" if !g.template && c.report_not_in_job => {
                    push(IssueSeverity::Warning, "backup_coverage", subject, format!("{who} is in no backup job"))
                }
                _ => {}
            }
        }
    }

    // pfSense / OPNsense
    for kind in [TaskKind::Pfsense, TaskKind::Opnsense] {
        let Some(f) = get::<FirewallData>(latest, kind) else { continue };
        let cat = kind.as_str();
        let name = kind.label();
        if f.pf_enabled == Some(false) {
            push(IssueSeverity::Critical, cat, Some("packet filter".into()), format!("{name}: packet filter is disabled"));
        }
        if let Some(pct) = f.state_usage_percent() {
            summary.firewall_states_percent = Some(round1(pct));
            let msg = || format!("{name}: state table {pct:.1}% full ({} of {})", f.states_current.unwrap_or(0), f.states_limit.unwrap_or(0));
            if pct >= s.disk_crit {
                push(IssueSeverity::Critical, cat, Some("state table".into()), msg());
            } else if pct >= s.disk_warn {
                push(IssueSeverity::Warning, cat, Some("state table".into()), msg());
            }
        }
        for g in f.gateways.iter().flatten() {
            match g.status.as_str() {
                "online" => {}
                "down" | "force_down" | "offline" => push(IssueSeverity::Critical, cat, Some(format!("gateway {}", g.name)), format!("{name}: gateway {} is down", g.name)),
                other => {
                    let detail = match (g.loss_percent, g.delay_ms) {
                        (Some(l), Some(d)) => format!(" ({l}% loss, {d} ms)"),
                        _ => String::new(),
                    };
                    push(IssueSeverity::Warning, cat, Some(format!("gateway {}", g.name)), format!("{name}: gateway {} reports {other}{detail}", g.name))
                }
            }
        }
        for v in f.carp.iter().filter(|v| v.state == "INIT") {
            push(IssueSeverity::Warning, cat, Some(format!("CARP {} on {}", v.vhid, v.interface)), format!("{name}: CARP vhid {} on {} is in INIT state", v.vhid, v.interface));
        }
        for sv in f.services.iter().flatten().filter(|sv| !sv.running) {
            let d = if sv.description.is_empty() { String::new() } else { format!(" ({})", sv.description) };
            push(IssueSeverity::Warning, cat, Some(format!("service {}", sv.name)), format!("{name}: service {}{d} is not running", sv.name));
        }
    }

    // Apache / nginx
    if let Some(w) = get::<WebserverData>(latest, TaskKind::Webserver) {
        summary.web_total = Some(w.servers.len());
        summary.web_running = Some(w.servers.iter().filter(|x| x.running).count());
        summary.cert_min_days_left = w.servers.iter().flat_map(|x| &x.certificates).filter_map(|c| c.days_left).min();
        for x in &w.servers {
            let name = if x.software == "nginx" { "nginx" } else { "Apache" };
            if !x.running && x.enabled == Some(true) {
                push(IssueSeverity::Critical, "webserver", Some(name.into()), format!("{name} is not running although it is enabled"));
            }
            if x.config_ok == Some(false) {
                let e = x.config_error.as_deref().unwrap_or("").chars().take(160).collect::<String>();
                push(IssueSeverity::Warning, "webserver", Some(format!("{name} config")), format!("{name} configuration test failed: {e}"));
            }
            for u in &x.usage {
                // at least 50 requests, so that a few errors on a quiet server do not alarm
                if let Some(pct) = u.server_error_percent().filter(|_| u.requests >= 50) {
                    let file = u.path.rsplit('/').next().unwrap_or(&u.path);
                    let msg = || format!("{name}: {pct:.1}% of {} requests failed with 5xx ({file})", u.requests);
                    if pct >= 25.0 {
                        push(IssueSeverity::Critical, "webserver", Some(format!("{name} {file}")), msg());
                    } else if pct >= 5.0 {
                        push(IssueSeverity::Warning, "webserver", Some(format!("{name} {file}")), msg());
                    }
                }
            }
            for c in &x.certificates {
                match c.days_left {
                    Some(d) if d < 0 => push(IssueSeverity::Critical, "webserver", Some(c.path.clone()), format!("{name}: certificate {} expired {} day(s) ago", c.path, -d)),
                    Some(d) if d < 7 => push(IssueSeverity::Critical, "webserver", Some(c.path.clone()), format!("{name}: certificate {} expires in {d} day(s)", c.path)),
                    Some(d) if d < 30 => push(IssueSeverity::Warning, "webserver", Some(c.path.clone()), format!("{name}: certificate {} expires in {d} days", c.path)),
                    _ => {}
                }
            }
        }
    }

    // LLM log analysis verdict
    if let Some(a) = get::<LogAnalysisData>(latest, TaskKind::LogAnalysis) {
        summary.log_analysis = Some(a.severity.clone());
        let short: String = a.summary.chars().take(200).collect();
        let n = a.findings.iter().filter(|f| f.severity != "info").count();
        let msg = format!("Log analysis ({n} finding{}): {short}", if n == 1 { "" } else { "s" });
        match a.severity.as_str() {
            "critical" => push(IssueSeverity::Critical, "log_analysis", None, msg),
            "warning" => push(IssueSeverity::Warning, "log_analysis", None, msg),
            _ => {}
        }
    }

    // last server update needs a reboot – until a new boot id is reported
    if let Some(up) = get::<UpgradeData>(latest, TaskKind::Upgrade) {
        let os_boot = get::<OsInfoData>(latest, TaskKind::OsInfo).map(|o| o.boot_id).unwrap_or_default();
        let rebooted_since = !os_boot.is_empty() && !up.boot_id.is_empty() && os_boot != up.boot_id;
        if up.reboot_required && !rebooted_since {
            push(IssueSeverity::Warning, "upgrade", None, "Reboot required to complete the last server update".into());
        }
    }

    // release upgrade check that found blockers (a stopped upgrade run is
    // reported as a failed run; a successful check or upgrade clears this)
    if let Some(r) = get::<ReleaseUpgradeData>(latest, TaskKind::ReleaseUpgrade) {
        if r.check_only && !r.ready {
            let errors: Vec<&str> = r.checks.iter().filter(|c| c.status == "error").map(|c| c.message.as_str()).collect();
            let target = r.to.as_ref().map_or("the next release".to_string(), |t| t.name.clone());
            push(
                IssueSeverity::Warning,
                "release_upgrade",
                Some("check".into()),
                format!("Release upgrade to {target} blocked: {}", errors.join("; ").chars().take(300).collect::<String>()),
            );
        }
    }

    // custom playbooks: optional {"status": ok|warning|critical, "message": "..."}
    for (name, data) in input.custom {
        let status = data.get("status").and_then(Value::as_str).unwrap_or("").to_ascii_lowercase();
        let msg = data.get("message").and_then(Value::as_str).map(|m| m.chars().take(200).collect::<String>());
        let text = || format!("{name}: {}", msg.clone().unwrap_or_else(|| status.clone()));
        match status.as_str() {
            "critical" | "crit" | "error" => push(IssueSeverity::Critical, "custom", Some(name.clone()), text()),
            "warning" | "warn" => push(IssueSeverity::Warning, "custom", Some(name.clone()), text()),
            _ => {}
        }
    }

    for (kind, err) in &input.failed_runs {
        push(IssueSeverity::Warning, kind.as_str(), Some("last run".into()), format!("Last {} run failed: {err}", kind.label()));
    }

    // ---- mutes ----
    for i in &mut issues {
        i.muted = is_muted(input.muted, &i.category, i.subject.as_deref());
    }
    let active = || issues.iter().filter(|i| !i.muted);

    // ---- color ----
    let status = if !input.enabled {
        StatusColor::Unknown
    } else if active().any(|i| i.severity == IssueSeverity::Critical) {
        StatusColor::Red
    } else if input.last_contact.is_none() {
        StatusColor::Unknown
    } else if active().next().is_some() {
        StatusColor::Yellow
    } else {
        StatusColor::Green
    };
    // Active before muted, criticals first
    issues.sort_by_key(|i| (i.muted, i.severity != IssueSeverity::Critical));
    Evaluation { status, issues, summary }
}

fn round1_2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;
    use serde_json::json;

    fn eval(latest: HashMap<TaskKind, Value>) -> Evaluation {
        eval_with(latest, |_| {})
    }

    fn eval_with(latest: HashMap<TaskKind, Value>, f: impl FnOnce(&mut StatusInput)) -> Evaluation {
        eval_muted(latest, &[], f)
    }

    fn eval_muted(latest: HashMap<TaskKind, Value>, muted: &[&str], f: impl FnOnce(&mut StatusInput)) -> Evaluation {
        // "category" mutes the whole category, "category|subject" one entry
        let muted: HashSet<(String, String)> = muted
            .iter()
            .map(|m| {
                let (c, s) = m.split_once('|').unwrap_or((m, ""));
                (c.to_string(), s.to_string())
            })
            .collect();
        let now = Utc::now();
        let mut input = StatusInput {
            enabled: true,
            now,
            last_contact: Some(now - Duration::seconds(60)),
            unreachable: None,
            failed_runs: vec![],
            latest: &latest,
            muted: &muted,
            custom: &[],
        };
        f(&mut input);
        evaluate(&Settings::default(), &input)
    }

    fn one(kind: TaskKind, v: Value) -> HashMap<TaskKind, Value> {
        HashMap::from([(kind, v)])
    }

    fn cpu(load5: f64, cpus: u32) -> Value {
        json!({"load1": load5, "load5": load5, "load15": load5, "cpu_count": cpus, "running_procs": 1, "total_procs": 100})
    }

    fn mem(pct: f64) -> Value {
        json!({"mem_total_kb": 1000, "mem_available_kb": 100, "mem_used_percent": pct,
               "swap_total_kb": 0, "swap_free_kb": 0, "swap_used_percent": 0.0})
    }

    fn disk(pct: f64) -> Value {
        json!({"filesystems": [{"device": "/dev/sda1", "fstype": "xfs", "size_kb": 1000, "used_kb": 500,
                                "available_kb": 500, "used_percent": pct, "mount": "/"}]})
    }

    fn io(avg60: f64) -> Value {
        json!({"available": true, "method": "psi", "some": {"avg10": 0.0, "avg60": avg60, "avg300": 0.0, "total": 1}, "full": null})
    }

    fn io_fallback(iowait_pct: Option<f64>, devices: Value) -> Value {
        json!({"available": true, "method": if iowait_pct.is_some() { "iowait" } else { "diskstats" },
               "some": null, "full": null, "iowait_pct": iowait_pct, "devices": devices})
    }

    fn net(received: u32, loss: f64, port_open: Option<bool>) -> Value {
        json!({"target": "1.1.1.1", "transmitted": 3, "received": received, "packet_loss_percent": loss,
               "rtt_avg_ms": 1.0, "reachable": received > 0 || port_open == Some(true),
               "port": port_open.map(|_| 443), "port_open": port_open})
    }

    #[test]
    fn healthy_server_is_green() {
        let latest = HashMap::from([
            (TaskKind::Cpu, cpu(0.5, 4)),
            (TaskKind::Memory, mem(40.0)),
            (TaskKind::Disk, disk(50.0)),
            (TaskKind::IoPressure, io(0.5)),
            (TaskKind::Network, net(3, 0.0, None)),
            (TaskKind::Updates, json!({"pkg_mgr": "dnf", "upgradable": [], "removable": []})),
            (TaskKind::OsInfo, json!({"distribution": "Fedora", "version": "42", "major_version": "42", "release": "",
                "os_family": "RedHat", "kernel": "6.1", "architecture": "x86_64", "hostname": "h",
                "uptime_seconds": 10, "pkg_mgr": "dnf"})),
        ]);
        let e = eval(latest);
        assert_eq!(e.status, StatusColor::Green, "{:?}", e.issues);
        assert_eq!(e.summary.os.as_deref(), Some("Fedora 42"));
        assert_eq!(e.summary.cpu_load_per_core, Some(0.13));
        assert_eq!(e.summary.network_reachable, Some(true));
    }

    #[test]
    fn cpu_thresholds() {
        assert_eq!(eval(one(TaskKind::Cpu, cpu(3.0, 4))).status, StatusColor::Green);
        assert_eq!(eval(one(TaskKind::Cpu, cpu(5.0, 4))).status, StatusColor::Yellow);
        assert_eq!(eval(one(TaskKind::Cpu, cpu(9.0, 4))).status, StatusColor::Red);
    }

    #[test]
    fn memory_thresholds() {
        assert_eq!(eval(one(TaskKind::Memory, mem(80.0))).status, StatusColor::Green);
        assert_eq!(eval(one(TaskKind::Memory, mem(90.0))).status, StatusColor::Yellow);
        assert_eq!(eval(one(TaskKind::Memory, mem(97.0))).status, StatusColor::Red);
    }

    #[test]
    fn disk_thresholds() {
        assert_eq!(eval(one(TaskKind::Disk, disk(70.0))).status, StatusColor::Green);
        assert_eq!(eval(one(TaskKind::Disk, disk(85.0))).status, StatusColor::Yellow);
        let e = eval(one(TaskKind::Disk, disk(95.0)));
        assert_eq!(e.status, StatusColor::Red);
        assert!(e.issues[0].message.contains("Filesystem / is 95.0% full"));
    }

    #[test]
    fn io_pressure_thresholds() {
        assert_eq!(eval(one(TaskKind::IoPressure, io(2.0))).status, StatusColor::Green);
        assert_eq!(eval(one(TaskKind::IoPressure, io(15.0))).status, StatusColor::Yellow);
        assert_eq!(eval(one(TaskKind::IoPressure, io(30.0))).status, StatusColor::Red);
        let unavailable = json!({"available": false, "method": "none", "some": null, "full": null});
        assert_eq!(eval(one(TaskKind::IoPressure, unavailable)).status, StatusColor::Green);
    }

    #[test]
    fn io_pressure_fallback_and_legacy_rows() {
        let disks = json!([{"name": "sda", "util_pct": 40.0}, {"name": "vda", "util_pct": 5.0}]);
        // iowait (kernel without PSI) is checked against the same thresholds
        assert_eq!(eval(one(TaskKind::IoPressure, io_fallback(Some(3.0), disks.clone()))).status, StatusColor::Green);
        let e = eval(one(TaskKind::IoPressure, io_fallback(Some(12.0), disks.clone())));
        assert_eq!(e.status, StatusColor::Yellow);
        assert_eq!(e.summary.io_pressure_pct, Some(12.0));
        assert_eq!(e.summary.io_some_avg60, None);
        assert_eq!(eval(one(TaskKind::IoPressure, io_fallback(Some(30.0), disks.clone()))).status, StatusColor::Red);
        // disk utilization alone (not even /proc/stat) is detail, never an issue
        let e = eval(one(TaskKind::IoPressure, io_fallback(None, json!([{"name": "sda", "util_pct": 100.0}]))));
        assert_eq!(e.status, StatusColor::Green);
        assert_eq!(e.summary.io_pressure_pct, None);
        // rows written before 0.0.16 (no method/iowait fields) still evaluate
        let legacy = json!({"available": true, "some": {"avg10": 0.0, "avg60": 30.0, "avg300": 0.0, "total": 1}, "full": null});
        let e = eval(one(TaskKind::IoPressure, legacy));
        assert_eq!(e.status, StatusColor::Red);
        assert_eq!(e.summary.io_pressure_pct, Some(30.0));
    }

    #[test]
    fn network_rules() {
        assert_eq!(eval(one(TaskKind::Network, net(3, 0.0, None))).status, StatusColor::Green);
        assert_eq!(eval(one(TaskKind::Network, net(2, 33.3, None))).status, StatusColor::Yellow);
        assert_eq!(eval(one(TaskKind::Network, net(0, 100.0, None))).status, StatusColor::Red);
        assert_eq!(eval(one(TaskKind::Network, net(3, 0.0, Some(false)))).status, StatusColor::Red);
        // ICMP blocked but TCP port reachable => fine
        assert_eq!(eval(one(TaskKind::Network, net(0, 100.0, Some(true)))).status, StatusColor::Green);
    }

    #[test]
    fn updates_need_attention() {
        let v = json!({"pkg_mgr": "apt", "upgradable": [{"name": "bash", "version": "5.2", "repo": "x"}], "removable": []});
        let e = eval(one(TaskKind::Updates, v));
        assert_eq!(e.status, StatusColor::Yellow);
        assert_eq!(e.summary.upgradable_count, Some(1));
        let v = json!({"pkg_mgr": "apt", "upgradable": [], "removable": ["old-kernel"]});
        assert_eq!(eval(one(TaskKind::Updates, v)).status, StatusColor::Yellow);
    }

    #[test]
    fn log_errors_need_attention() {
        let v = json!({"files": [{"path": "/var/log/messages", "exists": true, "size": 10, "truncated": false,
                                  "log_file_id": 1, "error": null, "error_count": 3, "warning_count": 5}]});
        let e = eval(one(TaskKind::Logs, v));
        assert_eq!(e.status, StatusColor::Yellow);
        assert_eq!(e.summary.log_errors, Some(3));
        let v = json!({"files": [{"path": "/var/log/messages", "exists": true, "size": 10, "truncated": false,
                                  "log_file_id": 1, "error": null, "error_count": 0, "warning_count": 5}]});
        assert_eq!(eval(one(TaskKind::Logs, v)).status, StatusColor::Green);
    }

    #[test]
    fn contact_rules() {
        let none = HashMap::new();
        // never contacted
        assert_eq!(eval_with(none.clone(), |i| i.last_contact = None).status, StatusColor::Unknown);
        // stale
        let e = eval_with(none.clone(), |i| i.last_contact = Some(i.now - Duration::hours(2)));
        assert_eq!(e.status, StatusColor::Red);
        assert_eq!(e.issues[0].category, "contact");
        // unreachable right now
        let e = eval_with(none.clone(), |i| i.unreachable = Some("Connection refused".into()));
        assert_eq!(e.status, StatusColor::Red);
        // never contacted and unreachable => red, not unknown
        let e = eval_with(none.clone(), |i| {
            i.last_contact = None;
            i.unreachable = Some("timeout".into());
        });
        assert_eq!(e.status, StatusColor::Red);
        // disabled
        assert_eq!(eval_with(none, |i| i.enabled = false).status, StatusColor::Unknown);
    }

    #[test]
    fn failed_run_is_warning_and_criticals_sort_first() {
        let e = eval_with(one(TaskKind::Disk, disk(95.0)), |i| {
            i.failed_runs = vec![(TaskKind::Packages, "boom".into())]
        });
        assert_eq!(e.status, StatusColor::Red);
        assert_eq!(e.issues[0].severity, IssueSeverity::Critical);
        assert_eq!(e.issues[1].message, "Last Installed packages run failed: boom");
    }

    #[test]
    fn muted_issues_do_not_affect_color() {
        let latest = HashMap::from([
            (TaskKind::Disk, disk(95.0)),
            (TaskKind::Updates, json!({"pkg_mgr": "apt", "upgradable": [{"name": "a", "version": "1", "repo": "r"}], "removable": []})),
        ]);
        let e = eval_muted(latest.clone(), &["disk"], |_| {});
        assert_eq!(e.status, StatusColor::Yellow, "disk muted, updates still warn");
        assert_eq!(e.issues.len(), 2, "muted issues are still reported");
        assert!(!e.issues[0].muted && e.issues[0].category == "updates", "active issues sort first");
        assert!(e.issues[1].muted && e.issues[1].category == "disk");

        let e = eval_muted(latest.clone(), &["disk", "updates"], |_| {});
        assert_eq!(e.status, StatusColor::Green);

        let e = eval_muted(latest, &[MUTE_ALL], |_| {});
        assert_eq!(e.status, StatusColor::Green);
        assert!(e.issues.iter().all(|i| i.muted));
    }

    #[test]
    fn muting_one_entry_keeps_the_others_active() {
        // two full filesystems (e.g. backup and data storage): muting one must not mute the other
        let two = json!({"filesystems": [
            {"device": "/dev/sdb1", "fstype": "xfs", "size_kb": 1000, "used_kb": 950, "available_kb": 50, "used_percent": 95.0, "mount": "/backup"},
            {"device": "/dev/sdc1", "fstype": "xfs", "size_kb": 1000, "used_kb": 960, "available_kb": 40, "used_percent": 96.0, "mount": "/data"}]});
        let latest = HashMap::from([(TaskKind::Disk, two)]);
        let e = eval_muted(latest.clone(), &["disk|/backup"], |_| {});
        let by = |m: &str| e.issues.iter().find(|i| i.subject.as_deref() == Some(m)).unwrap().muted;
        assert!(by("/backup"), "{:?}", e.issues);
        assert!(!by("/data"), "the other filesystem stays active: {:?}", e.issues);
        assert_eq!(e.status, StatusColor::Red);
        // both entries muted, or the whole category
        assert_eq!(eval_muted(latest.clone(), &["disk|/backup", "disk|/data"], |_| {}).status, StatusColor::Green);
        assert_eq!(eval_muted(latest, &["disk"], |_| {}).status, StatusColor::Green);

        // Proxmox storages: per storage (and node for local storages)
        let mut pve = proxmox(Some(true), true, ("available", 95), "OK");
        pve["storages"].as_array_mut().unwrap().push(json!(
            {"name": "backup", "node": "pve1", "kind": "nfs", "status": "available", "shared": true, "total_bytes": 100, "used_bytes": 97}));
        let latest = HashMap::from([(TaskKind::Proxmox, pve)]);
        let e = eval_muted(latest, &["proxmox|storage backup"], |_| {});
        let subjects: Vec<_> = e.issues.iter().map(|i| (i.subject.as_deref().unwrap_or(""), i.muted)).collect();
        assert_eq!(subjects, vec![("storage local on pve1", false), ("storage backup", true)]);
    }

    #[test]
    fn blocked_release_upgrade_check_warns() {
        let report = |check_only: bool, ready: bool| {
            json!({"distribution": "Debian", "from": {"version": "12", "codename": "bookworm"},
                   "to": {"version": "13", "codename": "trixie", "name": "Debian 13 (trixie)"},
                   "check_only": check_only, "ready": ready, "phase": "checks", "error": null,
                   "checks": [{"name": "repositories", "status": if ready { "ok" } else { "error" },
                               "message": "1 repository is not available for trixie: https://repo.example/debian trixie"}],
                   "repos": [], "upgraded": false, "rebooted": false, "boot_id": "b"})
        };
        let e = eval(HashMap::from([(TaskKind::ReleaseUpgrade, report(true, false))]));
        assert_eq!(e.status, StatusColor::Yellow);
        assert_eq!(e.issues[0].category, "release_upgrade");
        assert_eq!(e.issues[0].subject.as_deref(), Some("check"));
        assert!(e.issues[0].message.starts_with("Release upgrade to Debian 13 (trixie) blocked: 1 repository"), "{}", e.issues[0].message);
        // a passed check raises nothing
        assert!(eval(HashMap::from([(TaskKind::ReleaseUpgrade, report(true, true))])).issues.is_empty());
    }

    #[test]
    fn pbs_rules() {
        let now = Utc::now().timestamp();
        let ds = |name: &str, used: u64, extra: Value| {
            let mut d = json!({"name": name, "total_bytes": 100, "used_bytes": used, "avail_bytes": 100 - used,
                "estimated_full": null, "maintenance": null, "mount_status": null, "error": null, "gc_state": "OK",
                "gc_last_run": now - 3600, "gc_next_run": null, "gc_schedule": null, "gc_removed_bytes": null,
                "gc_pending_bytes": null, "snapshots": 3, "unverified": 0, "has_verify_job": true});
            d.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            d
        };
        let group = |id: &str, extra: Value| {
            let mut g = json!({"store": "s1", "kind": "vm", "id": id, "count": 3, "last_backup": now - 3600, "size_bytes": 1,
                "comment": "web", "owner": null, "verify_state": "ok"});
            g.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            g
        };
        let pbs = |datastores: Vec<Value>, groups: Vec<Value>, jobs: Value, tasks: Value| {
            json!({"available": true, "error": null, "version": "4.1", "fingerprint": null, "subscription": null,
                   "datastores": datastores, "groups": groups, "jobs": jobs, "failed_tasks": tasks, "check_verify": true})
        };
        let ok = pbs(vec![ds("s1", 50, json!({}))], vec![group("100", json!({}))], json!([]), json!([]));
        assert!(eval(one(TaskKind::Pbs, ok)).issues.is_empty());

        let bad = pbs(
            vec![
                ds("s1", 95, json!({"full_soon": true, "estimated_full": now - 86400, "has_verify_job": false, "unverified": 3})),
                ds("s2", 10, json!({"gc_state": "TASK ERROR: x"})),
                ds("s3", 10, json!({"gc_too_old": true, "gc_last_run": null})),
            ],
            vec![group("100", json!({"verify_state": "failed"})), group("101", json!({"stale": true, "last_backup": now - 3 * 86400})),
                 group("102", json!({"stale": true, "ignored": true}))],
            json!([{"kind": "verify", "id": "v1", "store": "s1", "schedule": null, "last_run_end": null, "last_run_state": "verification failed",
                    "next_run": null, "comment": null},
                   {"kind": "prune", "id": "p1", "store": "s1", "schedule": null, "disabled": true, "last_run_end": null,
                    "last_run_state": "error", "next_run": null, "comment": null}]),
            json!([{"worker_type": "backup", "worker_id": "s1:vm/101", "status": "connection error", "starttime": now - 60, "endtime": null},
                   {"worker_type": "backup", "worker_id": "s1:vm/100", "status": "WARNINGS: 1", "starttime": now - 60, "endtime": null}]),
        );
        let e = eval(one(TaskKind::Pbs, bad.clone()));
        assert_eq!(e.status, StatusColor::Red);
        let by = |subject: &str| e.issues.iter().find(|i| i.subject.as_deref() == Some(subject)).unwrap_or_else(|| panic!("{subject}: {:?}", e.issues));
        assert!(e.issues.iter().all(|i| i.category == "pbs"));
        assert_eq!(by("datastore s1").severity, IssueSeverity::Critical);
        assert!(by("forecast s1").message.contains("full already"), "{}", by("forecast s1").message);
        assert!(by("verify s1").message.contains("no verify job"));
        assert!(by("gc s2").message.contains("failed"));
        assert!(by("gc s3").message.contains("never run"));
        assert_eq!(by("verify v1").severity, IssueSeverity::Critical);
        assert_eq!(by("group s1/vm/100").severity, IssueSeverity::Critical);
        assert!(by("group s1/vm/101").message.contains("(web) is 3 days old"), "{}", by("group s1/vm/101").message);
        assert!(by("task backup").message.starts_with("1 failed backup task"), "warnings are not counted");
        assert!(!e.issues.iter().any(|i| i.subject.as_deref() == Some("group s1/vm/102")), "ignored group");
        assert!(!e.issues.iter().any(|i| i.subject.as_deref() == Some("prune p1")), "disabled job");
        // per-entry mutes: one stale group muted, the other issues stay
        let e = eval_muted(one(TaskKind::Pbs, bad), &["pbs|group s1/vm/101"], |_| {});
        assert!(e.issues.iter().find(|i| i.subject.as_deref() == Some("group s1/vm/101")).unwrap().muted);
        assert!(!e.issues.iter().find(|i| i.subject.as_deref() == Some("group s1/vm/100")).unwrap().muted);
    }

    #[test]
    fn backup_coverage_rules() {
        let guest = |vmid: u64, node: &str, state: &str, template: bool| {
            json!({"vmid": vmid, "name": format!("g{vmid}"), "kind": "qemu", "node": node, "template": template, "jobs": [],
                   "state": state, "message": "detail", "targets": []})
        };
        let data = |report_not_in_job: bool| json!({"node": "n1", "cluster_name": "c", "error": null, "max_age_hours": 36,
            "report_not_in_job": report_not_in_job, "storages": [], "orphans": [],
            "guests": [guest(100, "n1", "ok", false), guest(101, "n1", "missing", false), guest(102, "n1", "stale", false),
                       guest(103, "n1", "not_in_job", false), guest(104, "n1", "not_in_job", true), guest(105, "n2", "missing", false),
                       guest(106, "n1", "unmonitored", false)]});
        let e = eval(one(TaskKind::BackupCoverage, data(true)));
        let subjects: Vec<_> = e.issues.iter().map(|i| i.subject.clone().unwrap()).collect();
        assert_eq!(subjects, ["guest 101", "guest 102", "guest 103"], "own node only, no templates, no unmonitored");
        assert_eq!(e.issues[0].severity, IssueSeverity::Critical);
        assert_eq!(e.issues[0].category, "backup_coverage");
        assert_eq!(e.status, StatusColor::Red);
        let e = eval(one(TaskKind::BackupCoverage, data(false)));
        assert_eq!(e.issues.len(), 2, "guests without a job not reported");
    }

    #[test]
    fn snmp_rules() {
        let eval = |latest: HashMap<TaskKind, Value>| {
            let muted = HashSet::new();
            let input = StatusInput { enabled: true, now: Utc::now(), last_contact: Some(Utc::now()), unreachable: None, failed_runs: vec![],
                latest: &latest, muted: &muted, custom: &[] };
            evaluate(&Settings::default(), &input)
        };
        let iface = |name: &str, alias: &str, admin: &str, oper: &str| json!({"index": 1, "name": name, "descr": name, "alias": alias, "admin": admin, "oper": oper});
        let data = |available: bool, ifs: Vec<Value>, watch: Vec<&str>| json!({"available": available, "error": if available { Value::Null } else { json!("no SNMP response") },
            "version": "2c", "system": {}, "interfaces": ifs, "watch_ports": watch});
        // switch (SNMP only): no response is critical
        let e = eval(HashMap::from([(TaskKind::Snmp, data(false, vec![], vec!["Eth1/49"]))]));
        assert_eq!(e.status, StatusColor::Red);
        assert_eq!(e.issues.len(), 1, "no port issues without data: {:?}", e.issues);
        assert!(e.issues[0].message.contains("no SNMP response"));
        // server with SNMP as an extra: warning
        let e = eval(HashMap::from([(TaskKind::Snmp, data(false, vec![], vec![])), (TaskKind::OsInfo, json!({}))]));
        assert!(e.issues.iter().any(|i| i.category == "snmp" && i.severity == IssueSeverity::Warning), "{:?}", e.issues);
        // watched ports: by name or alias, case-insensitive
        let ifs = vec![iface("Eth1/49", "uplink-core", "up", "down"), iface("Eth1/50", "", "down", "down"), iface("Eth1/1", "", "up", "up")];
        let e = eval(HashMap::from([(TaskKind::Snmp, data(true, ifs, vec!["eth1/49", "Eth1/50", "ETH1/1", "Eth9/9"]))]));
        let msgs: Vec<&str> = e.issues.iter().map(|i| i.message.as_str()).collect();
        assert_eq!(msgs, vec!["Port Eth1/49 (uplink-core) is down", "Port Eth1/50 is down, disabled", "Watched port Eth9/9 not found"]);
        assert_eq!(e.status, StatusColor::Yellow);
        let ifs = vec![iface("Eth1/49", "uplink-core", "up", "down")];
        let e = eval(HashMap::from([(TaskKind::Snmp, data(true, ifs, vec!["uplink-core"]))]));
        assert_eq!(e.issues[0].subject.as_deref(), Some("uplink-core"));
    }

    #[test]
    fn topology_rules() {
        let eval = |latest: HashMap<TaskKind, Value>| {
            let muted = HashSet::new();
            let input = StatusInput { enabled: true, now: Utc::now(), last_contact: Some(Utc::now()), unreachable: None, failed_runs: vec![],
                latest: &latest, muted: &muted, custom: &[] };
            evaluate(&Settings::default(), &input)
        };
        let with = |lldp: bool| {
            let neighbors = if lldp { vec![json!({"local_port": "Ethernet1/52", "device_id": "core-sw-1", "port_id": "ethernet1/1/50", "hold_time": 120, "capabilities": "PBR"})] } else { vec![] };
            json!({"available": true, "platform": "lenovo_cnos", "lldp_enabled": lldp, "neighbors": neighbors})
        };
        assert_eq!(eval(HashMap::from([(TaskKind::NetTopology, with(true))])).status, StatusColor::Green);
        let e = eval(HashMap::from([(TaskKind::NetTopology, with(false))]));
        assert_eq!((e.status, e.issues[0].category.as_str(), e.issues[0].message.as_str()),
                   (StatusColor::Yellow, "topology", "LLDP is off on the switch – no topology links"));
        let e = eval(HashMap::from([(TaskKind::NetTopology, json!({"available": false, "error": "platform not supported"}))]));
        assert_eq!((e.status, e.issues[0].message.as_str()), (StatusColor::Yellow, "No LLDP data: platform not supported"));
    }

    #[test]
    fn switch_hardware_rules() {
        let eval = |latest: HashMap<TaskKind, Value>| {
            let muted = HashSet::new();
            let input = StatusInput { enabled: true, now: Utc::now(), last_contact: Some(Utc::now()), unreachable: None, failed_runs: vec![],
                latest: &latest, muted: &muted, custom: &[] };
            evaluate(&Settings::default(), &input)
        };
        let psu = |name: &str, state: &str| json!({"id": 1, "name": name, "manufacturer": null, "model": null, "serial": null, "state": state, "ok": state == "Normal ON"});
        let fan = |name: &str, rpm: u32| json!({"module": 1, "id": 1, "name": name, "airflow": "Front-to-Back", "speed_pct": 50, "rpm": rpm, "ok": rpm > 0});
        let temp = |name: &str, c: f64, state: &str| json!({"id": 1, "name": name, "celsius": c, "state": state, "ok": state == "OK"});
        let data = |psus: Vec<Value>, fans: Vec<Value>, temps: Vec<Value>| json!({"available": true, "platform": "lenovo_cnos",
            "power_supplies": psus, "fans": fans, "temperatures": temps, "ports": []});
        let ok = data(vec![psu("Power Supply 1", "Normal ON")], vec![fan("Fan1", 6000)], vec![temp("LM75", 44.0, "OK")]);
        assert_eq!(eval(HashMap::from([(TaskKind::NetInfo, ok.clone())])).status, StatusColor::Green);
        let bad = data(vec![psu("Power Supply 1", "Normal ON"), psu("Power Supply 2", "12V Output Fault")],
                       vec![fan("Fan1", 6000), fan("Fan2", 0)], vec![temp("LM75", 78.0, "Warning"), temp("CPU", 95.0, "Critical")]);
        let e = eval(HashMap::from([(TaskKind::NetInfo, bad)]));
        let got: Vec<(IssueSeverity, &str, Option<&str>)> = e.issues.iter().map(|i| (i.severity, i.message.as_str(), i.subject.as_deref())).collect();
        assert_eq!(got, [
            (IssueSeverity::Critical, "Power Supply 2: 12V Output Fault", Some("Power Supply 2")),
            (IssueSeverity::Critical, "Temperature CPU: 95 °C, Critical", Some("CPU")),
            (IssueSeverity::Warning, "Fan Fan2 is not running", Some("Fan2")),
            (IssueSeverity::Warning, "Temperature LM75: 78 °C, Warning", Some("LM75")),
        ], "criticals first");
        assert!(e.issues.iter().all(|i| i.category == "hardware"));
        assert_eq!(e.status, StatusColor::Red);
        let e = eval(HashMap::from([(TaskKind::NetInfo, json!({"available": false, "error": "platform not supported"}))]));
        assert_eq!((e.status, e.issues[0].message.as_str()), (StatusColor::Yellow, "No switch hardware data: platform not supported"));
        // SNMP failing on a switch the CLI reaches: only a warning
        let snmp_down = json!({"available": false, "error": "no SNMP response", "version": "2c", "system": {}, "interfaces": [], "watch_ports": []});
        let e = eval(HashMap::from([(TaskKind::NetInfo, ok), (TaskKind::Snmp, snmp_down.clone())]));
        assert_eq!(e.status, StatusColor::Yellow, "{:?}", e.issues);
        assert_eq!(eval(HashMap::from([(TaskKind::Snmp, snmp_down)])).status, StatusColor::Red);
    }

    #[test]
    fn services_rules() {
        let failed = |unit: &str, ignored: bool| json!({"unit": unit, "load": "loaded", "active": "failed", "sub": "failed", "description": "d", "ignored": ignored});
        let req = |unit: &str, load: &str, active: &str| json!({"unit": unit, "load": load, "active": active, "sub": "x", "enabled": null, "result": null, "description": ""});
        let data = json!({"available": true, "error": null, "system_state": "degraded",
            "failed": [failed("backup.service", false), failed("noise.timer", true), failed("nginx.service", false)],
            "required": [req("sshd.service", "loaded", "active"), req("nginx.service", "loaded", "failed"), req("foo.service", "not-found", "inactive"), req("bar.service", "masked", "inactive")]});
        let e = eval(one(TaskKind::Services, data));
        let by = |subj: &str| e.issues.iter().filter(|i| i.subject.as_deref() == Some(subj)).collect::<Vec<_>>();
        assert_eq!(by("backup.service")[0].severity, IssueSeverity::Warning);
        assert!(by("noise.timer").is_empty(), "ignored");
        assert_eq!(by("nginx.service").len(), 1, "required + failed only once");
        assert_eq!(by("nginx.service")[0].severity, IssueSeverity::Critical);
        assert!(by("foo.service")[0].message.contains("not installed"));
        assert!(by("bar.service")[0].message.contains("masked"));
        assert!(by("sshd.service").is_empty());
        assert_eq!(e.issues.iter().all(|i| i.category == "services"), true);
        assert_eq!(e.status, StatusColor::Red);
        let ok = json!({"available": true, "error": null, "system_state": "running", "failed": [], "required": [req("sshd.service", "loaded", "active")]});
        assert_eq!(eval(one(TaskKind::Services, ok)).issues.len(), 0);
    }

    #[test]
    fn disk_health_rules() {
        let disk = |name: &str, extra: Value| {
            let mut d = json!({"name": name, "protocol": "ATA", "model": "M", "serial": null, "capacity_bytes": null, "smart_available": true,
                "passed": true, "temperature_c": 35.0, "power_on_hours": 1, "reallocated": 0, "pending": 0, "offline_uncorrectable": 0,
                "crc_errors": 0, "nvme_critical_warning": null, "percentage_used": null, "available_spare": null,
                "available_spare_threshold": null, "media_errors": null, "grown_defects": null, "error": null});
            d.as_object_mut().unwrap().extend(extra.as_object().unwrap().clone());
            d
        };
        let md = |name: &str, degraded: bool, action: Option<&str>| json!({"name": name, "state": "active", "level": "raid1", "devices": ["sda1", "sdb1"],
            "failed_devices": if degraded { vec!["sdb1"] } else { vec![] }, "raid_disks": 2, "active_disks": if degraded { 1 } else { 2 },
            "status": if degraded { "U_" } else { "UU" }, "degraded": degraded, "sync_action": action, "sync_progress": action.map(|_| 12.5)});
        let pool = |name: &str, health: &str, cap: f64| json!({"name": name, "health": health, "size_bytes": 1, "alloc_bytes": 1, "free_bytes": 0,
            "capacity_percent": cap, "fragmentation_percent": null});
        let data = json!({"smartctl": true, "error": null, "temp_warn_c": 55.0, "temp_crit_c": 65.0,
            "disks": [
                disk("/dev/ok", json!({})),
                disk("/dev/failed", json!({"passed": false})),
                disk("/dev/pending", json!({"pending": 2, "reallocated": 8})),
                disk("/dev/realloc", json!({"reallocated": 8})),
                disk("/dev/hot", json!({"temperature_c": 58.0})),
                disk("/dev/veryhot", json!({"temperature_c": 70.0})),
                disk("/dev/nvme_warn", json!({"protocol": "NVMe", "nvme_critical_warning": 4})),
                disk("/dev/nvme_worn", json!({"protocol": "NVMe", "percentage_used": 93.0, "available_spare": 50.0, "available_spare_threshold": 10.0})),
                disk("/dev/nvme_spare", json!({"protocol": "NVMe", "available_spare": 5.0, "available_spare_threshold": 10.0})),
                disk("/dev/cable", json!({"crc_errors": 12})),
                disk("/dev/vda", json!({"smart_available": false, "passed": null, "temperature_c": null, "error": "Unable to detect device type"}))
            ],
            "md": [md("md0", false, None), md("md1", true, Some("recovery")), md("md2", false, Some("resync")), md("md3", false, Some("check"))],
            "zpools": [pool("rpool", "ONLINE", 42.0), pool("tank", "DEGRADED", 50.0), pool("full", "ONLINE", 85.0), pool("fuller", "ONLINE", 95.0)]});
        let e = eval(one(TaskKind::DiskHealth, data));
        let sev = |subj: &str| e.issues.iter().find(|i| i.subject.as_deref() == Some(subj)).map(|i| i.severity);
        assert_eq!(sev("/dev/ok"), None);
        assert_eq!(sev("/dev/failed"), Some(IssueSeverity::Critical));
        assert_eq!(sev("/dev/pending"), Some(IssueSeverity::Critical));
        let pending = e.issues.iter().find(|i| i.subject.as_deref() == Some("/dev/pending")).unwrap();
        assert!(pending.message.contains("2 pending") && pending.message.contains("8 reallocated"), "{}", pending.message);
        assert_eq!(sev("/dev/realloc"), Some(IssueSeverity::Warning));
        assert_eq!(sev("/dev/hot"), Some(IssueSeverity::Warning));
        assert_eq!(sev("/dev/veryhot"), Some(IssueSeverity::Critical));
        assert_eq!(sev("/dev/nvme_warn"), Some(IssueSeverity::Critical));
        assert_eq!(sev("/dev/nvme_worn"), Some(IssueSeverity::Warning));
        assert_eq!(sev("/dev/nvme_spare"), Some(IssueSeverity::Critical));
        assert_eq!(sev("/dev/cable"), Some(IssueSeverity::Warning));
        assert_eq!(sev("/dev/vda"), None, "no SMART is no issue");
        assert_eq!(sev("md0"), None);
        assert_eq!(sev("md1"), Some(IssueSeverity::Critical));
        assert!(e.issues.iter().any(|i| i.message.contains("degraded [U_], failed: sdb1, recovery 12.5%")));
        assert_eq!(sev("md2"), Some(IssueSeverity::Warning));
        assert_eq!(sev("md3"), None, "a scheduled check is no issue");
        assert_eq!(sev("zpool rpool"), None);
        assert_eq!(sev("zpool tank"), Some(IssueSeverity::Critical));
        assert_eq!(sev("zpool full"), Some(IssueSeverity::Warning));
        assert_eq!(sev("zpool fuller"), Some(IssueSeverity::Critical));
    }

    #[test]
    fn issues_without_entry_have_no_subject() {
        let e = eval(HashMap::from([(TaskKind::Cpu, json!({"load1": 9.0, "load5": 9.0, "load15": 9.0, "cpu_count": 1, "running_procs": 1, "total_procs": 1}))]));
        assert_eq!(e.issues[0].subject, None);
        // an entry mute never matches a category-wide issue
        assert!(!is_muted(&HashSet::from([("cpu".to_string(), "x".to_string())]), "cpu", None));
    }

    #[test]
    fn muting_contact_hides_unreachable_but_never_contacted_stays_unknown() {
        let e = eval_muted(HashMap::new(), &["contact"], |i| i.unreachable = Some("refused".into()));
        assert_eq!(e.status, StatusColor::Green);
        let e = eval_muted(HashMap::new(), &[MUTE_ALL], |i| {
            i.last_contact = None;
            i.unreachable = Some("refused".into());
        });
        assert_eq!(e.status, StatusColor::Unknown);
    }

    fn upgrade(reboot_required: bool, boot_id: &str) -> Value {
        json!({"pkg_mgr": "apt", "upgraded": [], "removed": [], "remaining": 0,
               "reboot_required": reboot_required, "rebooted": false, "boot_id": boot_id})
    }

    fn os_info(boot_id: &str) -> Value {
        json!({"distribution": "Debian", "version": "12", "major_version": "12", "release": "", "os_family": "Debian",
               "kernel": "6.1", "architecture": "x86_64", "hostname": "h", "uptime_seconds": 5, "pkg_mgr": "apt",
               "boot_id": boot_id})
    }

    #[test]
    fn reboot_required_after_upgrade_until_reboot() {
        // no reboot needed
        assert_eq!(eval(one(TaskKind::Upgrade, upgrade(false, "a"))).status, StatusColor::Green);
        // reboot needed, same boot
        let e = eval(HashMap::from([(TaskKind::Upgrade, upgrade(true, "a")), (TaskKind::OsInfo, os_info("a"))]));
        assert_eq!(e.status, StatusColor::Yellow);
        assert_eq!(e.issues[0].category, "upgrade");
        // rebooted since (new boot id) => fine
        let e = eval(HashMap::from([(TaskKind::Upgrade, upgrade(true, "a")), (TaskKind::OsInfo, os_info("b"))]));
        assert_eq!(e.status, StatusColor::Green);
        // unknown boot id (old os_info data) => still warn
        let e = eval(HashMap::from([(TaskKind::Upgrade, upgrade(true, "a")), (TaskKind::OsInfo, os_info(""))]));
        assert_eq!(e.status, StatusColor::Yellow);
    }

    fn analysis(severity: &str) -> Value {
        json!({"period_hours": 24, "from": "a", "to": "b", "provider": "anthropic", "model": "m", "files": ["/var/log/syslog"],
               "input_lines": 10, "input_chars": 100, "truncated": false, "severity": severity,
               "summary": "Repeated SSH brute-force attempts from 203.0.113.7.",
               "findings": [{"severity": severity.replace("ok", "info"), "title": "t", "description": "d", "evidence": [], "recommendation": "r"}],
               "input_tokens": 1, "output_tokens": 1})
    }

    #[test]
    fn log_analysis_verdict_drives_status() {
        assert_eq!(eval(one(TaskKind::LogAnalysis, analysis("ok"))).status, StatusColor::Green);
        let e = eval(one(TaskKind::LogAnalysis, analysis("warning")));
        assert_eq!(e.status, StatusColor::Yellow);
        assert_eq!(e.issues[0].category, "log_analysis");
        assert!(e.issues[0].message.starts_with("Log analysis (1 finding): Repeated SSH"));
        assert_eq!(e.summary.log_analysis.as_deref(), Some("warning"));
        assert_eq!(eval(one(TaskKind::LogAnalysis, analysis("critical"))).status, StatusColor::Red);
        // mutable like every other category
        assert_eq!(eval_muted(one(TaskKind::LogAnalysis, analysis("critical")), &["log_analysis"], |_| {}).status, StatusColor::Green);
    }

    fn disk_io(util: f64) -> Value {
        json!({"interval_seconds": 5.0, "devices": [
            {"name": "sda", "read_bytes_per_sec": 0.0, "write_bytes_per_sec": 0.0, "read_iops": 0.0, "write_iops": 0.0,
             "utilization_percent": 1.0, "await_ms": null},
            {"name": "sdb", "read_bytes_per_sec": 1e6, "write_bytes_per_sec": 2e6, "read_iops": 10.0, "write_iops": 20.0,
             "utilization_percent": util, "await_ms": 3.0}]})
    }

    fn net_io(util: Option<f64>, errors: u64) -> Value {
        json!({"interval_seconds": 5.0, "interfaces": [{"name": "eth0", "operstate": "up", "speed_mbps": util.map(|_| 1000),
            "rx_bytes_per_sec": 1e6, "tx_bytes_per_sec": 1e5, "rx_packets_per_sec": 100.0, "tx_packets_per_sec": 50.0,
            "rx_errors": errors, "tx_errors": 0, "rx_dropped": 3, "tx_dropped": 0, "utilization_percent": util}]})
    }

    #[test]
    fn disk_io_thresholds() {
        assert_eq!(eval(one(TaskKind::DiskIo, disk_io(50.0))).status, StatusColor::Green);
        let e = eval(one(TaskKind::DiskIo, disk_io(85.0)));
        assert_eq!(e.status, StatusColor::Yellow);
        assert_eq!(e.issues[0].message, "Disk sdb is 85% busy (disk IO load)");
        assert_eq!(e.summary.disk_io_max_util, Some(85.0));
        assert_eq!(eval(one(TaskKind::DiskIo, disk_io(99.0))).status, StatusColor::Red);
    }

    #[test]
    fn net_io_thresholds_and_errors() {
        let e = eval(one(TaskKind::NetIo, net_io(None, 0)));
        assert_eq!(e.status, StatusColor::Green, "no link speed: no utilization, drops are ignored");
        assert_eq!(e.summary.net_max_util, None);
        assert_eq!(eval(one(TaskKind::NetIo, net_io(Some(10.0), 0))).status, StatusColor::Green);
        assert_eq!(eval(one(TaskKind::NetIo, net_io(Some(85.0), 0))).status, StatusColor::Yellow);
        assert_eq!(eval(one(TaskKind::NetIo, net_io(Some(97.0), 0))).status, StatusColor::Red);
        let e = eval(one(TaskKind::NetIo, net_io(None, 4)));
        assert_eq!(e.status, StatusColor::Yellow);
        assert!(e.issues[0].message.starts_with("4 error(s) on interface eth0"));
    }

    fn container(name: &str, state: &str, health: Option<&str>) -> Value {
        json!({"id": "x", "name": name, "image": "img", "state": state, "status": "", "health": health, "exit_code": null,
               "created": null, "cpu_percent": null, "mem_usage_bytes": null, "mem_limit_bytes": null})
    }

    fn containers(list: Vec<Value>, error: Option<&str>) -> Value {
        json!({"engines": [
            {"engine": "docker", "available": false, "version": null, "error": null, "containers": []},
            {"engine": "podman", "available": true, "version": "5", "error": error, "containers": list}]})
    }

    #[test]
    fn container_rules() {
        let ok = containers(vec![container("db", "running", Some("healthy")), container("job", "exited", None)], None);
        let e = eval(one(TaskKind::Containers, ok));
        assert_eq!(e.status, StatusColor::Green, "exited containers are not an issue: {:?}", e.issues);
        assert_eq!((e.summary.containers_running, e.summary.containers_total), (Some(1), Some(2)));
        let e = eval(one(TaskKind::Containers, containers(vec![container("web", "running", Some("unhealthy"))], None)));
        assert_eq!(e.status, StatusColor::Yellow);
        assert_eq!(e.issues[0].message, "Container web (podman) is unhealthy");
        assert_eq!(eval(one(TaskKind::Containers, containers(vec![container("w", "restarting", None)], None))).status, StatusColor::Yellow);
        let e = eval(one(TaskKind::Containers, containers(vec![], Some("permission denied"))));
        assert_eq!(e.status, StatusColor::Yellow);
        assert_eq!(e.issues[0].message, "podman: permission denied");
        // no engine installed: no numbers, no issues
        let none = json!({"engines": [{"engine": "docker", "available": false, "version": null, "error": null, "containers": []}]});
        let e = eval(one(TaskKind::Containers, none));
        assert_eq!((e.status, e.summary.containers_total), (StatusColor::Green, None));
    }

    fn libvirt(domains: Vec<Value>, pool_alloc: u64, pool_state: &str) -> Value {
        json!({"available": true, "uri": "qemu:///system", "version": "9", "error": null, "domains": domains,
               "pools": [{"name": "images", "state": pool_state, "autostart": true, "capacity_bytes": 100, "allocation_bytes": pool_alloc, "available_bytes": 100 - pool_alloc}],
               "networks": [{"name": "default", "active": true, "autostart": true, "bridge": "virbr0"}]})
    }

    fn vm(name: &str, state: &str, autostart: bool) -> Value {
        json!({"name": name, "state": state, "vcpus": 2, "max_memory_kb": 1, "used_memory_kb": 1, "autostart": autostart, "persistent": true})
    }

    fn proxmox(quorate: Option<bool>, node_online: bool, storage: (&str, u64), backup: &str) -> Value {
        json!({"available": true, "error": null, "version": "8.2.4", "node": "pve1", "cluster_name": "lab", "quorate": quorate,
            "nodes": [{"name": "pve1", "online": true, "cpu_percent": 1.0, "maxcpu": 8, "mem_bytes": 1, "maxmem_bytes": 2, "uptime_seconds": 3},
                      {"name": "pve2", "online": node_online, "cpu_percent": null, "maxcpu": null, "mem_bytes": null, "maxmem_bytes": null, "uptime_seconds": null}],
            "guests": [{"vmid": 100, "name": "web", "kind": "qemu", "node": "pve1", "status": "running", "template": false,
                        "cpu_percent": 1.0, "maxcpu": 2, "mem_bytes": 1, "maxmem_bytes": 2, "uptime_seconds": 1},
                       {"vmid": 900, "name": "tpl", "kind": "qemu", "node": "pve1", "status": "stopped", "template": true,
                        "cpu_percent": null, "maxcpu": 2, "mem_bytes": null, "maxmem_bytes": null, "uptime_seconds": null}],
            "storages": [{"name": "local", "node": "pve1", "kind": "dir", "status": storage.0, "shared": false, "total_bytes": 100, "used_bytes": storage.1}],
            "backups": [{"starttime": 2, "endtime": null, "status": "running", "id": ""}, {"starttime": 1, "endtime": 2, "status": backup, "id": ""}]})
    }

    fn lv(name: &str, kind: &str, state: &str, health: Option<&str>, data: Option<f64>, meta: Option<f64>) -> Value {
        json!({"vg": "vg0", "name": name, "size_bytes": 1, "type": kind, "segtype": kind, "active": state == "active", "state": state,
               "health": health, "data_percent": data, "metadata_percent": meta, "pool": null, "origin": null, "attr": ""})
    }

    fn lvm(lvs: Vec<Value>, partial: bool, missing: bool) -> Value {
        json!({"available": true, "version": "2", "error": null,
            "vgs": [{"name": "vg0", "size_bytes": 10, "free_bytes": 1, "pv_count": 1, "lv_count": 1, "snap_count": 0, "partial": partial, "exported": false, "attr": ""}],
            "pvs": [{"name": "/dev/sda2", "vg": "vg0", "size_bytes": 10, "free_bytes": 1, "missing": missing, "attr": ""}],
            "lvs": lvs})
    }

    #[test]
    fn custom_playbook_status() {
        let custom = vec![
            ("Backup check".to_string(), json!({"status": "critical", "message": "last backup 3 days old"})),
            ("Cert check".to_string(), json!({"status": "warning"})),
            ("Plain".to_string(), json!({"anything": 1})),
            ("Fine".to_string(), json!({"status": "ok", "message": "all good"})),
        ];
        let eval_custom = |custom: &[(String, Value)]| {
            let (latest, muted) = (HashMap::new(), HashSet::new());
            let now = Utc::now();
            evaluate(&Settings::default(), &StatusInput {
                enabled: true, now, last_contact: Some(now), unreachable: None, failed_runs: vec![],
                latest: &latest, muted: &muted, custom,
            })
        };
        let e = eval_custom(&custom);
        assert_eq!(e.status, StatusColor::Red);
        let msgs: Vec<_> = e.issues.iter().map(|i| (i.category.as_str(), i.message.as_str())).collect();
        assert_eq!(msgs, vec![("custom", "Backup check: last backup 3 days old"), ("custom", "Cert check: warning")]);
        let ok = vec![("Fine".to_string(), json!({"status": "ok"}))];
        assert_eq!(eval_custom(&ok).status, StatusColor::Green);
    }

    #[test]
    fn lvm_rules() {
        let ok = vec![lv("root", "linear", "active", None, None, None), lv("pool", "thin-pool", "active", None, Some(50.0), Some(10.0))];
        let e = eval(one(TaskKind::Lvm, lvm(ok.clone(), false, false)));
        assert_eq!(e.status, StatusColor::Green, "{:?}", e.issues);
        assert_eq!(e.summary.lvm_thin_max_percent, Some(50.0));
        assert_eq!(eval(one(TaskKind::Lvm, lvm(ok.clone(), true, false))).status, StatusColor::Red, "partial VG");
        assert_eq!(eval(one(TaskKind::Lvm, lvm(ok, false, true))).status, StatusColor::Red, "missing PV");
        let thin = |d: f64, m: f64| eval(one(TaskKind::Lvm, lvm(vec![lv("pool", "thin-pool", "active", None, Some(d), Some(m))], false, false)));
        assert_eq!(thin(85.0, 10.0).status, StatusColor::Yellow);
        assert_eq!(thin(95.0, 10.0).status, StatusColor::Red);
        let e = thin(10.0, 92.0);
        assert_eq!(e.status, StatusColor::Red);
        assert!(e.issues[0].message.contains("metadata"), "{:?}", e.issues);
        assert_eq!(e.summary.lvm_thin_max_percent, Some(92.0));
        let one_lv = |v: Value| eval(one(TaskKind::Lvm, lvm(vec![v], false, false))).status;
        assert_eq!(one_lv(lv("snap", "snapshot", "active", None, Some(85.0), None)), StatusColor::Yellow);
        assert_eq!(one_lv(lv("snap", "snapshot", "invalid snapshot", None, Some(100.0), None)), StatusColor::Red);
        assert_eq!(one_lv(lv("data", "raid", "active", Some("partial"), None, None)), StatusColor::Red);
        assert_eq!(one_lv(lv("data", "raid", "active", Some("refresh needed"), None, None)), StatusColor::Yellow);
        assert_eq!(one_lv(lv("data", "raid", "active", Some("writemostly"), None, None)), StatusColor::Green);
        assert_eq!(one_lv(lv("old", "linear", "inactive", None, None, None)), StatusColor::Green, "inactive LVs are fine");
    }

    fn lxc_c(name: &str, kind: &str, state: &str, autostart: bool) -> Value {
        json!({"name": name, "type": kind, "state": state, "autostart": autostart, "ipv4": [], "memory_bytes": null, "cpu_seconds": null, "pid": null})
    }

    #[test]
    fn lxc_rules() {
        let x = |cs: Vec<Value>, err: Option<&str>| json!({"managers": [{"manager": "incus", "available": true, "version": "6", "error": err, "containers": cs}]});
        let e = eval(one(TaskKind::Lxc, x(vec![lxc_c("a", "container", "running", true), lxc_c("b", "container", "stopped", false)], None)));
        assert_eq!(e.status, StatusColor::Green, "{:?}", e.issues);
        assert_eq!((e.summary.lxc_running, e.summary.lxc_total), (Some(1), Some(2)));
        let e = eval(one(TaskKind::Lxc, x(vec![lxc_c("w", "vm", "stopped", true)], None)));
        assert_eq!(e.status, StatusColor::Yellow);
        assert!(e.issues[0].message.contains("Incus VM w is stopped although it is set to autostart"), "{:?}", e.issues);
        assert_eq!(eval(one(TaskKind::Lxc, x(vec![lxc_c("f", "container", "frozen", false)], None))).status, StatusColor::Yellow);
        assert_eq!(eval(one(TaskKind::Lxc, x(vec![lxc_c("e", "container", "error", false)], None))).status, StatusColor::Red);
        let e = eval(one(TaskKind::Lxc, x(vec![], Some("permission denied"))));
        assert_eq!((e.status, e.summary.lxc_total), (StatusColor::Yellow, None));
    }

    #[test]
    fn proxmox_rules() {
        let e = eval(one(TaskKind::Proxmox, proxmox(Some(true), true, ("available", 50), "OK")));
        assert_eq!(e.status, StatusColor::Green, "{:?}", e.issues);
        assert_eq!((e.summary.pve_guests_running, e.summary.pve_guests_total), (Some(1), Some(1)), "templates do not count");
        assert_eq!(eval(one(TaskKind::Proxmox, proxmox(Some(false), true, ("available", 50), "OK"))).status, StatusColor::Red);
        assert_eq!(eval(one(TaskKind::Proxmox, proxmox(None, false, ("available", 50), "OK"))).status, StatusColor::Red);
        assert_eq!(eval(one(TaskKind::Proxmox, proxmox(Some(true), true, ("unknown", 0), "OK"))).status, StatusColor::Yellow);
        assert_eq!(eval(one(TaskKind::Proxmox, proxmox(Some(true), true, ("available", 85), "OK"))).status, StatusColor::Yellow);
        assert_eq!(eval(one(TaskKind::Proxmox, proxmox(Some(true), true, ("available", 95), "OK"))).status, StatusColor::Red);
        let e = eval(one(TaskKind::Proxmox, proxmox(Some(true), true, ("available", 50), "job errors")));
        assert_eq!(e.status, StatusColor::Yellow);
        assert!(e.issues[0].message.contains("job errors"), "the newest finished job counts, not the running one");
    }

    fn firewall(flavor: &str, pf: bool, states: u64, gw: &str, carp: &str, svc_running: bool) -> Value {
        json!({"flavor": flavor, "available": true, "version": "x", "pf_enabled": pf, "states_current": states, "states_limit": 100, "rules": 3,
            "carp": [{"interface": "em0", "vhid": 1, "state": carp}],
            "gateways": [{"name": "WAN", "monitor": "8.8.8.8", "delay_ms": 400.0, "loss_percent": 0.0, "status": gw}],
            "services": [{"name": "unbound", "description": "DNS Resolver", "running": svc_running}], "errors": []})
    }

    #[test]
    fn firewall_rules() {
        let e = eval(one(TaskKind::Pfsense, firewall("pfsense", true, 10, "online", "MASTER", true)));
        assert_eq!(e.status, StatusColor::Green, "{:?}", e.issues);
        assert_eq!(e.summary.firewall_states_percent, Some(10.0));
        assert_eq!(eval(one(TaskKind::Pfsense, firewall("pfsense", false, 10, "online", "MASTER", true))).status, StatusColor::Red);
        assert_eq!(eval(one(TaskKind::Opnsense, firewall("opnsense", true, 85, "online", "BACKUP", true))).status, StatusColor::Yellow);
        assert_eq!(eval(one(TaskKind::Opnsense, firewall("opnsense", true, 95, "online", "BACKUP", true))).status, StatusColor::Red);
        assert_eq!(eval(one(TaskKind::Pfsense, firewall("pfsense", true, 10, "down", "MASTER", true))).status, StatusColor::Red);
        let e = eval(one(TaskKind::Opnsense, firewall("opnsense", true, 10, "delay", "MASTER", true)));
        assert_eq!(e.status, StatusColor::Yellow);
        assert!(e.issues[0].message.contains("400 ms") && e.issues[0].category == "opnsense");
        assert_eq!(eval(one(TaskKind::Pfsense, firewall("pfsense", true, 10, "online", "INIT", true))).status, StatusColor::Yellow);
        assert_eq!(eval(one(TaskKind::Pfsense, firewall("pfsense", true, 10, "online", "MASTER", false))).status, StatusColor::Yellow);
    }

    fn web(running: bool, enabled: Option<bool>, config_ok: Option<bool>, days: Option<i64>) -> Value {
        json!({"servers": [{"software": "nginx", "installed": true, "version": "1.22", "running": running, "enabled": enabled,
            "config_ok": config_ok, "config_error": if config_ok == Some(false) { json!("unknown directive") } else { json!(null) },
            "listen": ["80"], "vhosts": [],
            "certificates": [{"path": "/etc/ssl/a.crt", "subject": "CN=a", "not_after": null, "days_left": days, "error": null}]}]})
    }

    #[test]
    fn webserver_rules() {
        let e = eval(one(TaskKind::Webserver, web(true, Some(true), Some(true), Some(90))));
        assert_eq!(e.status, StatusColor::Green, "{:?}", e.issues);
        assert_eq!((e.summary.web_running, e.summary.web_total, e.summary.cert_min_days_left), (Some(1), Some(1), Some(90)));
        assert_eq!(eval(one(TaskKind::Webserver, web(false, Some(true), Some(true), None))).status, StatusColor::Red);
        assert_eq!(eval(one(TaskKind::Webserver, web(false, Some(false), Some(true), None))).status, StatusColor::Green, "disabled on purpose");
        assert_eq!(eval(one(TaskKind::Webserver, web(true, None, Some(false), None))).status, StatusColor::Yellow);
        assert_eq!(eval(one(TaskKind::Webserver, web(true, None, None, Some(20)))).status, StatusColor::Yellow);
        assert_eq!(eval(one(TaskKind::Webserver, web(true, None, None, Some(3)))).status, StatusColor::Red);
        assert!(eval(one(TaskKind::Webserver, web(true, None, None, Some(-2)))).issues[0].message.contains("expired 2 day(s) ago"));
    }

    #[test]
    fn webserver_usage_rules() {
        let with_usage = |requests: u64, e5: u64| {
            let mut w = web(true, Some(true), Some(true), None);
            w["servers"][0]["usage"] = json!([{"path": "/var/log/nginx/access.log", "lines": requests, "requests": requests, "bytes": 1,
                "unique_clients": 1, "first": null, "last": null, "period_seconds": null,
                "status_classes": {"2xx": requests - e5, "5xx": e5}, "status_codes": [], "top_paths": [], "top_clients": []}]);
            eval(one(TaskKind::Webserver, w))
        };
        assert_eq!(with_usage(1000, 10).status, StatusColor::Green, "1%");
        let e = with_usage(1000, 60);
        assert_eq!(e.status, StatusColor::Yellow);
        assert!(e.issues[0].message.contains("6.0% of 1000 requests failed with 5xx (access.log)"), "{:?}", e.issues);
        assert_eq!(with_usage(1000, 300).status, StatusColor::Red);
        assert_eq!(with_usage(20, 20).status, StatusColor::Green, "too few requests to judge");
    }

    #[test]
    fn libvirt_rules() {
        let e = eval(one(TaskKind::Libvirt, libvirt(vec![vm("a", "running", true), vm("b", "shut off", false)], 10, "running")));
        assert_eq!(e.status, StatusColor::Green, "{:?}", e.issues);
        assert_eq!((e.summary.vms_running, e.summary.vms_total), (Some(1), Some(2)));
        let e = eval(one(TaskKind::Libvirt, libvirt(vec![vm("b", "shut off", true)], 10, "running")));
        assert_eq!(e.status, StatusColor::Yellow);
        assert_eq!(e.issues[0].message, "VM b is shut off although it is set to autostart");
        assert_eq!(eval(one(TaskKind::Libvirt, libvirt(vec![vm("c", "paused", false)], 10, "running"))).status, StatusColor::Yellow);
        assert_eq!(eval(one(TaskKind::Libvirt, libvirt(vec![vm("c", "crashed", false)], 10, "running"))).status, StatusColor::Red);
        assert_eq!(eval(one(TaskKind::Libvirt, libvirt(vec![], 85, "running"))).status, StatusColor::Yellow, "pool 85% (disk warn 80)");
        assert_eq!(eval(one(TaskKind::Libvirt, libvirt(vec![], 95, "running"))).status, StatusColor::Red);
        assert_eq!(eval(one(TaskKind::Libvirt, libvirt(vec![], 0, "inactive"))).status, StatusColor::Yellow);
        let unavailable = json!({"available": false, "uri": "qemu:///system", "version": null, "error": null, "domains": [], "pools": [], "networks": []});
        let e = eval(one(TaskKind::Libvirt, unavailable));
        assert_eq!((e.status, e.summary.vms_total), (StatusColor::Green, None));
    }

    #[test]
    fn vulnerability_rules() {
        let data = |vulns: Value, filter: Value| json!({
            "available": true, "source": "osv", "ecosystem": "Debian:12", "error": null, "checked_packages": 10,
            "not_covered": [], "vulns": vulns, "filter": filter,
        });
        let v = |id: &str, pkg: &str, sev: &str, fixed: Option<&str>| json!({
            "id": id, "aliases": [id], "package": pkg, "installed": "1", "fixed": fixed, "severity": sev,
        });
        let list = json!([
            v("CVE-1", "openssl", "critical", Some("3.0.2")),
            v("CVE-2", "openssl", "medium", Some("3.0.2")),
            v("CVE-3", "curl", "high", None),
            v("CVE-4", "bash", "low", Some("5.3")),
            v("CVE-5", "zlib", "unknown", None),
        ]);
        // default filter: high and above, only with a fix
        let e = eval(one(TaskKind::Vulnerabilities, data(list.clone(), json!({}))));
        let vi: Vec<&Issue> = e.issues.iter().filter(|i| i.category == "vulnerabilities").collect();
        assert_eq!(vi.len(), 1, "{vi:?}");
        assert_eq!((vi[0].severity, vi[0].subject.as_deref()), (IssueSeverity::Critical, Some("openssl")));
        assert_eq!(vi[0].message, "openssl: 1 critical vulnerability (CVE-1), fixed in 3.0.2");
        assert_eq!(e.status, StatusColor::Red);
        // task override: everything
        let e = eval(one(TaskKind::Vulnerabilities, data(list.clone(), json!({"min_severity": "all", "only_fixable": false}))));
        let vi: Vec<(&str, IssueSeverity)> = e.issues.iter().filter(|i| i.category == "vulnerabilities")
            .map(|i| (i.subject.as_deref().unwrap(), i.severity)).collect();
        assert_eq!(vi, [("openssl", IssueSeverity::Critical), ("bash", IssueSeverity::Warning), ("curl", IssueSeverity::Warning), ("zlib", IssueSeverity::Warning)],
            "high without a fix and low with a fix are warnings");
        let curl = e.issues.iter().find(|i| i.subject.as_deref() == Some("curl")).unwrap();
        assert_eq!(curl.message, "curl: 1 high vulnerability (CVE-3), no fix yet");
        let openssl = e.issues.iter().find(|i| i.subject.as_deref() == Some("openssl")).unwrap();
        assert!(openssl.message.starts_with("openssl: 2 critical vulnerabilities (CVE-1, CVE-2)"), "{}", openssl.message);
        // global setting
        let latest = one(TaskKind::Vulnerabilities, data(list.clone(), json!({})));
        let (muted, now) = (HashSet::new(), Utc::now());
        let input = StatusInput { enabled: true, now, last_contact: Some(now), unreachable: None, failed_runs: vec![],
                                  latest: &latest, muted: &muted, custom: &[] };
        let e = evaluate(&Settings { vuln_min_severity: "low".into(), ..Settings::default() }, &input);
        assert_eq!(e.issues.iter().filter(|i| i.category == "vulnerabilities").count(), 2, "openssl + bash (fixable)");
        // a failed check warns; a check that cannot run here (OSV off) does not
        let mut failed = data(json!([]), json!({}));
        failed["error"] = json!("OSV.dev: HTTP 503");
        let e = eval(one(TaskKind::Vulnerabilities, failed));
        assert_eq!(e.issues[0].message, "Vulnerability check failed: OSV.dev: HTTP 503");
        let mut off = data(json!([]), json!({}));
        off["available"] = json!(false);
        off["error"] = json!("OSV.dev lookup is off");
        assert!(eval(one(TaskKind::Vulnerabilities, off)).issues.is_empty());
    }
}
