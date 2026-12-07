//! Task kinds: metadata, parameter specs and typed playbook output.

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::{fmt, str::FromStr};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum TaskKind {
    Cpu,
    Memory,
    IoPressure,
    Disk,
    DiskIo,
    Network,
    NetIo,
    OsInfo,
    Packages,
    Updates,
    Logs,
    Containers,
    Libvirt,
    Lxc,
    Lvm,
    /// systemd: failed units, required services
    Services,
    /// SMART / NVMe health, software RAID (mdadm), ZFS pools
    DiskHealth,
    /// known vulnerabilities (CVEs): OSV.dev, dnf advisories, pkg audit
    Vulnerabilities,
    /// SNMP: system information and interfaces (switches and other devices)
    Snmp,
    MacTable,
    NetInfo,
    /// LLDP neighbors of a switch (topology links), over the switch CLI
    NetTopology,
    Proxmox,
    Pfsense,
    Opnsense,
    Webserver,
    /// Proxmox Backup Server: datastores, GC, jobs, backup groups, failed tasks
    Pbs,
    /// compares the guests of a Proxmox VE cluster with the backups on the
    /// monitored Backup Servers (playbook on stored data)
    BackupCoverage,
    Upgrade,
    Autoremove,
    Cleanup,
    Reboot,
    /// upgrade to the next distribution release (Fedora N+1, Debian / Ubuntu next codename)
    ReleaseUpgrade,
    LogAnalysis,
    /// user-written playbook (tasks.playbook), any JSON object as result
    Custom,
}

/// Task groups: what a task is for (shown and selectable as a group in the UI).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskGroup {
    /// Collects data (health + status); the default selection.
    Monitoring,
    /// Changes the server (update, reboot); always explicit, with confirmation.
    Maintenance,
    /// Evaluates collected data (log analysis with an LLM).
    Analyze,
}

impl TaskKind {
    pub const ALL: [TaskKind; 35] = [
        TaskKind::Cpu,
        TaskKind::Memory,
        TaskKind::IoPressure,
        TaskKind::Disk,
        TaskKind::DiskIo,
        TaskKind::Network,
        TaskKind::NetIo,
        TaskKind::OsInfo,
        TaskKind::Packages,
        TaskKind::Updates,
        TaskKind::Logs,
        TaskKind::Containers,
        TaskKind::Libvirt,
        TaskKind::Lxc,
        TaskKind::Lvm,
        TaskKind::Services,
        TaskKind::DiskHealth,
        TaskKind::Vulnerabilities,
        TaskKind::Snmp,
        TaskKind::MacTable,
        TaskKind::NetInfo,
        TaskKind::NetTopology,
        TaskKind::Proxmox,
        TaskKind::Pfsense,
        TaskKind::Opnsense,
        TaskKind::Webserver,
        TaskKind::Pbs,
        TaskKind::BackupCoverage,
        TaskKind::Upgrade,
        TaskKind::Autoremove,
        TaskKind::Cleanup,
        TaskKind::Reboot,
        TaskKind::ReleaseUpgrade,
        TaskKind::LogAnalysis,
        TaskKind::Custom,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            TaskKind::Cpu => "cpu",
            TaskKind::Memory => "memory",
            TaskKind::IoPressure => "io_pressure",
            TaskKind::Disk => "disk",
            TaskKind::DiskIo => "disk_io",
            TaskKind::NetIo => "net_io",
            TaskKind::Network => "network",
            TaskKind::OsInfo => "os_info",
            TaskKind::Packages => "packages",
            TaskKind::Updates => "updates",
            TaskKind::Logs => "logs",
            TaskKind::Containers => "containers",
            TaskKind::Libvirt => "libvirt",
            TaskKind::Lxc => "lxc",
            TaskKind::Lvm => "lvm",
            TaskKind::Services => "services",
            TaskKind::DiskHealth => "disk_health",
            TaskKind::Vulnerabilities => "vulnerabilities",
            TaskKind::Snmp => "snmp",
            TaskKind::MacTable => "mac_table",
            TaskKind::NetInfo => "net_info",
            TaskKind::NetTopology => "net_topology",
            TaskKind::Proxmox => "proxmox",
            TaskKind::Pfsense => "pfsense",
            TaskKind::Opnsense => "opnsense",
            TaskKind::Webserver => "webserver",
            TaskKind::Pbs => "pbs",
            TaskKind::BackupCoverage => "backup_coverage",
            TaskKind::Cleanup => "cleanup",
            TaskKind::Upgrade => "upgrade",
            TaskKind::Autoremove => "autoremove",
            TaskKind::Reboot => "reboot",
            TaskKind::ReleaseUpgrade => "release_upgrade",
            TaskKind::LogAnalysis => "log_analysis",
            TaskKind::Custom => "custom",
        }
    }

    /// Playbook file; `None` for kinds that run inside the backend.
    /// `None` for kinds that run inside the backend and for custom tasks
    /// (their playbook is stored with the task).
    pub fn playbook_file(&self) -> Option<String> {
        (!self.is_internal() && *self != TaskKind::Custom).then(|| format!("{}.yml", self.as_str()))
    }

    /// A default task of this kind is created on first start.
    pub fn seeded(&self) -> bool {
        *self != TaskKind::Custom
    }

    pub fn playbook(&self) -> String {
        self.playbook_file().unwrap_or_default()
    }

    /// Runs inside the backend (no ansible, no connection to the server).
    pub fn is_internal(&self) -> bool {
        matches!(self, TaskKind::LogAnalysis)
    }

    pub fn group(&self) -> TaskGroup {
        match self {
            TaskKind::Upgrade | TaskKind::Autoremove | TaskKind::Cleanup | TaskKind::Reboot | TaskKind::ReleaseUpgrade => {
                TaskGroup::Maintenance
            }
            TaskKind::LogAnalysis => TaskGroup::Analyze,
            _ => TaskGroup::Monitoring,
        }
    }

    /// Tasks that change the server (instead of only collecting data). They
    /// are never part of "run all" and the seeded task is not periodic.
    pub fn is_action(&self) -> bool {
        self.group() == TaskGroup::Maintenance
    }

    /// Finer classification: health / status (monitoring), maintenance, analyze.
    pub fn category(&self) -> &'static str {
        match self.group() {
            TaskGroup::Maintenance => "maintenance",
            TaskGroup::Analyze => "analyze",
            TaskGroup::Monitoring if *self == TaskKind::Custom => "custom",
            TaskGroup::Monitoring if self.is_health() => "health",
            TaskGroup::Monitoring => "status",
        }
    }

    /// What the server must provide for this kind to run (from the
    /// capabilities os_info detects).
    pub fn requires(&self) -> Requirement {
        match self {
            TaskKind::IoPressure
            | TaskKind::DiskIo
            | TaskKind::NetIo
            | TaskKind::Updates
            | TaskKind::Upgrade
            | TaskKind::ReleaseUpgrade
            | TaskKind::Autoremove
            | TaskKind::Services
            | TaskKind::DiskHealth
            | TaskKind::Cleanup => Requirement::Linux,
            TaskKind::Containers => Requirement::Any(&["docker", "podman"]),
            TaskKind::Libvirt => Requirement::Any(&["libvirt"]),
            TaskKind::Lxc => Requirement::Any(&["lxc"]),
            TaskKind::Lvm => Requirement::Any(&["lvm"]),
            TaskKind::Proxmox | TaskKind::BackupCoverage => Requirement::Any(&["proxmox"]),
            TaskKind::Pbs => Requirement::Any(&["pbs"]),
            TaskKind::Pfsense => Requirement::Any(&["pfsense"]),
            TaskKind::Opnsense => Requirement::Any(&["opnsense"]),
            TaskKind::Webserver => Requirement::Any(&["apache", "nginx"]),
            TaskKind::Snmp => Requirement::Any(&["snmp"]),
            // SNMP, else the switch CLI over SSH
            TaskKind::MacTable => Requirement::Any(&["snmp", "ssh"]),
            TaskKind::NetInfo => Requirement::Any(&["ssh"]),
            TaskKind::NetTopology => Requirement::Any(&["ssh"]),
            _ => Requirement::None,
        }
    }

    /// Whether this kind applies to a server with the given capabilities
    /// (`None` = not detected yet: generic and Linux tasks run – they detect
    /// the server on first contact –, capability specific ones wait for os_info).
    pub fn supported_by(&self, caps: Option<&[String]>) -> bool {
        // switches (no shell, no Python) only run kinds made for them
        if caps.is_some_and(|c| c.iter().any(|x| x == "switch")) {
            let caps = caps.unwrap_or_default();
            return matches!(self.requires(), Requirement::Any(need) if caps.iter().any(|x| need.contains(&x.as_str())));
        }
        match (self.requires(), caps) {
            (Requirement::None, _) => true,
            (Requirement::Linux, None) => true,
            (Requirement::Linux, Some(c)) => c.iter().any(|x| x == "linux"),
            (Requirement::Any(_), None) => false,
            (Requirement::Any(need), Some(c)) => c.iter().any(|x| need.contains(&x.as_str())),
        }
    }

    /// Run timeout for this kind; `None` = the configured RUN_TIMEOUT_SECS.
    pub fn timeout(&self) -> Option<std::time::Duration> {
        match self {
            TaskKind::Upgrade => Some(std::time::Duration::from_secs(3600)),
            TaskKind::Autoremove | TaskKind::Cleanup => Some(std::time::Duration::from_secs(1800)),
            TaskKind::Proxmox | TaskKind::Pbs => Some(std::time::Duration::from_secs(600)),
            // waits for the server to come back (reboot_timeout_seconds <= 1800)
            TaskKind::Reboot => Some(std::time::Duration::from_secs(2100)),
            // updates, download, upgrade and (Fedora: offline upgrade) reboots
            TaskKind::ReleaseUpgrade => Some(std::time::Duration::from_secs(3 * 3600)),
            _ => None,
        }
    }

    pub fn is_health(&self) -> bool {
        matches!(
            self,
            TaskKind::Cpu
                | TaskKind::Memory
                | TaskKind::IoPressure
                | TaskKind::Disk
                | TaskKind::DiskIo
                | TaskKind::Network
                | TaskKind::NetIo
        )
    }

    pub fn label(&self) -> &'static str {
        match self {
            TaskKind::Cpu => "CPU load",
            TaskKind::Memory => "Memory usage",
            TaskKind::IoPressure => "IO pressure",
            TaskKind::Disk => "Disk usage",
            TaskKind::DiskIo => "Disk IO load",
            TaskKind::NetIo => "Network interface load",
            TaskKind::Network => "Network connectivity",
            TaskKind::OsInfo => "OS information",
            TaskKind::Packages => "Installed packages",
            TaskKind::Updates => "Outstanding updates",
            TaskKind::Logs => "Log files",
            TaskKind::Containers => "Containers (Docker/Podman)",
            TaskKind::Libvirt => "Virtual machines (libvirt)",
            TaskKind::Lxc => "LXC containers",
            TaskKind::Lvm => "LVM volumes",
            TaskKind::Services => "Systemd services",
            TaskKind::DiskHealth => "Disk health (SMART, RAID, ZFS)",
            TaskKind::Vulnerabilities => "Vulnerabilities (CVEs)",
            TaskKind::Snmp => "SNMP (system and interfaces)",
            TaskKind::MacTable => "MAC address table",
            TaskKind::NetInfo => "Switch hardware and firmware (SSH)",
            TaskKind::NetTopology => "LLDP neighbors (topology)",
            TaskKind::Proxmox => "Proxmox VE",
            TaskKind::Pfsense => "pfSense",
            TaskKind::Opnsense => "OPNsense",
            TaskKind::Webserver => "Web server (Apache/nginx)",
            TaskKind::Pbs => "Proxmox Backup Server",
            TaskKind::BackupCoverage => "Backup coverage (PVE → PBS)",
            TaskKind::Cleanup => "Clear cache and temp files",
            TaskKind::Upgrade => "Update server",
            TaskKind::Autoremove => "Remove unneeded packages",
            TaskKind::Reboot => "Reboot server",
            TaskKind::ReleaseUpgrade => "Upgrade to next release",
            TaskKind::LogAnalysis => "Log analysis (LLM)",
            TaskKind::Custom => "Custom playbook",
        }
    }

    pub fn description(&self) -> &'static str {
        match self {
            TaskKind::Cpu => "Load average (1/5/15 min) and number of CPUs from /proc/loadavg.",
            TaskKind::Memory => "RAM and swap usage from /proc/meminfo.",
            TaskKind::IoPressure => "IO pressure from PSI (/proc/pressure/io); on servers without it, iowait (/proc/stat) and per-disk utilization (/proc/diskstats) instead.",
            TaskKind::Disk => "Usage of all local, non-pseudo filesystems (df).",
            TaskKind::DiskIo => "Throughput, IOPS, latency and utilization (busy time) per physical disk, from two samples of /proc/diskstats.",
            TaskKind::NetIo => "Receive/transmit throughput, packets, errors and drops per network interface and utilization of the link speed, from two samples of /proc/net/dev.",
            TaskKind::Network => "Ping a target host from the server, optionally check a TCP port.",
            TaskKind::OsInfo => "OS vendor, version, kernel (patch level), architecture and uptime.",
            TaskKind::Packages => "List of installed packages (ansible package_facts).",
            TaskKind::Updates => "Upgradable packages and packages that can be auto-removed (apt/dnf/yum/zypper).",
            TaskKind::Containers => "Docker and Podman containers: state, health check, exit code, CPU and memory. With sudo/become root's containers, otherwise those visible to the login user.",
            TaskKind::Libvirt => "libvirt virtual machines (state, vCPUs, memory, autostart), storage pools and networks via virsh. qemu:///system needs sudo/become or the libvirt group.",
            TaskKind::Lxc => "LXC system containers – classic LXC (lxc-ls), LXD and Incus: state, autostart, IPv4 addresses, memory and CPU time. Usually needs sudo/become. Only runs where LXC, LXD or Incus is installed.",
            TaskKind::Lvm => "LVM volume groups, physical volumes and logical volumes: size and free space, missing PVs, LV state and health, thin pool and snapshot usage. Needs sudo/become or root. Only runs where LVM volumes are active.",
            TaskKind::Services => "Failed systemd units (services, timers, mounts, …) and services that must be running (required services). Failed units can be ignored by name pattern. No sudo needed.",
            TaskKind::DiskHealth => "Health of the physical disks: SMART / NVMe status, reallocated and pending sectors, wear, temperature (smartctl from smartmontools, needs sudo/become or root); Linux software RAID (/proc/mdstat) and ZFS pools. Virtual disks without SMART are listed as such.",
            TaskKind::MacTable => "Which MAC address the device has learned on which port and VLAN and its ARP table (IP ↔ MAC). Over SNMP (Q-BRIDGE-MIB, else BRIDGE-MIB; net-snmp tools on the Symoi host) when SNMP is configured and answers, else over the switch CLI via SSH (read-only \"show mac address-table\" and \"show ip arp\"; Lenovo CNOS). Every sighting is kept with first / last seen for the MAC trace (Network → MAC trace).",
            TaskKind::NetInfo => "Switch model, firmware, uptime, power supplies, fans, temperatures and port states over the switch CLI via SSH, with read-only \"show\" commands only (no Python needed on the switch). Supported: Lenovo CNOS (NE0152T, NE2572, NE1032, …). Needs SSH access (a user) on the switch.",
            TaskKind::NetTopology => "LLDP neighbors of the switch (device, port, capabilities on both ends) over the switch CLI via SSH with read-only \"show\" commands. The neighbors of all devices together form the network topology (Network → Topology, planned). Supported: Lenovo CNOS. Needs SSH access (a user) on the switch.",
            TaskKind::Snmp => "System information (description, uptime, contact, location; vendor, model and OS version where recognized) and all interfaces (name, alias, admin / operational state, speed, MAC, traffic and error counters) over SNMP v1, v2c or v3 with the device's SNMP settings (community: the device's own or the global default). Runs from the Symoi host (net-snmp tools); needs SNMP configured on the device.",
            TaskKind::Vulnerabilities => "Known vulnerabilities (CVEs) of the installed packages with severity and fixed version. Debian / Ubuntu / Proxmox: OSV.dev (opt-in – sends package names and versions to api.osv.dev); Fedora / RHEL family: dnf security advisories; FreeBSD / pfSense / OPNsense: pkg audit. Which ones raise an issue is set by the vulnerability filter (Settings).",
            TaskKind::Proxmox => "Proxmox VE cluster: quorum, nodes, VMs and containers, storages and the last backup jobs (pvesh). Needs sudo/become or root. Only runs on Proxmox VE hosts.",
            TaskKind::Pbs => "Proxmox Backup Server: datastores (usage, estimated full date, maintenance), garbage collection, verify / sync / prune jobs, backup groups (age of the newest snapshot, verification) and failed backup tasks of the last 24 hours (proxmox-backup-debug api). Needs sudo/become or root. Only runs on Proxmox Backup Servers.",
            TaskKind::BackupCoverage => "Checks that every guest of the Proxmox VE cluster that is in a backup job has a recent backup on the Proxmox Backup Server, and reports guests that are in no backup job. Compares the latest Proxmox VE and Proxmox Backup Server data (both servers must be monitored) – no connection to the servers. The PBS is matched by its certificate fingerprint, address or host name.",
            TaskKind::Pfsense => "pfSense firewall: version, packet filter state and state table usage, rules, CARP, gateways (pfSsh.php) and services. Needs sudo/become or root. Only runs on pfSense.",
            TaskKind::Opnsense => "OPNsense firewall: version, packet filter state and state table usage, rules, CARP and gateways. Needs sudo/become or root. Only runs on OPNsense.",
            TaskKind::Webserver => "Apache httpd and nginx: version, running/enabled, configuration test, listening ports, virtual hosts, TLS certificate expiry, the access and error logs (stored and analyzed like the log files) and usage statistics of the access logs (requests, status codes, traffic, clients, top paths). Config test, certificates and logs usually need sudo/become. Only runs where Apache or nginx is installed.",
            TaskKind::Cleanup => "Clear the package manager cache (apt/dnf/yum/zypper), vacuum the systemd journal and delete old files in /tmp and /var/tmp. Changes the server! Needs sudo/become or root.",
            TaskKind::Logs => "Transfer log files and the systemd journal, store and analyze them for errors and warnings.",
            TaskKind::Autoremove => "Remove packages that are no longer needed (apt/dnf autoremove, zypper unneeded packages). Changes the server! Needs sudo/become or root.",
            TaskKind::ReleaseUpgrade => "Upgrade to the next distribution release (Fedora N → N+1, Debian e.g. bookworm → trixie, Ubuntu via do-release-upgrade). Checks first and changes nothing if a check fails – e.g. a third-party repository that does not exist for the new release. Check only by default; switch it off in the run dialog to upgrade. Changes the server and reboots it! Needs sudo/become or root. Not for Proxmox VE / Backup Server.",
            TaskKind::Reboot => "Reboot the server and wait until it is back. Changes the server! Needs sudo/become or root. Optionally only if a reboot is required (e.g. after a kernel update).",
            TaskKind::LogAnalysis => "Let the configured LLM (Settings) analyze the log files collected in a period for suspicious or erroneous behavior. Uses already collected logs – no connection to the server; log lines are sent to the LLM provider.",
            TaskKind::Custom => "Your own Ansible playbook. It must write a JSON object to {{ output_file }} on the controller (copy with delegate_to: localhost); optional keys \"status\" (ok / warning / critical) and \"message\" set the server status.",
            TaskKind::Upgrade => "Install all outstanding package updates (apt/dnf/yum/zypper). Changes the server! Needs sudo/become or root. Optionally removes unneeded packages and reboots if required.",
        }
    }

    /// Default interval for seeded tasks (`None` = global default).
    /// Whether the seeded default task runs periodically: monitoring only
    /// (maintenance changes servers, analysis needs a configured LLM).
    pub fn seed_periodic(&self) -> bool {
        self.group() == TaskGroup::Monitoring
    }

    pub fn seed_interval(&self) -> Option<i32> {
        match self {
            TaskKind::OsInfo
            | TaskKind::Packages
            | TaskKind::Updates
            | TaskKind::Logs
            | TaskKind::Pbs
            | TaskKind::BackupCoverage
            | TaskKind::DiskHealth => {
                Some(3600)
            }
            TaskKind::Vulnerabilities => Some(86_400),
            TaskKind::Snmp => Some(300),
            TaskKind::MacTable => Some(900),
            TaskKind::NetTopology => Some(900),
            _ => None,
        }
    }

    pub fn params(&self) -> Vec<ParamSpec> {
        match self {
            TaskKind::Libvirt => vec![ParamSpec::new(
                "libvirt_uri", "Connection URI", ParamType::String, json!("qemu:///system"),
                "libvirt connection, e.g. qemu:///system, qemu:///session, xen:///system (test:///default = mock driver).",
            )],
            TaskKind::DiskIo | TaskKind::NetIo => vec![ParamSpec::new(
                "sample_seconds", "Sample duration (seconds)", ParamType::Number, json!(5),
                "Time between the two samples the rates are calculated from (1–60).",
            )],
            TaskKind::Network => vec![
                ParamSpec::new("target_host", "Target host", ParamType::String, json!("1.1.1.1"),
                    "Host name or IP address the server must be able to reach."),
                ParamSpec::new("ping_count", "Ping count", ParamType::Number, json!(3), "Number of ICMP echo requests."),
                ParamSpec::new("check_port", "TCP port", ParamType::Number, json!(0),
                    "Optional TCP port to check on the target (0 = no port check)."),
            ],
            TaskKind::Updates => vec![ParamSpec::new(
                "refresh_cache", "Refresh package cache", ParamType::Boolean, json!(false),
                "Refresh package metadata before checking (apt needs sudo/become).",
            )],
            TaskKind::Logs => vec![
                ParamSpec::new("paths", "Log files", ParamType::StringList,
                    json!(["/var/log/syslog", "/var/log/messages", "/var/log/auth.log", "/var/log/secure"]),
                    "Absolute paths of log files to transfer (missing files are skipped)."),
                ParamSpec::new("max_bytes", "Max bytes per file", ParamType::Number, json!(524288),
                    "Only the last N bytes of each file are transferred."),
                ParamSpec::new("journal", "Include systemd journal", ParamType::Boolean, json!(true),
                    "Also collect journal entries with priority warning or higher."),
                ParamSpec::new("journal_lines", "Journal lines", ParamType::Number, json!(2000),
                    "Number of most recent journal entries to collect."),
            ],
            TaskKind::Cleanup => vec![
                ParamSpec::new("package_cache", "Clear package cache", ParamType::Boolean, json!(true),
                    "Remove downloaded package files (apt-get clean, dnf/yum clean all, zypper clean)."),
                ParamSpec::new("journal_days", "Keep journal (days)", ParamType::Number, json!(30),
                    "Vacuum systemd journal entries older than N days (0 = keep the journal)."),
                ParamSpec::new("tmp_days", "Temp file age (days)", ParamType::Number, json!(10),
                    "Delete files in /tmp and /var/tmp not modified or accessed for N days (0 = keep temp files)."),
                ParamSpec::new("dry_run", "Dry run", ParamType::Boolean, json!(false),
                    "Only report what would be freed, change nothing."),
            ],
            TaskKind::Webserver => vec![
                ParamSpec::new("collect_logs", "Collect log files", ParamType::Boolean, json!(true),
                    "Transfer the access and error logs (shown and analyzed in the Logs tab)."),
                ParamSpec::new("log_max_bytes", "Max bytes per log file", ParamType::Number, json!(524288),
                    "Only the last N bytes of each log file are transferred."),
                ParamSpec::new("stats_lines", "Lines for usage statistics", ParamType::Number, json!(10000),
                    "Usage statistics are computed from the newest N lines of each access log (1–1000000)."),
            ],
            TaskKind::Autoremove => vec![ParamSpec::new(
                "purge", "Also remove configuration files", ParamType::Boolean, json!(false),
                "apt only: purge the configuration files of the removed packages.",
            )],
            TaskKind::Reboot => vec![
                ParamSpec::new("only_if_required", "Only if required", ParamType::Boolean, json!(false),
                    "Reboot only when the system reports that a reboot is required (e.g. after a kernel update)."),
                ParamSpec::new("reboot_timeout_seconds", "Wait for the server (seconds)", ParamType::Number, json!(900),
                    "How long to wait for the server to come back (60–1800)."),
            ],
            TaskKind::ReleaseUpgrade => vec![
                ParamSpec::new("check_only", "Check only", ParamType::Boolean, json!(true),
                    "Only run the checks and report – change nothing. Switched off, the upgrade starts after the checks if none of them reports an error. Can be switched per run in the run dialog."),
                ParamSpec::new("target_release", "Target release", ParamType::String, json!(""),
                    "Empty = the next release. Fedora: a version up to two releases ahead (e.g. 45); Debian: only the next release (e.g. trixie); Ubuntu: always the next release offered."),
                ParamSpec::new("allow_unreleased", "Allow unreleased target", ParamType::Boolean, json!(false),
                    "Also upgrade to a release that is not released yet (Fedora beta / branched, Debian testing)."),
                ParamSpec::new("min_free_gb", "Minimum free space (GB)", ParamType::Number, json!(5),
                    "Free space needed on / and /var (1–100)."),
            ],
            TaskKind::Pbs => vec![
                ParamSpec::new("stale_backup_hours", "Backup older than (hours)", ParamType::Number, json!(36),
                    "Warn when the newest snapshot of a backup group is older than N hours (1–8760)."),
                ParamSpec::new("ignore_groups", "Ignore groups", ParamType::StringList, json!([]),
                    "Backup groups not checked for age, e.g. vm/105 or ct/200 (retired guests); store/vm/105 for one datastore."),
                ParamSpec::new("full_warn_days", "Warn before full (days)", ParamType::Number, json!(30),
                    "Warn when PBS estimates a datastore to be full within N days (0 = off)."),
                ParamSpec::new("gc_max_age_days", "Garbage collection max age (days)", ParamType::Number, json!(7),
                    "Warn when the last garbage collection of a datastore is older than N days (0 = off)."),
                ParamSpec::new("check_verify", "Require verification", ParamType::Boolean, json!(true),
                    "Warn about datastores with snapshots but neither a verify job nor verify-new."),
            ],
            TaskKind::Services => vec![
                ParamSpec::new("required_services", "Required services", ParamType::StringList, json!([]),
                    "Units that must be running, e.g. sshd, nginx, postgresql (\".service\" may be omitted). Not running or not installed → critical."),
                ParamSpec::new("ignore_units", "Ignore failed units", ParamType::StringList, json!([]),
                    "Failed units that are not reported, shell patterns allowed (e.g. dnf-makecache.*)."),
            ],
            TaskKind::Vulnerabilities => vec![
                ParamSpec::new("osv", "Query OSV.dev", ParamType::Boolean, json!(false),
                    "Debian / Ubuntu / Proxmox: look the installed source packages up at api.osv.dev. This sends the package names and versions (no host names) from the Symoi host to the public OSV service. Not needed for Fedora / RHEL (dnf) and FreeBSD (pkg audit)."),
                ParamSpec::new("min_severity", "Minimum severity", ParamType::String, json!(""),
                    "Overrides the global vulnerability filter for this task: critical, high, medium, low or all. Empty = the global setting."),
                ParamSpec::new("only_fixable", "Only with a fix", ParamType::String, json!(""),
                    "Overrides the global filter: yes = only vulnerabilities with an available fixed version, no = all. Empty = the global setting."),
            ],
            TaskKind::Snmp => vec![
                ParamSpec::new("watch_ports", "Ports that must be up", ParamType::StringList, json!([]),
                    "Interfaces whose operational state must be up, by name, description or alias (case-insensitive), e.g. uplinks: Eth1/49, ens18. Down → warning."),
                ParamSpec::new("snmp_timeout", "Timeout (s)", ParamType::Number, json!(5),
                    "Seconds to wait for an SNMP response (1–30)."),
                ParamSpec::new("snmp_retries", "Retries", ParamType::Number, json!(1),
                    "Retries after a timeout (0–5)."),
            ],
            TaskKind::MacTable => vec![
                ParamSpec::new("mac_source", "Source", ParamType::String, json!("auto"),
                    "auto: SNMP when configured and answering, else the CLI over SSH · snmp: SNMP only · cli: CLI over SSH only."),
                ParamSpec::new("snmp_timeout", "Timeout (s)", ParamType::Number, json!(5),
                    "Seconds to wait for an SNMP response (1–30)."),
                ParamSpec::new("snmp_retries", "Retries", ParamType::Number, json!(1),
                    "Retries after a timeout (0–5)."),
            ],
            TaskKind::DiskHealth => vec![
                ParamSpec::new("temp_warn_c", "Temperature warning (°C)", ParamType::Number, json!(55),
                    "Disk temperature from which a warning is raised (20–100)."),
                ParamSpec::new("temp_crit_c", "Temperature critical (°C)", ParamType::Number, json!(65),
                    "Disk temperature from which the disk is critical (20–100)."),
            ],
            TaskKind::BackupCoverage => vec![
                ParamSpec::new("max_age_hours", "Backup older than (hours)", ParamType::Number, json!(36),
                    "A guest's newest backup on the PBS older than N hours counts as stale (1–8760)."),
                ParamSpec::new("report_not_in_job", "Report guests without backup job", ParamType::Boolean, json!(true),
                    "Warn about guests (not templates) that are in no backup job."),
                ParamSpec::new("ignore_vmids", "Ignore guests", ParamType::StringList, json!([]),
                    "VMIDs that are not checked at all, e.g. test machines."),
            ],
            TaskKind::LogAnalysis => vec![
                ParamSpec::new("period_hours", "Period (hours)", ParamType::Number, json!(24),
                    "Analyze the log files collected in the last N hours (1–720)."),
                ParamSpec::new("only_flagged", "Only flagged lines", ParamType::Boolean, json!(true),
                    "Send only lines the built-in analyzer flagged as error/warning (smaller, cheaper). Off = all lines (within the size limit from Settings)."),
                ParamSpec::new("log_paths", "Log files", ParamType::StringList, json!([]),
                    "Restrict to these collected log paths (e.g. /var/log/syslog, journalctl); empty = all."),
            ],
            TaskKind::Upgrade => vec![
                ParamSpec::new("refresh_cache", "Refresh package cache", ParamType::Boolean, json!(true),
                    "Refresh package metadata before upgrading."),
                ParamSpec::new("autoremove", "Remove unneeded packages", ParamType::Boolean, json!(false),
                    "Also remove packages that are no longer needed (autoremove)."),
                ParamSpec::new("reboot_if_required", "Reboot if required", ParamType::Boolean, json!(false),
                    "Reboot the server when the update requires it (e.g. new kernel)."),
            ],
            _ => vec![],
        }
    }

    /// Validate user supplied parameters against the spec, fill defaults and
    /// drop nothing silently: unknown keys are rejected so that no arbitrary
    /// ansible variables can be injected through extra-vars.
    pub fn sanitize_params(&self, input: &Value) -> Result<Value, String> {
        let empty = Map::new();
        let obj = match input {
            Value::Null => &empty,
            Value::Object(m) => m,
            _ => return Err("parameters must be an object".into()),
        };
        let specs = self.params();
        if let Some(unknown) = obj.keys().find(|k| !specs.iter().any(|s| &s.key == *k)) {
            return Err(format!("unknown parameter '{unknown}' for task kind {}", self.as_str()));
        }
        let mut out = Map::new();
        for spec in specs {
            let v = obj.get(&spec.key).filter(|v| !v.is_null()).cloned().unwrap_or(spec.default.clone());
            let v = spec.ty.coerce(&spec.key, v)?;
            validate_value(&spec.key, &v)?;
            out.insert(spec.key.clone(), v);
        }
        Ok(Value::Object(out))
    }

    /// Validate and normalize the JSON written by a playbook.
    pub fn normalize_output(&self, v: Value) -> Result<Value, String> {
        fn norm<T: serde::de::DeserializeOwned + Serialize>(v: Value) -> Result<Value, String> {
            let t: T = serde_json::from_value(v).map_err(|e| format!("unexpected playbook output: {e}"))?;
            serde_json::to_value(t).map_err(|e| e.to_string())
        }
        match self {
            TaskKind::Cpu => norm::<CpuData>(v),
            TaskKind::Memory => norm::<MemoryData>(v),
            TaskKind::IoPressure => norm::<IoPressureData>(v),
            TaskKind::Disk => norm::<DiskData>(v),
            TaskKind::Network => norm::<NetworkData>(v),
            TaskKind::DiskIo => norm::<DiskIoData>(v),
            TaskKind::NetIo => norm::<NetIoData>(v),
            TaskKind::OsInfo => norm::<OsInfoData>(v),
            TaskKind::Packages => norm::<PackagesData>(v),
            TaskKind::Updates => norm::<UpdatesData>(v),
            TaskKind::Logs => norm::<LogsPlaybookOutput>(v),
            TaskKind::Containers => norm::<ContainersData>(v),
            TaskKind::Libvirt => norm::<LibvirtData>(v),
            TaskKind::Lxc => norm::<LxcData>(v),
            TaskKind::Lvm => norm::<LvmData>(v),
            TaskKind::Services => norm::<ServicesData>(v),
            TaskKind::DiskHealth => norm::<DiskHealthData>(v),
            TaskKind::Vulnerabilities => crate::vulns::normalize(v),
            TaskKind::Snmp => normalize_snmp(v),
            TaskKind::MacTable => normalize_mac_table(v),
            TaskKind::NetInfo => norm::<NetInfoData>(v),
            TaskKind::NetTopology => normalize_net_topology(v),
            TaskKind::Proxmox => norm::<ProxmoxData>(v),
            TaskKind::Pfsense | TaskKind::Opnsense => norm::<FirewallData>(v),
            TaskKind::Webserver => norm::<WebserverData>(v),
            TaskKind::Pbs => norm::<PbsData>(v),
            TaskKind::BackupCoverage => norm::<BackupCoverageData>(v),
            TaskKind::Cleanup => norm::<CleanupData>(v),
            TaskKind::Upgrade => norm::<UpgradeData>(v),
            TaskKind::Autoremove => norm::<AutoremoveData>(v),
            TaskKind::Reboot => norm::<RebootData>(v),
            TaskKind::ReleaseUpgrade => norm::<ReleaseUpgradeData>(v),
            TaskKind::LogAnalysis => norm::<LogAnalysisData>(v),
            TaskKind::Custom => norm::<CustomData>(v),
        }
    }
}

fn validate_value(key: &str, v: &Value) -> Result<(), String> {
    match key {
        "target_release" => {
            // a version (45) or a codename (trixie); passed to the server
            let s = v.as_str().unwrap_or_default();
            if s.len() > 32 || !s.chars().all(|c| c.is_ascii_alphanumeric() || c == '.') {
                return Err("target_release must be a version (e.g. 45) or a codename (e.g. trixie)".into());
            }
        }
        "min_free_gb" => {
            if !(1.0..=100.0).contains(&v.as_f64().unwrap_or(0.0)) {
                return Err("min_free_gb must be between 1 and 100".into());
            }
        }
        "target_host" => {
            let s = v.as_str().unwrap_or_default();
            let ok = !s.is_empty()
                && !s.starts_with('-')
                && s.len() <= 253
                && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '_'));
            if !ok {
                return Err("target_host must be a valid host name or IP address".into());
            }
        }
        "check_port" => {
            if !(0..=65535).contains(&v.as_i64().unwrap_or(-1)) {
                return Err("check_port must be between 0 and 65535".into());
            }
        }
        "ping_count" => {
            if !(1..=100).contains(&v.as_i64().unwrap_or(0)) {
                return Err("ping_count must be between 1 and 100".into());
            }
        }
        "stats_lines" => {
            if !(1..=1_000_000).contains(&v.as_i64().unwrap_or(0)) {
                return Err("stats_lines must be between 1 and 1000000".into());
            }
        }
        "max_bytes" | "log_max_bytes" => {
            if !(1024..=50 * 1024 * 1024).contains(&v.as_i64().unwrap_or(0)) {
                return Err(format!("{key} must be between 1024 and 52428800"));
            }
        }
        "libvirt_uri" => {
            let s = v.as_str().unwrap_or_default();
            let ok = s.contains("://")
                && !s.starts_with('-')
                && s.len() <= 200
                && s.chars().all(|c| c.is_ascii_alphanumeric() || "+:/._-?=&@".contains(c));
            if !ok {
                return Err("libvirt_uri must be a libvirt connection URI like qemu:///system".into());
            }
        }
        "journal_days" | "tmp_days" => {
            if !(0..=3650).contains(&v.as_i64().unwrap_or(-1)) {
                return Err(format!("{key} must be between 0 and 3650"));
            }
        }
        "required_services" | "ignore_units" => {
            // systemd unit names (and shell patterns): passed as argv / matched in Jinja
            for u in v.as_array().into_iter().flatten() {
                let u = u.as_str().unwrap_or_default();
                let ok = !u.is_empty()
                    && u.len() <= 255
                    && !u.starts_with('-')
                    && u.chars().all(|c| c.is_ascii_alphanumeric() || ":_.@-\\*?[]".contains(c));
                if !ok {
                    return Err(format!("{key}: '{u}' is not a systemd unit name"));
                }
            }
        }
        "min_severity" => {
            let s = v.as_str().unwrap_or_default();
            if !s.is_empty() && crate::vulns::MinSeverity::parse(s).is_none() {
                return Err("min_severity must be critical, high, medium, low, all or empty".into());
            }
        }
        "only_fixable" => {
            if !matches!(v.as_str().unwrap_or_default(), "" | "yes" | "no") {
                return Err("only_fixable must be yes, no or empty".into());
            }
        }
        "mac_source" => {
            if !matches!(v.as_str().unwrap_or_default(), "auto" | "snmp" | "cli") {
                return Err("mac_source must be auto, snmp or cli".into());
            }
        }
        "snmp_timeout" => {
            if !(1.0..=30.0).contains(&v.as_f64().unwrap_or(0.0)) {
                return Err("snmp_timeout must be between 1 and 30".into());
            }
        }
        "snmp_retries" => {
            if !(0.0..=5.0).contains(&v.as_f64().unwrap_or(-1.0)) {
                return Err("snmp_retries must be between 0 and 5".into());
            }
        }
        "watch_ports" => {
            let ok = v.as_array().is_some_and(|a| a.len() <= 200 && a.iter().all(|p| p.as_str().is_some_and(|s| !s.is_empty() && s.len() <= 128 && !s.chars().any(char::is_control))));
            if !ok {
                return Err("watch_ports: up to 200 interface names (1–128 characters)".into());
            }
        }
        "temp_warn_c" | "temp_crit_c" => {
            if !(20.0..=100.0).contains(&v.as_f64().unwrap_or(0.0)) {
                return Err(format!("{key} must be between 20 and 100"));
            }
        }
        "sample_seconds" => {
            if !(1..=60).contains(&v.as_i64().unwrap_or(0)) {
                return Err("sample_seconds must be between 1 and 60".into());
            }
        }
        "reboot_timeout_seconds" => {
            if !(60..=1800).contains(&v.as_i64().unwrap_or(0)) {
                return Err("reboot_timeout_seconds must be between 60 and 1800".into());
            }
        }
        "stale_backup_hours" | "max_age_hours" => {
            if !(1..=8760).contains(&v.as_i64().unwrap_or(0)) {
                return Err(format!("{key} must be between 1 and 8760"));
            }
        }
        "full_warn_days" | "gc_max_age_days" => {
            if !(0..=3650).contains(&v.as_i64().unwrap_or(-1)) {
                return Err(format!("{key} must be between 0 and 3650"));
            }
        }
        "ignore_groups" => {
            for g in v.as_array().into_iter().flatten() {
                let s = g.as_str().unwrap_or_default();
                let ok = !s.is_empty() && s.len() <= 200 && s.contains('/')
                    && s.chars().all(|c| c.is_ascii_alphanumeric() || "/._-:".contains(c));
                if !ok {
                    return Err(format!("backup group '{s}' must look like vm/105, ct/200 or store/vm/105"));
                }
            }
        }
        "ignore_vmids" => {
            for g in v.as_array().into_iter().flatten() {
                let s = g.as_str().unwrap_or_default();
                if s.is_empty() || s.len() > 10 || !s.chars().all(|c| c.is_ascii_digit()) {
                    return Err(format!("'{s}' is not a VMID"));
                }
            }
        }
        "period_hours" => {
            if !(1..=720).contains(&v.as_i64().unwrap_or(0)) {
                return Err("period_hours must be between 1 and 720".into());
            }
        }
        "log_paths" => {
            for p in v.as_array().into_iter().flatten() {
                let s = p.as_str().unwrap_or_default();
                if !(s.starts_with('/') || s == "journalctl") || s.contains('\0') || s.contains('\n') {
                    return Err(format!("log path '{s}' must be an absolute path or 'journalctl'"));
                }
            }
        }
        "journal_lines" => {
            if !(1..=100_000).contains(&v.as_i64().unwrap_or(0)) {
                return Err("journal_lines must be between 1 and 100000".into());
            }
        }
        "paths" => {
            for p in v.as_array().into_iter().flatten() {
                let s = p.as_str().unwrap_or_default();
                if !s.starts_with('/') || s.contains('\0') || s.contains('\n') {
                    return Err(format!("log path '{s}' must be an absolute path"));
                }
            }
        }
        _ => {}
    }
    Ok(())
}

impl fmt::Display for TaskKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for TaskKind {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        TaskKind::ALL
            .iter()
            .copied()
            .find(|k| k.as_str() == s)
            .ok_or_else(|| format!("unknown task kind '{s}'"))
    }
}

/// Capability requirement of a task kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Requirement {
    /// runs everywhere (Linux and BSD)
    None,
    /// needs Linux interfaces (/proc, Linux package managers)
    Linux,
    /// needs one of these capabilities
    Any(&'static [&'static str]),
}

impl Serialize for Requirement {
    /// `[]` = none, `["linux"]`, or the alternative capabilities
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Requirement::None => Vec::<&str>::new().serialize(s),
            Requirement::Linux => vec!["linux"].serialize(s),
            Requirement::Any(c) => c.serialize(s),
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ParamType {
    String,
    Number,
    Boolean,
    StringList,
}

impl ParamType {
    fn coerce(&self, key: &str, v: Value) -> Result<Value, String> {
        match (self, v) {
            (ParamType::String, Value::String(s)) => Ok(Value::String(s.trim().to_string())),
            (ParamType::Number, Value::Number(n)) => Ok(Value::Number(n)),
            (ParamType::Number, Value::String(s)) => s
                .trim()
                .parse::<i64>()
                .map(|n| json!(n))
                .map_err(|_| format!("parameter '{key}' must be a number")),
            (ParamType::Boolean, Value::Bool(b)) => Ok(Value::Bool(b)),
            (ParamType::StringList, Value::Array(a)) => {
                let mut out = Vec::new();
                for item in a {
                    match item {
                        Value::String(s) if !s.trim().is_empty() => out.push(json!(s.trim())),
                        Value::String(_) => {}
                        _ => return Err(format!("parameter '{key}' must be a list of strings")),
                    }
                }
                Ok(Value::Array(out))
            }
            (ParamType::StringList, Value::String(s)) => Ok(json!(s
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .collect::<Vec<_>>())),
            (t, _) => Err(format!("parameter '{key}' has the wrong type (expected {t:?})")),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ParamSpec {
    pub key: String,
    pub label: String,
    #[serde(rename = "type")]
    pub ty: ParamType,
    pub default: Value,
    pub help: String,
}

impl ParamSpec {
    fn new(key: &str, label: &str, ty: ParamType, default: Value, help: &str) -> Self {
        Self { key: key.into(), label: label.into(), ty, default, help: help.into() }
    }
}

#[derive(Debug, Serialize)]
pub struct TaskKindInfo {
    pub kind: TaskKind,
    pub label: &'static str,
    pub group: TaskGroup,
    pub category: &'static str,
    /// Changes the server – needs an explicit selection and confirmation.
    pub changes_server: bool,
    pub description: &'static str,
    /// `None` for kinds that run inside the backend (log analysis).
    pub playbook: Option<String>,
    pub params: Vec<ParamSpec>,
    /// Capabilities of which the server needs at least one (empty = any server).
    pub requires: Requirement,
}

pub fn kind_infos() -> Vec<TaskKindInfo> {
    TaskKind::ALL
        .iter()
        .map(|k| TaskKindInfo {
            kind: *k,
            label: k.label(),
            group: k.group(),
            category: k.category(),
            changes_server: k.is_action(),
            description: k.description(),
            playbook: k.playbook_file(),
            params: k.params(),
            requires: k.requires(),
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Typed playbook outputs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CpuData {
    pub load1: f64,
    pub load5: f64,
    pub load15: f64,
    pub cpu_count: u32,
    pub running_procs: u32,
    pub total_procs: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MemoryData {
    pub mem_total_kb: u64,
    pub mem_available_kb: u64,
    pub mem_used_percent: f64,
    pub swap_total_kb: u64,
    pub swap_free_kb: u64,
    pub swap_used_percent: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PressureLine {
    pub avg10: f64,
    pub avg60: f64,
    pub avg300: f64,
    pub total: u64,
}

/// Utilization of one whole disk, collected from /proc/diskstats when the
/// server has no PSI (1 s sample, busiest disk first).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DiskUtil {
    pub name: String,
    pub util_pct: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct IoPressureData {
    pub available: bool,
    /// Interface detected on the server: "psi", "iowait", "diskstats" or
    /// "none" (empty for data collected before 0.0.16).
    #[serde(default)]
    pub method: String,
    pub some: Option<PressureLine>,
    pub full: Option<PressureLine>,
    /// Share of CPU time spent waiting for IO in %, sampled from /proc/stat
    /// over one second. `None` unless the method is "iowait".
    #[serde(default)]
    pub iowait_pct: Option<f64>,
    /// Utilization in % of every whole disk, sampled from /proc/diskstats
    /// over one second (collected as detail whenever PSI is unavailable).
    #[serde(default)]
    pub devices: Vec<DiskUtil>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Filesystem {
    pub device: String,
    pub fstype: String,
    pub size_kb: u64,
    pub used_kb: u64,
    pub available_kb: u64,
    pub used_percent: f64,
    pub mount: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DiskData {
    pub filesystems: Vec<Filesystem>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DiskIoDevice {
    pub name: String,
    pub read_bytes_per_sec: f64,
    pub write_bytes_per_sec: f64,
    pub read_iops: f64,
    pub write_iops: f64,
    /// share of the sample time the disk was busy
    pub utilization_percent: f64,
    /// average time per completed IO (None without IOs)
    pub await_ms: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DiskIoData {
    pub interval_seconds: f64,
    pub devices: Vec<DiskIoDevice>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NetIoInterface {
    pub name: String,
    pub operstate: String,
    /// link speed; None if the driver does not report it (e.g. virtio)
    pub speed_mbps: Option<u64>,
    pub rx_bytes_per_sec: f64,
    pub tx_bytes_per_sec: f64,
    pub rx_packets_per_sec: f64,
    pub tx_packets_per_sec: f64,
    /// errors / drops during the sample
    pub rx_errors: u64,
    pub tx_errors: u64,
    pub rx_dropped: u64,
    pub tx_dropped: u64,
    /// max(rx, tx) relative to the link speed; None without link speed
    pub utilization_percent: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NetIoData {
    pub interval_seconds: f64,
    pub interfaces: Vec<NetIoInterface>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NetworkData {
    pub target: String,
    pub transmitted: u32,
    pub received: u32,
    pub packet_loss_percent: f64,
    pub rtt_avg_ms: Option<f64>,
    pub reachable: bool,
    pub port: Option<u16>,
    pub port_open: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct OsInfoData {
    pub distribution: String,
    pub version: String,
    pub major_version: String,
    pub release: String,
    pub os_family: String,
    pub kernel: String,
    pub architecture: String,
    pub hostname: String,
    pub uptime_seconds: u64,
    pub pkg_mgr: String,
    /// Changes with every boot (empty for data collected before 0.0.9).
    #[serde(default)]
    pub boot_id: String,
    /// linux, bsd, freebsd, proxmox, pfsense, opnsense, apache, nginx, docker,
    /// podman, libvirt (empty for data collected before 0.0.18).
    #[serde(default)]
    pub capabilities: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Package {
    pub name: String,
    #[serde(default, deserialize_with = "null_as_empty")]
    pub version: String,
    #[serde(default, deserialize_with = "null_as_empty")]
    pub arch: String,
}

fn yes() -> bool {
    true
}

fn null_as_empty<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    Ok(Option::<String>::deserialize(d)?.unwrap_or_default())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PackagesData {
    pub count: usize,
    pub packages: Vec<Package>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UpdateEntry {
    pub name: String,
    pub version: String,
    pub repo: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UpdatesData {
    pub pkg_mgr: String,
    pub upgradable: Vec<UpdateEntry>,
    pub removable: Vec<String>,
}

/// Output of upgrade.yml.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UpgradeData {
    pub pkg_mgr: String,
    pub upgraded: Vec<UpdateEntry>,
    pub removed: Vec<String>,
    /// Updates still outstanding afterwards.
    pub remaining: usize,
    /// A reboot is required and was not performed.
    pub reboot_required: bool,
    pub rebooted: bool,
    pub boot_id: String,
}

/// Output of autoremove.yml.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AutoremoveData {
    pub pkg_mgr: String,
    pub removed: Vec<String>,
    /// Packages still reported as unneeded afterwards.
    pub remaining: usize,
}

/// Output of release_upgrade.yml: the check report and the outcome.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ReleaseUpgradeData {
    pub distribution: String,
    pub from: ReleaseVersion,
    /// None when the target could not be determined
    pub to: Option<ReleaseTarget>,
    pub check_only: bool,
    /// No check reported an error.
    pub ready: bool,
    /// Last phase reached: checks, prepare, switch sources, upgrade, download,
    /// offline upgrade, reboot, verify, done.
    pub phase: String,
    /// Why the upgrade failed (not set for failed checks: see `checks`).
    pub error: Option<String>,
    pub checks: Vec<ReleaseCheck>,
    pub repos: Vec<ReleaseRepo>,
    /// Upgraded and verified.
    pub upgraded: bool,
    pub rebooted: bool,
    pub boot_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ReleaseVersion {
    pub version: String,
    pub codename: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ReleaseTarget {
    pub version: String,
    pub codename: String,
    /// "Debian 13 (trixie)"
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ReleaseCheck {
    pub name: String,
    /// ok | warning | error – an error blocks the upgrade
    pub status: String,
    pub message: String,
}

/// A repository and whether it exists for the target release.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ReleaseRepo {
    /// host (apt) or repository id (dnf)
    pub name: String,
    /// sources file (apt)
    pub file: String,
    pub uri: String,
    pub suite: String,
    pub new_suite: String,
    pub official: bool,
    /// depends on the release (suite contains the codename / dnf third-party repository)
    pub affected: bool,
    pub available: bool,
    pub error: Option<String>,
}

impl TaskKind {
    /// Parameters a single run may override (the run dialog's switches);
    /// all others come from the task.
    pub fn run_overridable(&self) -> &'static [&'static str] {
        match self {
            TaskKind::ReleaseUpgrade => &["check_only"],
            _ => &[],
        }
    }

    /// The playbook's result is also stored when the run fails (the check
    /// report of a stopped release upgrade).
    pub fn keeps_result_on_failure(&self) -> bool {
        matches!(self, TaskKind::ReleaseUpgrade)
    }
}

/// Output of reboot.yml.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RebootData {
    pub rebooted: bool,
    /// The system reported that a reboot is required (before rebooting).
    pub reboot_required: bool,
    pub boot_id_before: String,
    pub boot_id_after: String,
    /// Seconds until the server was reachable again.
    pub elapsed_seconds: Option<u64>,
}

/// Result of the log analysis (produced by the backend, not a playbook).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LogAnalysisData {
    pub period_hours: u32,
    pub from: String,
    pub to: String,
    pub provider: String,
    pub model: String,
    /// Log files (paths) included in the analysis.
    pub files: Vec<String>,
    pub input_lines: usize,
    pub input_chars: usize,
    /// The input was cut to the configured size limit (newest lines kept).
    pub truncated: bool,
    /// ok | warning | critical
    pub severity: String,
    pub summary: String,
    pub findings: Vec<LogAnalysisFinding>,
    pub input_tokens: Option<u64>,
    pub output_tokens: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LogAnalysisFinding {
    /// info | warning | critical
    pub severity: String,
    pub title: String,
    pub description: String,
    pub evidence: Vec<String>,
    pub recommendation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Container {
    pub id: String,
    pub name: String,
    pub image: String,
    /// running | exited | created | paused | restarting | dead | …
    pub state: String,
    pub status: String,
    /// healthy | unhealthy | starting (None without health check)
    pub health: Option<String>,
    pub exit_code: Option<i64>,
    pub created: Option<String>,
    pub cpu_percent: Option<f64>,
    pub mem_usage_bytes: Option<u64>,
    pub mem_limit_bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ContainerEngine {
    /// docker | podman
    pub engine: String,
    /// the CLI is installed
    pub available: bool,
    pub version: Option<String>,
    /// e.g. daemon not running or permission denied
    pub error: Option<String>,
    pub containers: Vec<Container>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ContainersData {
    pub engines: Vec<ContainerEngine>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VmDomain {
    pub name: String,
    /// running | shut off | paused | crashed | …
    pub state: String,
    pub vcpus: Option<u32>,
    pub max_memory_kb: Option<u64>,
    pub used_memory_kb: Option<u64>,
    pub autostart: Option<bool>,
    pub persistent: Option<bool>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VmPool {
    pub name: String,
    pub state: String,
    pub autostart: Option<bool>,
    pub capacity_bytes: Option<u64>,
    pub allocation_bytes: Option<u64>,
    pub available_bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VmNetwork {
    pub name: String,
    pub active: bool,
    pub autostart: bool,
    pub bridge: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LibvirtData {
    /// virsh is installed
    pub available: bool,
    pub uri: String,
    pub version: Option<String>,
    pub error: Option<String>,
    pub domains: Vec<VmDomain>,
    pub pools: Vec<VmPool>,
    pub networks: Vec<VmNetwork>,
}

// ---------------- LVM ----------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LvmVg {
    pub name: String,
    pub size_bytes: Option<u64>,
    pub free_bytes: Option<u64>,
    pub pv_count: u32,
    pub lv_count: u32,
    pub snap_count: u32,
    /// one or more physical volumes are missing
    pub partial: bool,
    pub exported: bool,
    pub attr: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LvmPv {
    pub name: String,
    /// "" = not in a volume group
    pub vg: String,
    pub size_bytes: Option<u64>,
    pub free_bytes: Option<u64>,
    pub missing: bool,
    pub attr: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LvmLv {
    pub vg: String,
    pub name: String,
    pub size_bytes: Option<u64>,
    /// linear, thin-pool, thin, snapshot, raid, mirrored, cache, …
    #[serde(rename = "type")]
    pub kind: String,
    pub segtype: String,
    pub active: bool,
    /// active, inactive, suspended, invalid snapshot, …
    pub state: String,
    /// partial, refresh needed, mismatches exist, … (None = ok)
    pub health: Option<String>,
    /// thin pool / thin volume data usage, snapshot COW usage
    pub data_percent: Option<f64>,
    pub metadata_percent: Option<f64>,
    pub pool: Option<String>,
    pub origin: Option<String>,
    pub attr: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LvmData {
    /// lvm2 tools are installed
    pub available: bool,
    pub version: Option<String>,
    pub error: Option<String>,
    pub vgs: Vec<LvmVg>,
    pub pvs: Vec<LvmPv>,
    pub lvs: Vec<LvmLv>,
}

// ---------------- systemd services ----------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FailedUnit {
    pub unit: String,
    pub load: String,
    pub active: String,
    pub sub: String,
    pub description: String,
    /// matches ignore_units: shown, not reported
    pub ignored: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct RequiredUnit {
    pub unit: String,
    /// loaded / not-found / masked / …
    pub load: String,
    /// active / inactive / failed / activating / …
    pub active: String,
    pub sub: String,
    pub enabled: Option<String>,
    pub result: Option<String>,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ServicesData {
    /// systemd found
    pub available: bool,
    pub error: Option<String>,
    /// systemctl is-system-running: running, degraded, starting, …
    pub system_state: Option<String>,
    pub failed: Vec<FailedUnit>,
    pub required: Vec<RequiredUnit>,
}

// ---------------- disk health ----------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SmartDisk {
    /// device name; for disks behind a RAID controller that share one device
    /// (`/dev/bus/0`) smartctl's info name, e.g. `/dev/bus/0 [megaraid_disk_00]`
    pub name: String,
    /// smartctl device type (`sat`, `nvme`, `megaraid,0`, …)
    #[serde(default)]
    pub device_type: Option<String>,
    /// ATA / NVMe / SCSI
    pub protocol: Option<String>,
    pub model: Option<String>,
    pub serial: Option<String>,
    pub capacity_bytes: Option<u64>,
    pub smart_available: bool,
    /// overall SMART self-assessment; None = unknown
    pub passed: Option<bool>,
    pub temperature_c: Option<f64>,
    pub power_on_hours: Option<u64>,
    /// ATA attributes 5, 197, 198, 199 (raw values)
    pub reallocated: Option<u64>,
    pub pending: Option<u64>,
    pub offline_uncorrectable: Option<u64>,
    pub crc_errors: Option<u64>,
    /// NVMe health log
    pub nvme_critical_warning: Option<u64>,
    pub percentage_used: Option<f64>,
    pub available_spare: Option<f64>,
    pub available_spare_threshold: Option<f64>,
    pub media_errors: Option<u64>,
    /// SCSI grown defect list
    pub grown_defects: Option<u64>,
    /// why there is no SMART data (virtual disk, permission denied, …)
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MdArray {
    pub name: String,
    pub state: String,
    pub level: Option<String>,
    pub devices: Vec<String>,
    pub failed_devices: Vec<String>,
    pub raid_disks: Option<u32>,
    pub active_disks: Option<u32>,
    /// e.g. "[UU_]" without brackets
    pub status: Option<String>,
    pub degraded: bool,
    /// recovery / resync / reshape / check / repair / resync pending
    pub sync_action: Option<String>,
    pub sync_progress: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ZPool {
    pub name: String,
    /// ONLINE / DEGRADED / FAULTED / OFFLINE / UNAVAIL / REMOVED
    pub health: String,
    pub size_bytes: u64,
    pub alloc_bytes: u64,
    pub free_bytes: u64,
    pub capacity_percent: f64,
    pub fragmentation_percent: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DiskHealthData {
    /// smartctl is installed
    pub smartctl: bool,
    pub error: Option<String>,
    pub temp_warn_c: f64,
    pub temp_crit_c: f64,
    pub disks: Vec<SmartDisk>,
    pub md: Vec<MdArray>,
    pub zpools: Vec<ZPool>,
}

// ---------------- vulnerabilities ----------------

/// One known vulnerability of an installed package (see `vulns.rs`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Vulnerability {
    /// CVE id, distribution advisory (DSA-…, UBUNTU-CVE-…) or VuXML id
    pub id: String,
    /// CVE ids
    #[serde(default)]
    pub aliases: Vec<String>,
    /// (source) package
    pub package: String,
    /// binary packages built from it (Debian)
    #[serde(default)]
    pub binaries: Vec<String>,
    #[serde(default)]
    pub installed: Option<String>,
    /// version that fixes it; None = no fix available (yet)
    #[serde(default)]
    pub fixed: Option<String>,
    #[serde(default)]
    pub summary: Option<String>,
    #[serde(default)]
    pub url: Option<String>,
    /// the distribution's own rating (Debian urgency, Ubuntu priority, Red Hat severity)
    #[serde(default)]
    pub rating: Option<String>,
    /// CVSS vectors from the advisory
    #[serde(default)]
    pub cvss: Vec<String>,
    /// CVSS v3 base score computed from the vector
    #[serde(default)]
    pub cvss_score: Option<f64>,
    /// normalized: critical | high | medium | low | unknown (set by the backend)
    #[serde(default)]
    pub severity: String,
}

/// Filter override of the task (None = the global setting).
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct VulnFilterOverride {
    #[serde(default)]
    pub min_severity: Option<String>,
    #[serde(default)]
    pub only_fixable: Option<bool>,
}

// ---------------- SNMP ----------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(default)]
pub struct SnmpSystem {
    pub descr: String,
    pub object_id: String,
    pub uptime_seconds: Option<u64>,
    pub contact: String,
    pub name: String,
    pub location: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(default)]
pub struct SnmpInterface {
    pub index: u32,
    /// ifName (falls back to ifDescr)
    pub name: String,
    pub descr: String,
    pub alias: String,
    pub if_type: Option<u32>,
    /// up / down / testing
    pub admin: String,
    /// up / down / testing / unknown / dormant / notPresent / lowerLayerDown
    pub oper: String,
    pub speed_mbps: Option<u64>,
    pub mtu: Option<u64>,
    pub mac: Option<String>,
    pub in_octets: Option<u64>,
    pub out_octets: Option<u64>,
    pub in_errors: Option<u64>,
    pub out_errors: Option<u64>,
    pub in_discards: Option<u64>,
    pub out_discards: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct SnmpData {
    /// the device answered
    pub available: bool,
    pub error: Option<String>,
    /// net-snmp error output (explained into `error` on normalization)
    #[serde(default, skip_serializing)]
    pub error_raw: Option<String>,
    /// SNMP version used: 1, 2c, 3
    pub version: Option<String>,
    #[serde(default)]
    pub system: SnmpSystem,
    #[serde(default)]
    pub vendor: Option<String>,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub os_version: Option<String>,
    /// recognized switch platform (fs_fsos, lenovo_cnos, lenovo_enos)
    #[serde(default)]
    pub platform: Option<String>,
    #[serde(default)]
    pub interfaces: Vec<SnmpInterface>,
    /// the task's watch_ports (echoed for the status)
    #[serde(default)]
    pub watch_ports: Vec<String>,
}

impl SnmpInterface {
    /// Matches a watch_ports entry (name, description or alias).
    pub fn matches(&self, port: &str) -> bool {
        [&self.name, &self.descr, &self.alias].iter().any(|n| !n.is_empty() && n.eq_ignore_ascii_case(port.trim()))
    }
}

fn normalize_snmp(v: Value) -> Result<Value, String> {
    let mut d: SnmpData = serde_json::from_value(v).map_err(|e| format!("unexpected playbook output: {e}"))?;
    if d.error.as_deref().is_none_or(str::is_empty) {
        d.error = d.error_raw.take().filter(|e| !e.trim().is_empty()).map(|e| crate::snmp::explain_error(&e));
    }
    if d.available {
        d.vendor = crate::snmp::vendor(&d.system.object_id).map(str::to_string);
        let (model, version, platform) = crate::snmp::describe(d.vendor.as_deref(), &d.system.descr);
        (d.model, d.os_version, d.platform) = (model, version, platform.map(str::to_string));
    }
    d.interfaces.sort_by_key(|i| i.index);
    serde_json::to_value(d).map_err(|e| e.to_string())
}

// ---------------- Switch hardware (CLI) ----------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PowerSupply {
    pub id: u32,
    pub name: String,
    pub manufacturer: Option<String>,
    pub model: Option<String>,
    pub serial: Option<String>,
    /// e.g. "Normal ON", "12V Output Fault"
    pub state: String,
    pub ok: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Fan {
    pub module: u32,
    pub id: u32,
    pub name: String,
    pub airflow: String,
    pub speed_pct: Option<u32>,
    pub rpm: Option<u32>,
    pub ok: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TempSensor {
    pub id: u32,
    pub name: String,
    pub celsius: Option<f64>,
    pub state: String,
    pub ok: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CliPort {
    pub port: String,
    /// description
    pub name: String,
    /// connected / notconnec / disabled / err-disabled / …
    pub status: String,
    pub vlan: String,
    pub duplex: String,
    pub speed: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(default)]
pub struct NetInfoData {
    pub available: bool,
    /// lenovo_cnos
    pub platform: Option<String>,
    pub error: Option<String>,
    pub model: Option<String>,
    /// e.g. "48x1GE + 4x10GE"
    pub description: Option<String>,
    pub os_version: Option<String>,
    pub bootloader_version: Option<String>,
    pub device_name: Option<String>,
    pub cpu: Option<String>,
    pub memory_mb: Option<u64>,
    pub uptime_seconds: Option<u64>,
    pub last_reset: Option<String>,
    /// machine type model (Lenovo)
    pub mtm: Option<String>,
    pub serial: Option<String>,
    pub power_supplies: Vec<PowerSupply>,
    pub fans: Vec<Fan>,
    pub temperatures: Vec<TempSensor>,
    pub ports: Vec<CliPort>,
}

// ---------------- MAC address table ----------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct MacEntry {
    /// aa:bb:cc:dd:ee:ff (lower case)
    pub mac: String,
    /// VLAN (Q-BRIDGE-MIB); None with BRIDGE-MIB
    pub vlan: Option<u32>,
    /// None from the CLI
    #[serde(default)]
    pub bridge_port: Option<u32>,
    #[serde(default)]
    pub if_index: Option<u32>,
    /// ifName (SNMP), interface name (CLI), else "port N"
    pub port: String,
    /// learned / mgmt / other / unknown (SNMP); dynamic / static (CLI)
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
pub struct ArpEntry {
    pub ip: String,
    pub mac: String,
    #[serde(default)]
    pub if_index: Option<u32>,
    /// interface name (CLI)
    #[serde(default)]
    pub interface: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct MacTableData {
    pub available: bool,
    pub error: Option<String>,
    #[serde(default, skip_serializing)]
    pub error_raw: Option<String>,
    pub version: Option<String>,
    /// q-bridge | bridge (SNMP), cli (SSH), None (no forwarding table)
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub entries: Vec<MacEntry>,
    #[serde(default)]
    pub arp: Vec<ArpEntry>,
}

/// aa:bb:cc:dd:ee:ff in lower case, or None.
pub fn canonical_mac(s: &str) -> Option<String> {
    let parts: Vec<&str> = s.trim().split([':', '-']).collect();
    let ok = parts.len() == 6 && parts.iter().all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit()));
    ok.then(|| parts.join(":").to_ascii_lowercase())
}

/// Sort key that orders numbers inside names numerically (Ethernet1/2 < Ethernet1/10).
pub fn natural_key(s: &str) -> Vec<Result<u64, String>> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut digits = false;
    for c in s.chars() {
        if !cur.is_empty() && c.is_ascii_digit() != digits {
            out.push(if digits { cur.parse().map_err(|_| cur.clone()) } else { Err(cur.to_ascii_lowercase()) });
            cur.clear();
        }
        digits = c.is_ascii_digit();
        cur.push(c);
    }
    if !cur.is_empty() {
        out.push(if digits { cur.parse().map_err(|_| cur.clone()) } else { Err(cur.to_ascii_lowercase()) });
    }
    out
}

fn normalize_mac_table(v: Value) -> Result<Value, String> {
    let mut d: MacTableData = serde_json::from_value(v).map_err(|e| format!("unexpected playbook output: {e}"))?;
    if d.error.as_deref().is_none_or(str::is_empty) {
        d.error = d.error_raw.take().filter(|e| !e.trim().is_empty()).map(|e| crate::snmp::explain_error(&e));
    }
    // only well-formed addresses; multicast / broadcast entries are no hosts
    d.entries.retain_mut(|e| match canonical_mac(&e.mac) {
        Some(m) if u8::from_str_radix(&m[..2], 16).is_ok_and(|b| b & 1 == 0) => {
            e.mac = m;
            true
        }
        _ => false,
    });
    d.entries.sort_by(|a, b| (a.if_index, natural_key(&a.port), a.vlan, &a.mac).cmp(&(b.if_index, natural_key(&b.port), b.vlan, &b.mac)));
    d.entries.dedup_by(|a, b| a.mac == b.mac && a.vlan == b.vlan && a.port == b.port);
    d.arp.retain_mut(|a| match (canonical_mac(&a.mac), a.ip.parse::<std::net::Ipv4Addr>()) {
        (Some(m), Ok(_)) if m != "00:00:00:00:00:00" && m != "ff:ff:ff:ff:ff:ff" => {
            a.mac = m;
            true
        }
        _ => false,
    });
    d.arp.sort();
    d.arp.dedup();
    serde_json::to_value(d).map_err(|e| e.to_string())
}

/// One LLDP neighbor as seen from one device ("show lldp neighbors" + detail).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
pub struct LldpNeighbor {
    /// port on this device
    pub local_port: String,
    /// neighbor's system name (Device ID in the summary)
    pub device_id: String,
    /// port on the neighbor (Port ID)
    pub port_id: String,
    /// hold-time in seconds
    pub hold_time: Option<i64>,
    /// raw capability letters, e.g. "PBR"
    pub capabilities: String,
    /// chassis id from the detail view (often a management address or a MAC)
    #[serde(default)]
    pub chassis_id: Option<String>,
    /// management addresses from the detail view – what the discovery crawls to
    #[serde(default)]
    pub mgmt_addresses: Vec<String>,
    /// system description from the detail view (platform hint for discovered devices)
    #[serde(default)]
    pub system_description: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(default)]
pub struct NetTopologyData {
    pub available: bool,
    /// lenovo_cnos
    pub platform: Option<String>,
    pub error: Option<String>,
    /// LLDP enabled on the device (false: reported as "LLDP off")
    pub lldp_enabled: bool,
    /// device name from "show version" (naming hint for discovered devices)
    #[serde(default)]
    pub device_name: Option<String>,
    pub neighbors: Vec<LldpNeighbor>,
}

fn normalize_net_topology(v: Value) -> Result<Value, String> {
    let mut d: NetTopologyData = serde_json::from_value(v).map_err(|e| format!("unexpected playbook output: {e}"))?;
    d.device_name = d.device_name.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
    d.neighbors.retain(|n| !n.local_port.trim().is_empty() && !n.device_id.trim().is_empty());
    for n in &mut d.neighbors {
        n.local_port = n.local_port.trim().to_string();
        n.device_id = n.device_id.trim().to_string();
        n.port_id = n.port_id.trim().to_string();
        n.capabilities = n.capabilities.trim().to_ascii_uppercase();
        n.chassis_id = n.chassis_id.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
        n.system_description = n.system_description.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
        n.mgmt_addresses.retain(|a| a.parse::<std::net::IpAddr>().is_ok());
        n.mgmt_addresses.sort();
        n.mgmt_addresses.dedup();
    }
    d.neighbors.sort_by(|a, b| (natural_key(&a.local_port), &a.device_id).cmp(&(natural_key(&b.local_port), &b.device_id)));
    d.neighbors.dedup_by(|a, b| a.local_port == b.local_port && a.device_id == b.device_id);
    if d.error.as_deref().is_none_or(str::is_empty) {
        d.error = None;
    }
    serde_json::to_value(d).map_err(|e| e.to_string())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VulnerabilitiesData {
    pub available: bool,
    /// osv | dnf | pkg
    pub source: Option<String>,
    /// OSV ecosystem (Debian:12, Ubuntu:24.04:LTS), dnf / dnf5, VuXML
    pub ecosystem: Option<String>,
    pub error: Option<String>,
    pub checked_packages: u64,
    /// packages no CVE database covers (Proxmox)
    #[serde(default)]
    pub not_covered: Vec<String>,
    pub vulns: Vec<Vulnerability>,
    #[serde(default)]
    pub filter: VulnFilterOverride,
}

// ---------------- LXC ----------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LxcContainer {
    pub name: String,
    /// container | vm (LXD/Incus virtual machines)
    #[serde(rename = "type")]
    pub kind: String,
    /// running | stopped | frozen | …
    pub state: String,
    pub autostart: bool,
    pub ipv4: Vec<String>,
    pub memory_bytes: Option<u64>,
    pub cpu_seconds: Option<f64>,
    pub pid: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LxcManager {
    /// lxc (classic) | lxd | incus
    pub manager: String,
    pub available: bool,
    pub version: Option<String>,
    pub error: Option<String>,
    pub containers: Vec<LxcContainer>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LxcData {
    /// installed managers only
    pub managers: Vec<LxcManager>,
}

// ---------------- Proxmox VE ----------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PveNode {
    #[serde(default, deserialize_with = "null_as_empty")]
    pub name: String,
    pub online: bool,
    pub cpu_percent: Option<f64>,
    pub maxcpu: Option<u32>,
    pub mem_bytes: Option<u64>,
    pub maxmem_bytes: Option<u64>,
    pub uptime_seconds: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PveGuest {
    pub vmid: Option<u64>,
    #[serde(default, deserialize_with = "null_as_empty")]
    pub name: String,
    /// qemu | lxc
    pub kind: String,
    #[serde(default, deserialize_with = "null_as_empty")]
    pub node: String,
    /// running | stopped | paused | …
    pub status: String,
    pub template: bool,
    pub cpu_percent: Option<f64>,
    pub maxcpu: Option<u32>,
    pub mem_bytes: Option<u64>,
    pub maxmem_bytes: Option<u64>,
    pub uptime_seconds: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PveStorage {
    #[serde(default, deserialize_with = "null_as_empty")]
    pub name: String,
    #[serde(default, deserialize_with = "null_as_empty")]
    pub node: String,
    /// plugin type: dir, lvmthin, zfspool, nfs, …
    pub kind: Option<String>,
    /// available | unknown | …
    pub status: String,
    pub shared: bool,
    pub total_bytes: Option<u64>,
    pub used_bytes: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PveBackup {
    pub starttime: Option<i64>,
    pub endtime: Option<i64>,
    /// OK | running | job errors | error text
    pub status: String,
    #[serde(default)]
    pub id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProxmoxData {
    /// pvesh is installed
    pub available: bool,
    pub error: Option<String>,
    pub version: Option<String>,
    /// the node the data was collected on
    pub node: Option<String>,
    /// None on a single node without cluster
    pub cluster_name: Option<String>,
    pub quorate: Option<bool>,
    pub nodes: Vec<PveNode>,
    pub guests: Vec<PveGuest>,
    pub storages: Vec<PveStorage>,
    /// last vzdump jobs of this node, newest first
    pub backups: Vec<PveBackup>,
    /// storages of type pbs (cluster configuration)
    #[serde(default)]
    pub pbs_storages: Vec<PvePbsStorage>,
    /// cluster backup jobs with the guests they include
    #[serde(default)]
    pub backup_jobs: Vec<PveBackupJob>,
    /// guests that are in no backup job (PVE's own list)
    #[serde(default)]
    pub not_backed_up: Vec<PveGuestRef>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PvePbsStorage {
    pub name: String,
    /// host name or address of the PBS
    #[serde(default, deserialize_with = "null_as_empty")]
    pub server: String,
    #[serde(default, deserialize_with = "null_as_empty")]
    pub datastore: String,
    /// "" = root namespace
    #[serde(default, deserialize_with = "null_as_empty")]
    pub namespace: String,
    /// sha256 certificate fingerprint of the PBS (matching key)
    pub fingerprint: Option<String>,
    pub username: Option<String>,
    #[serde(default)]
    pub disabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PveBackupJob {
    pub id: String,
    pub comment: Option<String>,
    pub enabled: bool,
    pub schedule: Option<String>,
    /// target storage (None = default of the node)
    pub storage: Option<String>,
    pub next_run: Option<i64>,
    pub notes_template: Option<String>,
    /// guests the job includes (resolved by PVE: vmid list, all, pool, exclude)
    pub guests: Vec<u64>,
    /// included_volumes could not be read
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PveGuestRef {
    pub vmid: u64,
    #[serde(default, deserialize_with = "null_as_empty")]
    pub name: String,
    /// qemu | lxc
    #[serde(default, deserialize_with = "null_as_empty")]
    pub kind: String,
}

// ---------------- Proxmox Backup Server ----------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PbsData {
    /// proxmox-backup-debug is installed
    pub available: bool,
    pub error: Option<String>,
    pub version: Option<String>,
    /// fully qualified host name and addresses (matching PVE storages)
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub addresses: Vec<String>,
    /// sha256 fingerprint of the API certificate (lowercase, colons)
    pub fingerprint: Option<String>,
    /// subscription status: active | notfound | …
    pub subscription: Option<String>,
    pub datastores: Vec<PbsDatastore>,
    pub jobs: Vec<PbsJob>,
    pub groups: Vec<PbsGroup>,
    /// backup related tasks of the last 24 hours that did not end with OK
    pub failed_tasks: Vec<PbsTask>,
    /// parameters the flags were computed with
    #[serde(default)]
    pub stale_backup_hours: u64,
    #[serde(default)]
    pub check_verify: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PbsDatastore {
    pub name: String,
    #[serde(default)]
    pub path: String,
    pub total_bytes: Option<u64>,
    pub used_bytes: Option<u64>,
    pub avail_bytes: Option<u64>,
    /// PBS's estimate when the datastore is full (unix time; may be in the past)
    pub estimated_full: Option<i64>,
    /// estimated full within full_warn_days
    #[serde(default)]
    pub full_soon: bool,
    /// maintenance mode (offline / read-only)
    pub maintenance: Option<String>,
    pub mount_status: Option<String>,
    /// datastore not available
    pub error: Option<String>,
    pub gc_state: Option<String>,
    pub gc_last_run: Option<i64>,
    pub gc_next_run: Option<i64>,
    pub gc_schedule: Option<String>,
    pub gc_removed_bytes: Option<u64>,
    pub gc_pending_bytes: Option<u64>,
    /// last GC older than gc_max_age_days (or never ran)
    #[serde(default)]
    pub gc_too_old: bool,
    #[serde(default)]
    pub snapshots: u64,
    #[serde(default)]
    pub unverified: u64,
    #[serde(default)]
    pub verify_failed: u64,
    #[serde(default)]
    pub has_verify_job: bool,
    /// new snapshots are verified after the upload (datastore option)
    #[serde(default)]
    pub verify_new: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PbsJob {
    /// verify | sync | prune
    pub kind: String,
    pub id: String,
    #[serde(default)]
    pub store: String,
    pub schedule: Option<String>,
    #[serde(default)]
    pub disabled: bool,
    pub last_run_end: Option<i64>,
    /// OK | error text | None (never ran)
    pub last_run_state: Option<String>,
    pub next_run: Option<i64>,
    pub comment: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PbsGroup {
    pub store: String,
    /// "" = root namespace
    #[serde(default)]
    pub ns: String,
    /// vm | ct | host
    pub kind: String,
    pub id: String,
    pub count: u64,
    /// newest snapshot (unix time)
    pub last_backup: Option<i64>,
    /// size of the newest snapshot
    pub size_bytes: Option<u64>,
    /// comment of the newest snapshot (PVE: guest name by default)
    pub comment: Option<String>,
    pub owner: Option<String>,
    /// verification of the newest snapshot: ok | failed | None
    pub verify_state: Option<String>,
    #[serde(default)]
    pub verify_failed: u64,
    #[serde(default)]
    pub unverified: u64,
    /// newest snapshot older than stale_backup_hours
    #[serde(default)]
    pub stale: bool,
    /// listed in ignore_groups
    #[serde(default)]
    pub ignored: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PbsTask {
    pub worker_type: String,
    pub worker_id: Option<String>,
    pub status: String,
    pub starttime: Option<i64>,
    pub endtime: Option<i64>,
    #[serde(default)]
    pub upid: String,
}

// ---------------- Backup coverage (PVE ↔ PBS) ----------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct BackupCoverageData {
    /// PVE node the data belongs to (issues are reported for its guests only)
    pub node: Option<String>,
    pub cluster_name: Option<String>,
    /// why the coverage could not be computed (no Proxmox VE data, …)
    pub error: Option<String>,
    pub max_age_hours: u64,
    /// warn about guests in no backup job
    #[serde(default = "yes")]
    pub report_not_in_job: bool,
    pub storages: Vec<CoverageStorage>,
    pub guests: Vec<CoverageGuest>,
    /// groups on the matched datastores without a guest in this cluster
    pub orphans: Vec<CoverageOrphan>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CoverageStorage {
    pub storage: String,
    pub server: String,
    pub datastore: String,
    pub namespace: String,
    pub pbs_server_id: Option<i64>,
    pub pbs_server: Option<String>,
    /// fingerprint | address | hostname
    pub matched_by: Option<String>,
    /// the datastore exists on the matched PBS
    pub datastore_found: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CoverageGuest {
    pub vmid: u64,
    pub name: String,
    /// qemu | lxc
    pub kind: String,
    pub node: String,
    pub template: bool,
    pub jobs: Vec<String>,
    /// ok | missing | stale | name_mismatch | not_in_job | unmonitored | other_storage | ignored
    pub state: String,
    pub message: String,
    pub targets: Vec<CoverageTarget>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CoverageTarget {
    pub storage: String,
    pub pbs_server: Option<String>,
    pub datastore: String,
    pub namespace: String,
    /// vm/<vmid> or ct/<vmid>
    pub group: String,
    pub state: String,
    pub last_backup: Option<i64>,
    pub count: u64,
    pub comment: Option<String>,
    pub verify_state: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CoverageOrphan {
    pub pbs_server: String,
    pub datastore: String,
    pub namespace: String,
    pub group: String,
    pub last_backup: Option<i64>,
    pub count: u64,
    pub comment: Option<String>,
    pub size_bytes: Option<u64>,
}

// ---------------- pfSense / OPNsense ----------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CarpVip {
    pub interface: String,
    pub vhid: u32,
    /// MASTER | BACKUP | INIT
    pub state: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FwGateway {
    pub name: String,
    pub monitor: Option<String>,
    pub delay_ms: Option<f64>,
    pub loss_percent: Option<f64>,
    /// online | down | loss | delay | … (lowercase)
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FwService {
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub running: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FirewallData {
    /// pfsense | opnsense
    pub flavor: String,
    /// pfctl is available
    pub available: bool,
    pub version: Option<String>,
    pub pf_enabled: Option<bool>,
    pub states_current: Option<u64>,
    pub states_limit: Option<u64>,
    pub rules: Option<u64>,
    pub carp: Vec<CarpVip>,
    /// None = could not be determined
    pub gateways: Option<Vec<FwGateway>>,
    pub services: Option<Vec<FwService>>,
    #[serde(default)]
    pub errors: Vec<String>,
}

impl FirewallData {
    pub fn state_usage_percent(&self) -> Option<f64> {
        match (self.states_current, self.states_limit) {
            (Some(c), Some(l)) if l > 0 => Some(c as f64 * 100.0 / l as f64),
            _ => None,
        }
    }
}

// ---------------- Apache / nginx ----------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WebCertificate {
    pub path: String,
    pub subject: Option<String>,
    pub not_after: Option<String>,
    pub days_left: Option<i64>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CountedPath {
    pub path: String,
    pub requests: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CountedClient {
    pub client: String,
    pub requests: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct StatusCount {
    pub code: String,
    pub count: u64,
}

/// Usage statistics of the newest lines of one access log.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AccessLogUsage {
    pub path: String,
    /// lines read (stats_lines) / requests parsed from them
    pub lines: u64,
    pub requests: u64,
    pub bytes: u64,
    pub unique_clients: u64,
    /// timestamps of the first / last analyzed request (log format)
    pub first: Option<String>,
    pub last: Option<String>,
    pub period_seconds: Option<i64>,
    /// "2xx" -> count, …
    pub status_classes: std::collections::BTreeMap<String, u64>,
    pub status_codes: Vec<StatusCount>,
    pub top_paths: Vec<CountedPath>,
    pub top_clients: Vec<CountedClient>,
}

impl AccessLogUsage {
    /// share of 5xx responses in %
    pub fn server_error_percent(&self) -> Option<f64> {
        (self.requests > 0).then(|| self.status_classes.get("5xx").copied().unwrap_or(0) as f64 * 100.0 / self.requests as f64)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WebServerInfo {
    /// apache | nginx
    pub software: String,
    pub installed: bool,
    pub version: Option<String>,
    pub running: bool,
    /// enabled at boot (systemd); None without systemd
    pub enabled: Option<bool>,
    /// configuration test passed; None if it could not run (e.g. permissions)
    pub config_ok: Option<bool>,
    pub config_error: Option<String>,
    pub listen: Vec<String>,
    pub vhosts: Vec<String>,
    pub certificates: Vec<WebCertificate>,
    /// log files of this web server that exist (empty for data before 0.0.25)
    #[serde(default)]
    pub access_logs: Vec<String>,
    #[serde(default)]
    pub error_logs: Vec<String>,
    #[serde(default)]
    pub usage: Vec<AccessLogUsage>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WebserverData {
    /// installed web servers only
    pub servers: Vec<WebServerInfo>,
    /// transferred log files; the playbook output carries `local_file`, the
    /// stored result the reference into the log store (`log_file_id`)
    #[serde(default)]
    pub log_files: Vec<WebLogFile>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WebLogFile {
    pub path: String,
    pub exists: bool,
    pub size: u64,
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_file: Option<String>,
    #[serde(default)]
    pub log_file_id: Option<i64>,
    pub error: Option<String>,
    #[serde(default)]
    pub error_count: i32,
    #[serde(default)]
    pub warning_count: i32,
}

// ---------------- cleanup ----------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CleanupStep {
    /// package cache | journal | temp files
    pub name: String,
    pub freed_bytes: u64,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CleanupData {
    pub dry_run: bool,
    /// freed (or with dry_run: would be freed)
    pub freed_bytes: u64,
    pub steps: Vec<CleanupStep>,
}

/// Result of a custom playbook: any JSON object. `status` (ok / warning /
/// critical) and `message` are evaluated when present.
pub type CustomData = Map<String, Value>;

/// Raw output of logs.yml (before the backend stores the files).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LogsPlaybookOutput {
    pub files: Vec<LogsPlaybookFile>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LogsPlaybookFile {
    pub path: String,
    pub exists: bool,
    pub size: u64,
    pub truncated: bool,
    pub local_file: Option<String>,
    pub error: Option<String>,
}

/// Stored result for the logs kind (what the API returns as `LogsData`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LogsData {
    pub files: Vec<LogsDataFile>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct LogsDataFile {
    pub path: String,
    pub exists: bool,
    pub size: u64,
    pub truncated: bool,
    pub log_file_id: Option<i64>,
    pub error: Option<String>,
    #[serde(default)]
    pub error_count: i32,
    #[serde(default)]
    pub warning_count: i32,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kind_roundtrip() {
        for k in TaskKind::ALL {
            assert_eq!(k.as_str().parse::<TaskKind>().unwrap(), k);
            assert_eq!(serde_json::to_value(k).unwrap(), json!(k.as_str()));
        }
        assert!("bogus".parse::<TaskKind>().is_err());
    }

    #[test]
    fn every_kind_has_a_playbook_file() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../ansible/playbooks");
        for k in TaskKind::ALL {
            match k.playbook_file() {
                Some(f) => assert!(dir.join(&f).is_file(), "missing playbook {f}"),
                None => assert!(k.is_internal() || k == TaskKind::Custom),
            }
        }
    }

    #[test]
    fn upgrade_is_an_action_with_safe_defaults() {
        assert!(TaskKind::Upgrade.is_action());
        assert_eq!(TaskKind::Upgrade.category(), "maintenance");
        assert!(!TaskKind::Upgrade.seed_periodic());
        let maintenance = [TaskKind::Upgrade, TaskKind::Autoremove, TaskKind::Cleanup, TaskKind::Reboot, TaskKind::ReleaseUpgrade];
        assert!(maintenance.iter().all(|k| k.is_action() && !k.seed_periodic()));
        assert!(TaskKind::ALL.iter().filter(|k| !maintenance.contains(k)).all(|k| !k.is_action()));
        assert_eq!(
            TaskKind::Upgrade.sanitize_params(&Value::Null).unwrap(),
            json!({"refresh_cache": true, "autoremove": false, "reboot_if_required": false})
        );
        assert!(TaskKind::Upgrade.timeout().unwrap() >= std::time::Duration::from_secs(3600));
        let out = json!({"pkg_mgr": "apt", "upgraded": [{"name": "bash", "version": "5.2", "repo": "x"}],
                         "removed": [], "remaining": 0, "reboot_required": true, "rebooted": false, "boot_id": "b"});
        assert!(TaskKind::Upgrade.normalize_output(out).is_ok());
    }

    #[test]
    fn release_upgrade_checks_by_default() {
        let k = TaskKind::ReleaseUpgrade;
        assert!(k.is_action() && !k.seed_periodic() && k.keeps_result_on_failure());
        assert_eq!(k.requires(), Requirement::Linux);
        assert!(k.timeout().unwrap() >= std::time::Duration::from_secs(3 * 3600));
        assert_eq!(
            k.sanitize_params(&Value::Null).unwrap(),
            json!({"check_only": true, "target_release": "", "allow_unreleased": false, "min_free_gb": 5})
        );
        assert_eq!(k.run_overridable(), &["check_only"]);
        assert!(TaskKind::ALL.iter().filter(|x| **x != k).all(|x| x.run_overridable().is_empty() && !x.keeps_result_on_failure()));
        // target_release is passed to the server: version or codename only
        assert!(k.sanitize_params(&json!({"target_release": "trixie"})).is_ok());
        assert!(k.sanitize_params(&json!({"target_release": "45"})).is_ok());
        assert!(k.sanitize_params(&json!({"target_release": "x; rm -rf /"})).is_err());
        assert!(k.sanitize_params(&json!({"min_free_gb": 0})).is_err());
        // a real check report (Fedora 43 -> 44, not ready)
        let out: Value = serde_json::from_str(r#"{"distribution": "Fedora", "from": {"version": "43", "codename": ""}, "to": {"version": "44", "codename": "", "name": "Fedora 44"}, "check_only": true, "ready": false, "phase": "checks", "error": null, "checks": [{"name": "privileges", "status": "error", "message": "needs root privileges \u2013 enable \"use sudo\" for this server (or log in as root)"}, {"name": "distribution", "status": "ok", "message": "Fedora 43"}, {"name": "target release", "status": "ok", "message": "Fedora 43 \u2192 44"}, {"name": "free space /", "status": "error", "message": "4.2 GB free on / \u2013 at least 5 GB needed"}, {"name": "free space /boot", "status": "ok", "message": "707 MB free on /boot"}, {"name": "repositories", "status": "ok", "message": "2 third-party repositories available for Fedora 44"}], "repos": [{"name": "fedora", "file": "", "uri": "", "suite": "43", "new_suite": "44", "official": true, "affected": false, "available": true, "error": null}, {"name": "fedora-cisco-openh264", "file": "", "uri": "", "suite": "43", "new_suite": "44", "official": true, "affected": false, "available": true, "error": null}, {"name": "google-cloud-cli", "file": "", "uri": "", "suite": "43", "new_suite": "44", "official": false, "affected": true, "available": true, "error": null}, {"name": "netbird", "file": "", "uri": "", "suite": "43", "new_suite": "44", "official": false, "affected": true, "available": true, "error": null}, {"name": "updates", "file": "", "uri": "", "suite": "43", "new_suite": "44", "official": true, "affected": false, "available": true, "error": null}], "upgraded": false, "rebooted": false, "boot_id": "964b4bfc-df61-40e7-afb1-e751d2aa2d5f"}"#).unwrap();
        let d: ReleaseUpgradeData = serde_json::from_value(k.normalize_output(out).unwrap()).unwrap();
        assert!(d.check_only && !d.ready && d.to.unwrap().version == "44");
        assert!(d.checks.iter().any(|c| c.name == "repositories" && c.status == "ok"));
    }

    #[test]
    fn services_and_disk_health_params() {
        let k = TaskKind::Services;
        assert_eq!(k.requires(), Requirement::Linux);
        let p = k.sanitize_params(&json!({"required_services": ["sshd", "postgresql@16-main.service"], "ignore_units": ["dnf-makecache.*"]})).unwrap();
        assert_eq!(p["required_services"], json!(["sshd", "postgresql@16-main.service"]));
        for bad in [json!({"required_services": ["-H evil"]}), json!({"required_services": ["a b"]}), json!({"ignore_units": ["$(id)"]})] {
            assert!(k.sanitize_params(&bad).is_err(), "{bad}");
        }
        let d = TaskKind::DiskHealth;
        assert_eq!(d.seed_interval(), Some(3600));
        assert_eq!(d.sanitize_params(&json!({})).unwrap(), json!({"temp_warn_c": 55, "temp_crit_c": 65}));
        assert!(d.sanitize_params(&json!({"temp_warn_c": 5})).is_err());
        assert_eq!((k.playbook(), d.playbook()), ("services.yml".to_string(), "disk_health.yml".to_string()));
    }

    #[test]
    fn vulnerabilities_params() {
        let k = TaskKind::Vulnerabilities;
        assert_eq!(k.requires(), Requirement::None, "Linux and BSD");
        assert_eq!(k.seed_interval(), Some(86_400));
        assert_eq!(k.playbook(), "vulnerabilities.yml");
        assert_eq!(k.sanitize_params(&json!({})).unwrap(), json!({"osv": false, "min_severity": "", "only_fixable": ""}), "OSV is opt-in");
        assert!(k.sanitize_params(&json!({"osv": true, "min_severity": "all", "only_fixable": "yes"})).is_ok());
        for bad in [json!({"min_severity": "severe"}), json!({"only_fixable": "maybe"}), json!({"osv_url": "http://evil"}), json!({"symo_osv_url": "x"})] {
            assert!(k.sanitize_params(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn groups_and_categories() {
        assert_eq!(TaskKind::Cpu.group(), TaskGroup::Monitoring);
        assert_eq!(TaskKind::Cpu.category(), "health");
        assert_eq!(TaskKind::Logs.category(), "status");
        assert_eq!(TaskKind::Reboot.category(), "maintenance");
        assert_eq!(TaskKind::LogAnalysis.group(), TaskGroup::Analyze);
        assert_eq!(TaskKind::LogAnalysis.category(), "analyze");
        assert!(TaskKind::LogAnalysis.is_internal());
        assert_eq!(TaskKind::LogAnalysis.playbook_file(), None);
        assert!(!TaskKind::LogAnalysis.seed_periodic(), "needs a configured LLM first");
        assert!(!TaskKind::LogAnalysis.is_action());
    }

    #[test]
    fn container_and_vm_kinds() {
        for k in [TaskKind::Containers, TaskKind::Libvirt] {
            assert_eq!((k.group(), k.category()), (TaskGroup::Monitoring, "status"));
            assert!(k.seed_periodic());
        }
        assert_eq!(TaskKind::Containers.sanitize_params(&Value::Null).unwrap(), json!({}));
        assert_eq!(TaskKind::Libvirt.sanitize_params(&Value::Null).unwrap(), json!({"libvirt_uri": "qemu:///system"}));
        assert!(TaskKind::Libvirt.sanitize_params(&json!({"libvirt_uri": "qemu+ssh://root@host/system"})).is_ok());
        for bad in ["qemu", "-c x://", "qemu:///system; rm -rf /", "qemu:///$(id)"] {
            assert!(TaskKind::Libvirt.sanitize_params(&json!({"libvirt_uri": bad})).is_err(), "{bad}");
        }
        let c = json!({"engines": [{"engine": "podman", "available": true, "version": "5", "error": null, "containers": [
            {"id": "abc", "name": "db", "image": "postgres", "state": "running", "status": "Up", "health": null,
             "exit_code": null, "created": null, "cpu_percent": 0.3, "mem_usage_bytes": 1, "mem_limit_bytes": 2}]}]});
        assert!(TaskKind::Containers.normalize_output(c).is_ok());
        let l = json!({"available": true, "uri": "test:///default", "version": "9", "error": null,
            "domains": [{"name": "test", "state": "running", "vcpus": 2, "max_memory_kb": 1, "used_memory_kb": 1, "autostart": false, "persistent": true}],
            "pools": [{"name": "p", "state": "running", "autostart": false, "capacity_bytes": 10, "allocation_bytes": 1, "available_bytes": 9}],
            "networks": [{"name": "default", "active": true, "autostart": false, "bridge": "virbr0"}]});
        assert!(TaskKind::Libvirt.normalize_output(l).is_ok());
    }

    #[test]
    fn capability_requirements() {
        let caps = |c: &[&str]| c.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let linux = caps(&["linux", "nginx", "docker"]);
        let pfsense = caps(&["freebsd", "bsd", "pfsense"]);
        let pve = caps(&["linux", "proxmox", "libvirt"]);
        // generic tasks run everywhere, also before detection
        for k in [TaskKind::Cpu, TaskKind::Memory, TaskKind::Disk, TaskKind::Network, TaskKind::OsInfo, TaskKind::Reboot] {
            assert!(k.supported_by(None) && k.supported_by(Some(&linux)) && k.supported_by(Some(&pfsense)), "{k}");
        }
        // Linux-only tasks: run before detection, not on BSD
        for k in [TaskKind::DiskIo, TaskKind::NetIo, TaskKind::IoPressure, TaskKind::Updates, TaskKind::Upgrade, TaskKind::Cleanup] {
            assert!(k.supported_by(None) && k.supported_by(Some(&linux)) && !k.supported_by(Some(&pfsense)), "{k}");
        }
        // capability specific: only with the capability, never before detection
        assert!(TaskKind::Webserver.supported_by(Some(&linux)) && !TaskKind::Webserver.supported_by(Some(&pve)));
        assert!(TaskKind::Containers.supported_by(Some(&linux)) && !TaskKind::Containers.supported_by(Some(&pfsense)));
        assert!(TaskKind::Proxmox.supported_by(Some(&pve)) && !TaskKind::Proxmox.supported_by(Some(&linux)));
        assert!(TaskKind::Pfsense.supported_by(Some(&pfsense)) && !TaskKind::Opnsense.supported_by(Some(&pfsense)));
        assert!(TaskKind::Libvirt.supported_by(Some(&pve)));
        for k in [TaskKind::Webserver, TaskKind::Proxmox, TaskKind::Pfsense, TaskKind::Opnsense, TaskKind::Containers, TaskKind::Libvirt] {
            assert!(!k.supported_by(None), "{k}");
        }
        // switches only run kinds made for them (SNMP); servers with SNMP run it in addition
        let switch = caps(&["switch", "snmp"]);
        let switch_no_snmp = caps(&["switch"]);
        let switch_ssh = caps(&["switch", "ssh"]);
        let switch_both = caps(&["switch", "snmp", "ssh"]);
        for k in TaskKind::ALL {
            assert_eq!(k.supported_by(Some(&switch)), matches!(k, TaskKind::Snmp | TaskKind::MacTable), "{k} on a switch");
            assert!(!k.supported_by(Some(&switch_no_snmp)), "{k} on a switch without SNMP");
            assert_eq!(k.supported_by(Some(&switch_ssh)), matches!(k, TaskKind::MacTable | TaskKind::NetInfo | TaskKind::NetTopology), "{k} on a switch with SSH only");
            assert_eq!(k.supported_by(Some(&switch_both)), matches!(k, TaskKind::Snmp | TaskKind::MacTable | TaskKind::NetInfo | TaskKind::NetTopology), "{k} on a switch with SSH and SNMP");
        }
        let linux_snmp = caps(&["linux", "snmp"]);
        assert!(TaskKind::Snmp.supported_by(Some(&linux_snmp)) && TaskKind::Cpu.supported_by(Some(&linux_snmp)));
        assert!(!TaskKind::Snmp.supported_by(Some(&linux)) && !TaskKind::Snmp.supported_by(None));
        assert_eq!(serde_json::to_value(TaskKind::Cpu.requires()).unwrap(), json!([]));
        assert_eq!(serde_json::to_value(TaskKind::DiskIo.requires()).unwrap(), json!(["linux"]));
        assert_eq!(serde_json::to_value(TaskKind::Webserver.requires()).unwrap(), json!(["apache", "nginx"]));
        // old os_info rows without capabilities still parse
        let old = json!({"distribution": "Debian", "version": "12", "major_version": "12", "release": "bookworm", "os_family": "Debian",
            "kernel": "6.1", "architecture": "x86_64", "hostname": "h", "uptime_seconds": 1, "pkg_mgr": "apt", "boot_id": "b"});
        assert_eq!(TaskKind::OsInfo.normalize_output(old).unwrap()["capabilities"], json!([]));
    }

    #[test]
    fn lvm_and_lxc_kinds() {
        for (k, cap) in [(TaskKind::Lvm, "lvm"), (TaskKind::Lxc, "lxc")] {
            assert_eq!((k.group(), k.category()), (TaskGroup::Monitoring, "status"));
            assert!(k.seed_periodic() && !k.is_action());
            assert_eq!(k.sanitize_params(&Value::Null).unwrap(), json!({}));
            assert!(!k.supported_by(None) && !k.supported_by(Some(&["linux".to_string()])));
            assert!(k.supported_by(Some(&["linux".to_string(), cap.to_string()])));
        }
        let l = json!({"available": true, "version": "2.03.16(2)", "error": null,
            "vgs": [{"name": "vg0", "size_bytes": 10, "free_bytes": 1, "pv_count": 1, "lv_count": 1, "snap_count": 0, "partial": false, "exported": false, "attr": "wz--n-"}],
            "pvs": [{"name": "/dev/sda2", "vg": "vg0", "size_bytes": 10, "free_bytes": 1, "missing": false, "attr": "a--"}],
            "lvs": [{"vg": "vg0", "name": "pool", "size_bytes": 5, "type": "thin-pool", "segtype": "thin-pool", "active": true, "state": "active",
                     "health": null, "data_percent": 50.0, "metadata_percent": 5.0, "pool": null, "origin": null, "attr": "twi-aotz--"}]});
        let n = TaskKind::Lvm.normalize_output(l).unwrap();
        assert_eq!(n["lvs"][0]["type"], "thin-pool", "serialized as `type`");
        let x = json!({"managers": [{"manager": "lxc", "available": true, "version": "5", "error": null, "containers": [
            {"name": "web", "type": "container", "state": "running", "autostart": true, "ipv4": ["10.0.3.10"], "memory_bytes": 1, "cpu_seconds": 1.5, "pid": 1}]}]});
        assert!(TaskKind::Lxc.normalize_output(x).is_ok());
    }

    #[test]
    fn custom_kind() {
        let k = TaskKind::Custom;
        assert_eq!((k.group(), k.category(), k.playbook_file(), k.seeded()), (TaskGroup::Monitoring, "custom", None, false));
        assert!(k.supported_by(None) && !k.is_action() && !k.is_internal());
        assert_eq!(k.sanitize_params(&Value::Null).unwrap(), json!({}));
        assert!(k.normalize_output(json!({"status": "warning", "message": "x", "anything": [1, 2]})).is_ok());
        assert!(k.normalize_output(json!([1, 2])).is_err(), "must be an object");
    }

    #[test]
    fn cleanup_params_and_output() {
        assert_eq!(
            TaskKind::Cleanup.sanitize_params(&Value::Null).unwrap(),
            json!({"package_cache": true, "journal_days": 30, "tmp_days": 10, "dry_run": false})
        );
        assert!(TaskKind::Cleanup.sanitize_params(&json!({"journal_days": 0, "tmp_days": "7"})).is_ok());
        for bad in [json!({"journal_days": -1}), json!({"tmp_days": 4000}), json!({"tmp_days": "x"})] {
            assert!(TaskKind::Cleanup.sanitize_params(&bad).is_err(), "{bad}");
        }
        let out = json!({"dry_run": false, "freed_bytes": 10, "steps": [{"name": "journal", "freed_bytes": 10, "detail": "journalctl --vacuum-time=30d"}]});
        assert!(TaskKind::Cleanup.normalize_output(out).is_ok());
    }

    #[test]
    fn proxmox_firewall_webserver_outputs() {
        for k in [TaskKind::Proxmox, TaskKind::Pfsense, TaskKind::Opnsense, TaskKind::Webserver] {
            assert_eq!((k.group(), k.category()), (TaskGroup::Monitoring, "status"));
            assert!(k.seed_periodic() && !k.is_action());
        }
        for k in [TaskKind::Proxmox, TaskKind::Pfsense, TaskKind::Opnsense] {
            assert_eq!(k.sanitize_params(&Value::Null).unwrap(), json!({}));
        }
        assert_eq!(
            TaskKind::Webserver.sanitize_params(&Value::Null).unwrap(),
            json!({"collect_logs": true, "log_max_bytes": 524288, "stats_lines": 10000})
        );
        for bad in [json!({"stats_lines": 0}), json!({"log_max_bytes": 10}), json!({"logs": true})] {
            assert!(TaskKind::Webserver.sanitize_params(&bad).is_err(), "{bad}");
        }
        let p = json!({"available": true, "error": null, "version": "8.2.4", "node": "pve1", "cluster_name": null, "quorate": null,
            "nodes": [{"name": "pve1", "online": true, "cpu_percent": 5.0, "maxcpu": 8, "mem_bytes": 1, "maxmem_bytes": 2, "uptime_seconds": 3}],
            "guests": [{"vmid": 100, "name": "web", "kind": "qemu", "node": "pve1", "status": "running", "template": false,
                        "cpu_percent": null, "maxcpu": 2, "mem_bytes": null, "maxmem_bytes": null, "uptime_seconds": null}],
            "storages": [{"name": "local", "node": "pve1", "kind": "dir", "status": "available", "shared": false, "total_bytes": 10, "used_bytes": 5}],
            "backups": [{"starttime": 1, "endtime": 2, "status": "OK", "id": "100"}]});
        assert!(TaskKind::Proxmox.normalize_output(p).is_ok());
        let f = json!({"flavor": "pfsense", "available": true, "version": "2.7.2", "pf_enabled": true, "states_current": 50,
            "states_limit": 100, "rules": 3, "carp": [{"interface": "em0", "vhid": 1, "state": "MASTER"}],
            "gateways": [{"name": "WAN", "monitor": "8.8.8.8", "delay_ms": 1.2, "loss_percent": 0.0, "status": "online"}],
            "services": null, "errors": []});
        let f: FirewallData = serde_json::from_value(TaskKind::Pfsense.normalize_output(f).unwrap()).unwrap();
        assert_eq!(f.state_usage_percent(), Some(50.0));
        let w = json!({"servers": [{"software": "nginx", "installed": true, "version": "1.22.1", "running": true, "enabled": true,
            "config_ok": true, "config_error": null, "listen": ["80"], "vhosts": ["example.org"],
            "certificates": [{"path": "/etc/ssl/a.crt", "subject": "CN=a", "not_after": "Jan 1 00:00:00 2027 GMT", "days_left": 50, "error": null}]}]});
        assert!(TaskKind::Webserver.normalize_output(w).is_ok());
    }

    #[test]
    fn io_load_kinds() {
        for k in [TaskKind::DiskIo, TaskKind::NetIo] {
            assert_eq!(k.group(), TaskGroup::Monitoring);
            assert_eq!(k.category(), "health");
            assert!(k.seed_periodic());
            assert_eq!(k.sanitize_params(&Value::Null).unwrap(), json!({"sample_seconds": 5}));
            assert!(k.sanitize_params(&json!({"sample_seconds": 0})).is_err());
            assert!(k.sanitize_params(&json!({"sample_seconds": 61})).is_err());
        }
        let d = json!({"interval_seconds": 5.0, "devices": [{"name": "sda", "read_bytes_per_sec": 1.0, "write_bytes_per_sec": 2.0,
            "read_iops": 0.1, "write_iops": 0.2, "utilization_percent": 3.0, "await_ms": null}]});
        assert!(TaskKind::DiskIo.normalize_output(d).is_ok());
        let n = json!({"interval_seconds": 5.0, "interfaces": [{"name": "eth0", "operstate": "up", "speed_mbps": 1000,
            "rx_bytes_per_sec": 1.0, "tx_bytes_per_sec": 2.0, "rx_packets_per_sec": 0.1, "tx_packets_per_sec": 0.2,
            "rx_errors": 0, "tx_errors": 0, "rx_dropped": 0, "tx_dropped": 0, "utilization_percent": 0.01}]});
        assert!(TaskKind::NetIo.normalize_output(n).is_ok());
    }

    #[test]
    fn new_kind_params() {
        assert_eq!(
            TaskKind::Reboot.sanitize_params(&Value::Null).unwrap(),
            json!({"only_if_required": false, "reboot_timeout_seconds": 900})
        );
        assert!(TaskKind::Reboot.sanitize_params(&json!({"reboot_timeout_seconds": 10})).is_err());
        assert_eq!(TaskKind::Autoremove.sanitize_params(&Value::Null).unwrap(), json!({"purge": false}));
        assert_eq!(TaskKind::Autoremove.category(), "maintenance");
        assert!(TaskKind::Autoremove.timeout().is_some());
        let out = json!({"pkg_mgr": "apt", "removed": ["cowsay"], "remaining": 0});
        assert!(TaskKind::Autoremove.normalize_output(out).is_ok());
        let p = TaskKind::LogAnalysis.sanitize_params(&json!({"log_paths": "/var/log/syslog\njournalctl"})).unwrap();
        assert_eq!(p["log_paths"], json!(["/var/log/syslog", "journalctl"]));
        assert_eq!(p["period_hours"], json!(24));
        assert!(TaskKind::LogAnalysis.sanitize_params(&json!({"log_paths": ["relative"]})).is_err());
        assert!(TaskKind::LogAnalysis.sanitize_params(&json!({"period_hours": 0})).is_err());
    }

    #[test]
    fn os_info_without_boot_id_still_parses() {
        let old = json!({"distribution": "Debian", "version": "12", "major_version": "12", "release": "bookworm",
                         "os_family": "Debian", "kernel": "6.1", "architecture": "x86_64", "hostname": "h",
                         "uptime_seconds": 5, "pkg_mgr": "apt"});
        assert_eq!(TaskKind::OsInfo.normalize_output(old).unwrap()["boot_id"], "");
    }

    #[test]
    fn sanitize_fills_defaults() {
        let p = TaskKind::Network.sanitize_params(&Value::Null).unwrap();
        assert_eq!(p, json!({"target_host": "1.1.1.1", "ping_count": 3, "check_port": 0}));
        assert_eq!(TaskKind::Cpu.sanitize_params(&json!({})).unwrap(), json!({}));
    }

    #[test]
    fn sanitize_rejects_unknown_and_injection() {
        assert!(TaskKind::Cpu.sanitize_params(&json!({"ansible_ssh_common_args": "-o ProxyCommand=x"})).is_err());
        assert!(TaskKind::Network.sanitize_params(&json!({"target_host": "-oProxy"})).is_err());
        assert!(TaskKind::Network.sanitize_params(&json!({"target_host": "a;rm -rf /"})).is_err());
        assert!(TaskKind::Network.sanitize_params(&json!({"check_port": 70000})).is_err());
        assert!(TaskKind::Logs.sanitize_params(&json!({"paths": ["relative/path"]})).is_err());
    }

    #[test]
    fn sanitize_coerces_types() {
        let p = TaskKind::Logs
            .sanitize_params(&json!({"paths": "/var/log/a\n\n /var/log/b ", "max_bytes": "4096"}))
            .unwrap();
        assert_eq!(p["paths"], json!(["/var/log/a", "/var/log/b"]));
        assert_eq!(p["max_bytes"], json!(4096));
        assert_eq!(p["journal"], json!(true));
        assert!(TaskKind::Updates.sanitize_params(&json!({"refresh_cache": "yes"})).is_err());
    }

    #[test]
    fn normalize_validates_output() {
        let ok = json!({"load1": 0.5, "load5": 0.4, "load15": 0.3, "cpu_count": 4, "running_procs": 1, "total_procs": 100});
        assert!(TaskKind::Cpu.normalize_output(ok).is_ok());
        assert!(TaskKind::Cpu.normalize_output(json!({"load1": "x"})).is_err());
        let net = json!({"target": "h", "transmitted": 3, "received": 0, "packet_loss_percent": 100.0,
                         "rtt_avg_ms": null, "reachable": false, "port": null, "port_open": null});
        assert!(TaskKind::Network.normalize_output(net).is_ok());
        let pkgs = json!({"count": 1, "packages": [{"name": "gpg-pubkey", "version": "1", "arch": null}]});
        assert_eq!(TaskKind::Packages.normalize_output(pkgs).unwrap()["packages"][0]["arch"], "");
    }

    #[test]
    fn natural_port_order() {
        let mut v = vec!["Ethernet1/10", "Ethernet1/2", "mgmt0", "Ethernet1/52", "Ethernet1/1"];
        v.sort_by_key(|p| natural_key(p));
        assert_eq!(v, ["Ethernet1/1", "Ethernet1/2", "Ethernet1/10", "Ethernet1/52", "mgmt0"]);
    }

    #[test]
    fn net_topology_kind() {
        assert_eq!((TaskKind::NetTopology.as_str(), TaskKind::NetTopology.group()), ("net_topology", TaskGroup::Monitoring));
        assert_eq!(TaskKind::NetTopology.requires(), Requirement::Any(&["ssh"]));
        assert!(TaskKind::NetTopology.seed_periodic() && TaskKind::NetTopology.params().is_empty());
        assert_eq!(TaskKind::NetTopology.sanitize_params(&json!({"seeds": [1]})).unwrap_err().to_string(), "unknown parameter 'seeds' for task kind net_topology");
        let raw = json!({"available": true, "platform": "lenovo_cnos", "error": null, "lldp_enabled": true, "device_name": " sw-lab-01 ",
            "neighbors": [
                {"local_port": "Ethernet1/52", "device_id": " core-sw-1 ", "port_id": "ethernet1/1/50 ", "hold_time": 120, "capabilities": "pbr",
                 "chassis_id": " 10.0.20.11 ", "mgmt_addresses": ["10.0.20.11", "not-an-ip", "10.0.20.11"], "system_description": " Lenovo NE2572 "},
                {"local_port": "mgmt0", "device_id": "core-sw-2", "port_id": "ethernet1/1/52", "hold_time": null, "capabilities": ""},
                {"local_port": "Ethernet1/10", "device_id": "core-sw-1", "port_id": "x", "hold_time": 1, "capabilities": ""},
                {"local_port": "", "device_id": "", "port_id": "", "hold_time": null, "capabilities": ""},
                {"local_port": "Ethernet1/10", "device_id": "core-sw-1", "port_id": "dup", "hold_time": 1, "capabilities": ""}
            ]});
        let d: NetTopologyData = serde_json::from_value(TaskKind::NetTopology.normalize_output(raw).unwrap()).unwrap();
        // natural port order (1/10 < 1/52), trimmed, uppercase capabilities, empty rows dropped, dedup
        let ports: Vec<(&str, &str, &str)> = d.neighbors.iter().map(|n| (n.local_port.as_str(), n.device_id.as_str(), n.capabilities.as_str())).collect();
        assert_eq!(ports, [("Ethernet1/10", "core-sw-1", ""), ("Ethernet1/52", "core-sw-1", "PBR"), ("mgmt0", "core-sw-2", "")]);
        assert_eq!(d.neighbors[1].hold_time, Some(120));
        assert!(d.neighbors[2].hold_time.is_none());
        // detail fields: trimmed, only valid addresses, deduped; missing -> empty
        assert_eq!((d.device_name.as_deref(), d.neighbors[1].chassis_id.as_deref(), d.neighbors[1].mgmt_addresses.len()),
                   (Some("sw-lab-01"), Some("10.0.20.11"), 1));
        assert_eq!(d.neighbors[1].mgmt_addresses, ["10.0.20.11"]);
        assert_eq!(d.neighbors[1].system_description.as_deref(), Some("Lenovo NE2572"));
        assert_eq!((d.neighbors[0].chassis_id.clone(), d.neighbors[0].mgmt_addresses.as_slice(), d.neighbors[0].system_description.clone()), (None, &[][..], None));
    }

    #[test]
    fn mac_table_normalization() {
        assert_eq!(canonical_mac("AA-bb-CC-00-11-22").as_deref(), Some("aa:bb:cc:00:11:22"));
        assert_eq!(canonical_mac("aabb.cc00.1122"), None);
        assert_eq!(canonical_mac("aa:bb:cc:00:11"), None);
        let e = |mac: &str, vlan: Option<u32>, port: &str, ifi: u32| json!({"mac": mac, "vlan": vlan, "bridge_port": ifi, "if_index": ifi, "port": port, "status": "learned"});
        let raw = json!({"available": true, "error": null, "error_raw": null, "version": "2c", "source": "q-bridge",
            "entries": [e("02:00:00:00:00:02", Some(10), "Eth1/2", 2), e("02:00:00:00:00:01", Some(10), "Eth1/1", 1),
                        e("02:00:00:00:00:01", Some(10), "Eth1/1", 1), e("01:00:5e:00:00:01", Some(10), "Eth1/1", 1),
                        e("garbage", None, "Eth1/1", 1), e("02:00:00:00:00:0A", Some(20), "Eth1/2", 2)],
            "arp": [{"ip": "10.0.0.2", "mac": "02:00:00:00:00:0A", "if_index": 2}, {"ip": "10.0.0.3", "mac": "00:00:00:00:00:00", "if_index": 2},
                    {"ip": "bad", "mac": "02:00:00:00:00:01", "if_index": 2}]});
        let d: MacTableData = serde_json::from_value(TaskKind::MacTable.normalize_output(raw).unwrap()).unwrap();
        let macs: Vec<_> = d.entries.iter().map(|e| (e.mac.as_str(), e.port.as_str(), e.vlan)).collect();
        assert_eq!(macs, [("02:00:00:00:00:01", "Eth1/1", Some(10)), ("02:00:00:00:00:02", "Eth1/2", Some(10)), ("02:00:00:00:00:0a", "Eth1/2", Some(20))],
            "sorted by port, deduplicated, multicast and malformed entries dropped, lower case");
        assert_eq!(d.arp, [ArpEntry { ip: "10.0.0.2".into(), mac: "02:00:00:00:00:0a".into(), if_index: Some(2), interface: None }]);
        // errors are explained like the SNMP task
        let raw = json!({"available": false, "error": null, "error_raw": "Timeout: No Response from udp:192.0.2.1:161", "version": "2c", "source": null, "entries": [], "arp": []});
        let d = TaskKind::MacTable.normalize_output(raw).unwrap();
        assert!(d["error"].as_str().unwrap().len() > 10 && d.get("error_raw").is_none(), "{d}");
        assert_eq!(TaskKind::MacTable.requires(), Requirement::Any(&["snmp", "ssh"]));
        assert_eq!(TaskKind::NetInfo.requires(), Requirement::Any(&["ssh"]));
        assert!(TaskKind::MacTable.sanitize_params(&json!({"mac_source": "cli"})).is_ok());
        assert!(TaskKind::MacTable.sanitize_params(&json!({"mac_source": "telnet"})).is_err());
        assert_eq!(TaskKind::MacTable.seed_interval(), Some(900));
    }
}
