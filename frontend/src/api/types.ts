// Copied verbatim from docs/API.md – the contract between backend and frontend.
// ---------- common ----------
export type TaskKind =
  | "cpu" | "memory" | "io_pressure" | "disk" | "disk_io"    // health
  | "network" | "net_io"
  | "os_info" | "packages" | "updates" | "logs"              // status
  | "containers" | "libvirt" | "lxc" | "lvm"
  | "services" | "disk_health"                              // systemd units; SMART, RAID, ZFS (linux)
  | "vulnerabilities"                                        // CVEs: OSV.dev (opt-in), dnf advisories, pkg audit
  | "snmp"                                                   // SNMP: system and interfaces (switches, devices with SNMP)
  | "mac_table"                                              // forwarding table (MAC → port / VLAN) and ARP table over SNMP, else the switch CLI; feeds the MAC history
  | "net_info"                                               // switch CLI over SSH: model, firmware, PSUs, fans, temperatures, ports (Lenovo CNOS)
  | "net_topology"                                            // switch CLI over SSH: LLDP neighbors (topology links)
  | "proxmox" | "pfsense" | "opnsense" | "webserver"         // only on servers with that capability
  | "pbs" | "backup_coverage"
  | "upgrade" | "autoremove" | "cleanup" | "reboot" | "release_upgrade"   // maintenance: changes the server
  | "log_analysis"                                           // analyze: LLM, runs inside the backend
  | "custom";                                                // own playbook (Task.playbook)

export type TaskGroup = "monitoring" | "maintenance" | "analyze";

export type StatusColor = "green" | "yellow" | "red" | "unknown";

// ---------- SSH keys ----------
export interface SshKey {
  id: number;
  name: string;
  key_type: string;        // e.g. "ssh-ed25519", "ssh-rsa"
  public_key: string;
  fingerprint: string;     // "SHA256:..."
  used_by: number;         // number of servers referencing it
  created_at: string;
}
// POST /api/ssh-keys          body: SshKeyImport   -> SshKey (201)
export interface SshKeyImport { name: string; private_key: string; public_key?: string | null } // public key derived if omitted
// POST /api/ssh-keys/generate body: SshKeyGenerate -> SshKey (201)
export interface SshKeyGenerate { name: string; key_type: "ed25519" | "rsa"; comment?: string | null }
// GET /api/ssh-keys -> SshKey[]
// DELETE /api/ssh-keys/:id -> 204   (409 if used by a server)
// The private key is NEVER returned by the API.

// ---------- Servers ----------
export type AuthMethod = "password" | "key";
export interface Server {
  id: number;
  name: string;            // display name, unique
  hostname: string;        // DNS name or IP
  port: number;            // default 22
  username: string;
  auth_method: AuthMethod;
  has_password: boolean;   // password itself is never returned
  ssh_key_id: number | null;
  use_become: boolean;     // run privileged steps with sudo (become password = login password if set)
  enabled: boolean;        // disabled servers are not polled
  description: string;
  group_ids: number[];     // server groups this server belongs to
  // detected by the OS information task: linux, bsd, freebsd, openbsd, netbsd, proxmox, pfsense,
  // opnsense, apache, nginx, docker, podman, libvirt, lvm, lxc; null = not detected yet
  // switches: ["switch"] plus "snmp" when SNMP is configured and "ssh" when a user is set; servers with SNMP get "snmp" in addition
  capabilities: string[] | null;
  device_type: DeviceType;
  platform: Platform;      // switch driver hint ("" = detect)
  snmp: SnmpView | null;   // SNMP access without secrets; null = off
  created_at: string;
  updated_at: string;
}
export type DeviceType = "server" | "switch";
export type Platform = "" | "fs_fsos" | "lenovo_cnos" | "lenovo_enos" | "generic";
export type SnmpVersion = "1" | "2c" | "3";
export type SnmpLevel = "noAuthNoPriv" | "authNoPriv" | "authPriv";
export interface SnmpView {
  version: SnmpVersion; port: number;
  community_set: boolean;               // false = the global default community is used
  user: string; level: SnmpLevel;       // v3
  auth_protocol: string; auth_password_set: boolean;
  priv_protocol: string; priv_password_set: boolean;
}
/** Secrets: omitted = keep the stored value, "" = remove (community: use the global default). */
export interface SnmpInput {
  enabled: boolean;                     // false = SNMP off (a switch needs SSH, SNMP or both)
  version?: SnmpVersion; port?: number;
  community?: string;
  user?: string; level?: SnmpLevel;
  auth_protocol?: "MD5" | "SHA" | "SHA-224" | "SHA-256" | "SHA-384" | "SHA-512"; auth_password?: string;
  priv_protocol?: "DES" | "AES" | "AES-192" | "AES-256"; priv_password?: string;
}
export interface ServerInput {
  name: string;
  hostname: string;
  port?: number;               // default 22
  username: string;
  auth_method: AuthMethod;
  password?: string | null;    // on PUT: omitted/null/"" keeps the existing password
  ssh_key_id?: number | null;  // required when auth_method == "key"
  use_become?: boolean;
  enabled?: boolean;
  description?: string;
  group_ids?: number[];        // on PUT: omitted keeps the membership
  capabilities?: string[];     // selected or probed; omitted keeps them (OS information replaces them with the detected ones)
  device_type?: DeviceType;    // default "server"; a switch needs a username (SSH), snmp or both; empty username = no SSH
  platform?: Platform;
  snmp?: SnmpInput;            // on PUT: omitted keeps the SNMP settings
}
// GET    /api/servers           -> Server[]
// POST   /api/servers           body ServerInput -> Server (201)
// GET    /api/servers/:id       -> Server
// PUT    /api/servers/:id       body ServerInput -> Server
// DELETE /api/servers/:id       -> 204 (cascades results/runs/logs)
// POST   /api/servers/:id/test  -> { success: boolean; message: string }  (ansible ping, synchronous)
// POST   /api/servers/probe     body ServerInput & { server_id?: number } -> ProbeResult
//        connects with the unsaved values (server_id: use that server's stored password if none is given),
//        runs the OS information playbook once and returns the detected capabilities; stores nothing
export interface ProbeResult { success: boolean; message: string; os?: string; hostname?: string; capabilities: string[] | null }
// POST   /api/servers/:id/run   -> { queued: number }  (run every task applicable to this server now)

// ---------- Tasks ----------
export interface TaskParamSpec {
  key: string;
  label: string;
  type: "string" | "number" | "boolean" | "string_list";
  default: unknown;
  help: string;
}
export interface TaskKindInfo {
  kind: TaskKind;
  label: string;            // "CPU load"
  group: TaskGroup;          // monitoring (default selection) | maintenance | analyze
  category: "health" | "status" | "maintenance" | "analyze" | "custom";
  changes_server: boolean;   // maintenance: explicit selection + confirmation, never periodic by default
  description: string;
  playbook: string | null;   // "cpu.yml"; null = runs inside the backend (log_analysis)
  params: TaskParamSpec[];  // may be empty
  // capabilities of which the server needs at least one: [] = any server, ["linux"],
  // ["apache", "nginx"], … Tasks only run on servers that have them; capability specific
  // tasks (not [] / ["linux"]) wait until the OS information task detected the server.
  requires: string[];
}
// GET /api/task-kinds -> TaskKindInfo[]
export interface PlaybookSource { kind: TaskKind; playbook: string; path: string; content: string }
// GET /api/task-kinds/:kind/playbook -> PlaybookSource   (read-only playbook source; 404 for unknown kinds)

export interface Task {
  id: number;
  name: string;
  kind: TaskKind;
  description: string;
  parameters: Record<string, unknown>;
  // targets: (all servers OR listed servers OR members of listed groups) minus excluded servers;
  // no targets at all = runs nowhere
  all_servers: boolean;
  server_ids: number[];
  group_ids: number[];
  excluded_server_ids: number[];
  playbook: string | null;           // own playbook (edited copy or custom); null = built-in playbook of the kind
  periodic: boolean;                 // default true
  interval_seconds: number | null;   // null = use default from settings
  effective_interval_seconds: number;
  enabled: boolean;
  last_run: { started_at: string; status: RunStatus } | null;  // most recent run on any server
  created_at: string;
  updated_at: string;
}
export interface TaskInput {
  name: string;
  kind: TaskKind;
  description?: string;
  parameters?: Record<string, unknown>;
  all_servers?: boolean;             // omitted: true if neither server_ids nor group_ids are given
  server_ids?: number[];
  group_ids?: number[];
  excluded_server_ids?: number[];
  playbook?: string | null;          // omitted / null / unchanged copy of the built-in one = built-in; syntax-checked
  periodic?: boolean;                // default true
  interval_seconds?: number | null;  // >= 30 or null
  enabled?: boolean;                 // default true
}
// GET    /api/tasks          -> Task[]
// POST   /api/tasks          body TaskInput -> Task (201)
// GET    /api/tasks/:id      -> Task
// PUT    /api/tasks/:id      body TaskInput -> Task
// DELETE /api/tasks/:id      -> 204
// POST   /api/tasks/:id/run  body { server_id?: number | null } -> { queued: number }
// PUT    /api/servers/:server_id/tasks/:task_id  body { runs: boolean } -> Task
//        make a task run / not run on one server: adds/removes the server in server_ids, or (when it is
//        included via all_servers or a group) adds/removes it in excluded_server_ids

// ---------- Runs ----------
export type RunStatus = "running" | "success" | "failed";
export interface TaskRun {
  id: number;
  task_id: number;
  task_name: string;
  server_id: number;
  server_name: string;
  kind: TaskKind;
  status: RunStatus;
  error: string | null;
  started_at: string;
  finished_at: string | null;
  duration_ms: number | null;
  triggered_by: string | null; // user who started the run; null = scheduler / automatic follow-up
}
export interface TaskRunDetail extends TaskRun { output: string } // ansible stdout/stderr (truncated)
// GET /api/runs?server_id=&task_id=&limit=50 -> TaskRun[]   (newest first)
// GET /api/runs/:id -> TaskRunDetail

// ---------- Collected data (the `data` payload per kind) ----------
export interface CpuData { load1: number; load5: number; load15: number; cpu_count: number; running_procs: number; total_procs: number }
export interface MemoryData { mem_total_kb: number; mem_available_kb: number; mem_used_percent: number; swap_total_kb: number; swap_free_kb: number; swap_used_percent: number }
export interface PressureLine { avg10: number; avg60: number; avg300: number; total: number }
export interface DiskUtil { name: string; util_pct: number }
export interface IoPressureData {
  available: boolean;                   // any interface produced data
  method: "psi" | "iowait" | "diskstats" | "none";   // interface detected on the server
  some: PressureLine | null;            // method "psi" only
  full: PressureLine | null;            // method "psi" only
  iowait_pct: number | null;            // % CPU time waiting for IO, 1 s /proc/stat sample (method "iowait")
  devices: DiskUtil[];                  // whole-disk utilization %, busiest first (1 s /proc/diskstats sample, without PSI)
}
export interface Filesystem { device: string; fstype: string; size_kb: number; used_kb: number; available_kb: number; used_percent: number; mount: string }
export interface DiskData { filesystems: Filesystem[] }
export interface DiskIoDevice {
  name: string; read_bytes_per_sec: number; write_bytes_per_sec: number; read_iops: number; write_iops: number;
  utilization_percent: number;   // busy time share of the sample
  await_ms: number | null;       // average time per IO
}
export interface DiskIoData { interval_seconds: number; devices: DiskIoDevice[] }
export interface NetIoInterface {
  name: string; operstate: string;
  speed_mbps: number | null;     // null if the driver reports no link speed (e.g. virtio)
  rx_bytes_per_sec: number; tx_bytes_per_sec: number; rx_packets_per_sec: number; tx_packets_per_sec: number;
  rx_errors: number; tx_errors: number; rx_dropped: number; tx_dropped: number;   // during the sample
  utilization_percent: number | null;   // max(rx, tx) / link speed
}
export interface NetIoData { interval_seconds: number; interfaces: NetIoInterface[] }
export interface NetworkData { target: string; transmitted: number; received: number; packet_loss_percent: number; rtt_avg_ms: number | null; reachable: boolean; port: number | null; port_open: boolean | null }
export interface OsInfoData { distribution: string; version: string; major_version: string; release: string; os_family: string; kernel: string; architecture: string; hostname: string; uptime_seconds: number; pkg_mgr: string; boot_id?: string; capabilities?: string[] }
export interface Package { name: string; version: string; arch: string }
export interface PackagesData { count: number; packages: Package[] }
export interface UpdateEntry { name: string; version: string; repo: string }
export interface UpdatesData { pkg_mgr: string; upgradable: UpdateEntry[]; removable: string[] }
export interface Container {
  id: string; name: string; image: string;
  state: string;                 // running | exited | created | paused | restarting | dead | …
  status: string;                // engine's human readable status, e.g. "Up 3 hours (healthy)"
  health: "healthy" | "unhealthy" | "starting" | null;
  exit_code: number | null; created: string | null;
  cpu_percent: number | null; mem_usage_bytes: number | null; mem_limit_bytes: number | null;
}
export interface ContainerEngine { engine: "docker" | "podman"; available: boolean; version: string | null; error: string | null; containers: Container[] }
export interface ContainersData { engines: ContainerEngine[] }
export interface VmDomain { name: string; state: string; vcpus: number | null; max_memory_kb: number | null; used_memory_kb: number | null; autostart: boolean | null; persistent: boolean | null }
export interface VmPool { name: string; state: string; autostart: boolean | null; capacity_bytes: number | null; allocation_bytes: number | null; available_bytes: number | null }
export interface VmNetwork { name: string; active: boolean; autostart: boolean; bridge: string | null }
export interface LibvirtData { available: boolean; uri: string; version: string | null; error: string | null; domains: VmDomain[]; pools: VmPool[]; networks: VmNetwork[] }
// LVM (lvm2 report commands); sizes in bytes
export interface LvmVg { name: string; size_bytes: number | null; free_bytes: number | null; pv_count: number; lv_count: number; snap_count: number; partial: boolean; exported: boolean; attr: string }
export interface LvmPv { name: string; vg: string; size_bytes: number | null; free_bytes: number | null; missing: boolean; attr: string }
export interface LvmLv {
  vg: string; name: string; size_bytes: number | null;
  type: string;                  // linear | thin-pool | thin | snapshot | raid | mirrored | cache | …
  segtype: string; active: boolean;
  state: string;                 // active | inactive | suspended | invalid snapshot | …
  health: string | null;         // partial | refresh needed | mismatches exist | … ; null = ok
  data_percent: number | null;   // thin pool / thin volume data, snapshot COW usage
  metadata_percent: number | null;
  pool: string | null; origin: string | null; attr: string;
}
export interface LvmData { available: boolean; version: string | null; error: string | null; vgs: LvmVg[]; pvs: LvmPv[]; lvs: LvmLv[] }
// systemd units (services.yml)
export interface FailedUnit { unit: string; load: string; active: string; sub: string; description: string; ignored: boolean }
export interface RequiredUnit {
  unit: string; load: string;      // loaded | not-found | masked | …
  active: string; sub: string; enabled: string | null; result: string | null; description: string;
}
export interface ServicesData { available: boolean; error: string | null; system_state: string | null; failed: FailedUnit[]; required: RequiredUnit[] }
// disk health (disk_health.yml): SMART / NVMe, software RAID, ZFS
export interface SmartDisk {
  name: string;                    // unique; "/dev/bus/0 [megaraid_disk_00]" for disks behind a RAID controller
  device_type: string | null;      // smartctl -d type: sat, nvme, megaraid,0, …
  protocol: string | null; model: string | null; serial: string | null; capacity_bytes: number | null;
  smart_available: boolean; passed: boolean | null; temperature_c: number | null; power_on_hours: number | null;
  reallocated: number | null; pending: number | null; offline_uncorrectable: number | null; crc_errors: number | null;
  nvme_critical_warning: number | null; percentage_used: number | null; available_spare: number | null;
  available_spare_threshold: number | null; media_errors: number | null; grown_defects: number | null;
  error: string | null;            // why there is no SMART data
}
export interface MdArray {
  name: string; state: string; level: string | null; devices: string[]; failed_devices: string[];
  raid_disks: number | null; active_disks: number | null; status: string | null; degraded: boolean;
  sync_action: string | null; sync_progress: number | null;
}
export interface ZPool { name: string; health: string; size_bytes: number; alloc_bytes: number; free_bytes: number; capacity_percent: number; fragmentation_percent: number | null }
export interface DiskHealthData { smartctl: boolean; error: string | null; temp_warn_c: number; temp_crit_c: number; disks: SmartDisk[]; md: MdArray[]; zpools: ZPool[] }
// vulnerabilities (vulnerabilities.yml + backend normalization)
export type VulnSeverity = "critical" | "high" | "medium" | "low" | "unknown";
export type VulnMinSeverity = "critical" | "high" | "medium" | "low" | "all";
export interface Vulnerability {
  id: string;                      // CVE, DSA-…, UBUNTU-CVE-…, VuXML-…
  aliases: string[];               // CVE ids
  package: string;                 // (source) package
  binaries: string[];              // Debian: binary packages built from it
  installed: string | null; fixed: string | null;   // fixed null = no fix yet
  summary: string | null; url: string | null;
  rating: string | null;           // the distribution's rating (Debian urgency, Ubuntu priority, Red Hat severity)
  cvss: string[]; cvss_score: number | null;
  severity: VulnSeverity;          // rating wins, else CVSS v3 base score
}
export interface SnmpInterface {
  index: number; name: string; descr: string; alias: string; if_type: number | null;
  admin: "up" | "down" | "testing" | string;
  oper: "up" | "down" | "testing" | "unknown" | "dormant" | "notPresent" | "lowerLayerDown" | string;
  speed_mbps: number | null; mtu: number | null; mac: string | null;
  in_octets: number | null; out_octets: number | null;      // since the device's counter reset
  in_errors: number | null; out_errors: number | null; in_discards: number | null; out_discards: number | null;
}
export interface SnmpData {
  available: boolean;                  // the device answered
  error: string | null;
  version: SnmpVersion | null;
  system: { descr: string; object_id: string; uptime_seconds: number | null; contact: string; name: string; location: string };
  vendor: string | null; model: string | null; os_version: string | null;   // recognized from sysObjectID / sysDescr
  platform: Platform | null;
  interfaces: SnmpInterface[];
  watch_ports: string[];               // the task's ports that must be up
}
export interface MacEntry {
  mac: string;                     // aa:bb:cc:dd:ee:ff
  vlan: number | null;             // null with BRIDGE-MIB
  bridge_port: number | null; if_index: number | null;   // null from the CLI
  port: string;                    // ifName (SNMP) / interface name (CLI), else "port N"
  status: string;                  // learned / mgmt / other / unknown (SNMP); dynamic / static (CLI)
}
export interface ArpEntry { ip: string; mac: string; if_index: number | null; interface: string | null }
export interface MacTableData {
  available: boolean;
  error: string | null;
  version: SnmpVersion | null;
  source: "q-bridge" | "bridge" | "cli" | null;   // null: no forwarding table
  entries: MacEntry[];
  arp: ArpEntry[];
}
export interface PowerSupply { id: number; name: string; manufacturer: string | null; model: string | null; serial: string | null; state: string; ok: boolean }
export interface Fan { module: number; id: number; name: string; airflow: string; speed_pct: number | null; rpm: number | null; ok: boolean }
export interface TempSensor { id: number; name: string; celsius: number | null; state: string; ok: boolean }
export interface CliPort { port: string; name: string; status: string; vlan: string; duplex: string; speed: string }
export interface NetInfoData {
  available: boolean;
  platform: "lenovo_cnos" | null;
  error: string | null;
  model: string | null; description: string | null;          // NE0152T, "48x1GE + 4x10GE"
  os_version: string | null; bootloader_version: string | null;
  device_name: string | null; cpu: string | null; memory_mb: number | null;
  uptime_seconds: number | null; last_reset: string | null;
  mtm: string | null; serial: string | null;
  power_supplies: PowerSupply[]; fans: Fan[]; temperatures: TempSensor[];
  ports: CliPort[];                // show interface status
}
export interface LldpNeighbor {
  local_port: string;              // port on this device
  device_id: string;               // neighbor's system name (Device ID)
  port_id: string;                 // port on the neighbor
  hold_time: number | null;        // seconds
  capabilities: string;            // raw letters, e.g. "PBR"
}
export interface NetTopologyData {
  available: boolean;
  platform: "lenovo_cnos" | null;
  error: string | null;
  lldp_enabled: boolean;
  device_name: string | null;
  neighbors: LldpNeighbor[];
}
/** GET /api/topology */
export interface TopologyNode {
  id: string;                    // d<server id> for devices, u:<system name> for unmanaged
  label: string;
  kind: "device" | "unmanaged";
  server_id: number | null;
  address: string | null;
}
export interface TopologyEdge {
  a: string; a_port: string;      // node id + port on that node
  b: string; b_port: string;
  both_seen: boolean;             // false: seen from one side only (dashed)
}
export interface Topology { nodes: TopologyNode[]; edges: TopologyEdge[] }
/** POST /api/topology/discover, GET /api/topology/discovery */
export type LoginState = "ok" | "unsupported" | { failed: string };
export interface DiscoveredDevice {
  address: string;
  name: string | null;
  platform: string | null;
  login: LoginState;
  lldp_enabled: boolean | null;
  known: boolean;                 // already a Symoi device with this address
  via: [string, string] | null;   // (address, local port) of the device it was found on; null = seed
  neighbor_count: number;
}
export interface UnmanagedHost {
  name: string;                   // LLDP system name
  address: string | null;
  via: [string, string];
  reason: string;
}
export interface DiscoveredLink { from: string; from_port: string; to: string; to_address: string | null; to_port: string }
export interface DiscoveryParams {
  seeds: number[];
  max_depth: number;
  allowed_networks: string[];
  timeout_secs: number;
}
export interface DiscoveryReport {
  started_at: string; finished_at: string;
  params: DiscoveryParams;
  devices: DiscoveredDevice[];
  unmanaged: UnmanagedHost[];
  links: DiscoveredLink[];
}
export interface DiscoveryResult { created_by: string; report: DiscoveryReport }
/** GET /api/mac-trace?q=<MAC | part of a MAC (≥ 4 hex digits) | IPv4> */
export interface MacSighting {
  server_id: number; server_name: string;
  port: string; if_index: number | null; vlan: number | null;
  first_seen: string; last_seen: string;
  current: boolean;                // seen by the device's latest successful MAC table run
  port_macs: number;               // MACs currently on that port (many = uplink)
  access: boolean;                 // likely the port the host is connected to
}
export interface MacIpSighting { ip: string; server_id: number; server_name: string; first_seen: string; last_seen: string }
export interface MacOwner { server_id: number; server_name: string; interface: string }
export interface TracedMac {
  mac: string;
  last_seen: string | null;
  owners: MacOwner[];              // interfaces of Symoi devices with this MAC
  ips: MacIpSighting[];
  sightings: MacSighting[];        // access port first, then current, then newest
}
export interface MacTrace { query: string; kind: "mac" | "mac_part" | "ip"; truncated: boolean; macs: TracedMac[] }
/** GET /api/servers/:id/mac-history */
export interface MacHistoryRow {
  mac: string; port: string; if_index: number | null; vlan: number | null;
  first_seen: string; last_seen: string; current: boolean;
  ips: string[];                   // from the ARP tables of all devices
}
export interface MacHistory { collected_at: string | null; truncated: boolean; rows: MacHistoryRow[] }

/** GET / PUT /api/settings/snmp (admins): the community is never returned; PUT {community: "..."} sets, "" removes. */
export interface SnmpDefaults { community_set: boolean }

export interface VulnerabilitiesData {
  available: boolean;              // the check can run on this server (OSV on, supported package manager)
  source: "osv" | "dnf" | "pkg" | null;
  ecosystem: string | null;        // Debian:12, Ubuntu:24.04:LTS, dnf5, VuXML
  error: string | null;
  checked_packages: number;
  not_covered: string[];           // packages no CVE database knows (Proxmox)
  vulns: Vulnerability[];          // all found, most severe first; the filter decides the issues
  filter: { min_severity: VulnMinSeverity | null; only_fixable: boolean | null };   // task override, null = global
}
// LXC system containers: classic LXC, LXD, Incus
export interface LxcContainer {
  name: string; type: "container" | "vm"; state: string;   // running | stopped | frozen | …
  autostart: boolean; ipv4: string[]; memory_bytes: number | null; cpu_seconds: number | null; pid: number | null;
}
export interface LxcManager { manager: "lxc" | "lxd" | "incus"; available: boolean; version: string | null; error: string | null; containers: LxcContainer[] }
export interface LxcData { managers: LxcManager[] }   // installed managers only
// Proxmox VE (pvesh)
export interface PveNode { name: string; online: boolean; cpu_percent: number | null; maxcpu: number | null; mem_bytes: number | null; maxmem_bytes: number | null; uptime_seconds: number | null }
export interface PveGuest {
  vmid: number | null; name: string; kind: "qemu" | "lxc"; node: string;
  status: string;                // running | stopped | paused | …
  template: boolean;
  cpu_percent: number | null;    // of maxcpu
  maxcpu: number | null; mem_bytes: number | null; maxmem_bytes: number | null; uptime_seconds: number | null;
}
export interface PveStorage { name: string; node: string; kind: string | null; status: string; shared: boolean; total_bytes: number | null; used_bytes: number | null }
export interface PveBackup { starttime: number | null; endtime: number | null; status: string; id: string }   // status: OK | running | error text; unix times
export interface ProxmoxData {
  available: boolean; error: string | null; version: string | null;
  node: string | null;           // node the data was collected on
  cluster_name: string | null; quorate: boolean | null;   // null without cluster
  nodes: PveNode[]; guests: PveGuest[]; storages: PveStorage[];
  backups: PveBackup[];          // last vzdump jobs of this node, newest first
  pbs_storages?: PvePbsStorage[];        // storages of type pbs
  backup_jobs?: PveBackupJob[];          // cluster backup jobs with the guests they include
  not_backed_up?: { vmid: number; name: string; kind: string }[];
}
export interface PvePbsStorage { name: string; server: string; datastore: string; namespace: string; fingerprint: string | null; username: string | null; disabled: boolean }
export interface PveBackupJob {
  id: string; comment: string | null; enabled: boolean; schedule: string | null; storage: string | null;
  next_run: number | null; notes_template: string | null; guests: number[]; error: string | null;
}
// Proxmox Backup Server (unix times)
export interface PbsDatastore {
  name: string; path: string; total_bytes: number | null; used_bytes: number | null; avail_bytes: number | null;
  estimated_full: number | null;   // may be in the past
  full_soon: boolean; maintenance: string | null; mount_status: string | null; error: string | null;
  gc_state: string | null; gc_last_run: number | null; gc_next_run: number | null; gc_schedule: string | null;
  gc_removed_bytes: number | null; gc_pending_bytes: number | null; gc_too_old: boolean;
  snapshots: number; unverified: number; verify_failed: number; has_verify_job: boolean; verify_new: boolean;
}
export interface PbsJob {
  kind: "verify" | "sync" | "prune"; id: string; store: string; schedule: string | null; disabled: boolean;
  last_run_end: number | null; last_run_state: string | null; next_run: number | null; comment: string | null;
}
export interface PbsGroup {
  store: string; ns: string; kind: string; id: string; count: number;
  last_backup: number | null; size_bytes: number | null; comment: string | null; owner: string | null;
  verify_state: "ok" | "failed" | null; verify_failed: number; unverified: number; stale: boolean; ignored: boolean;
}
export interface PbsTask { worker_type: string; worker_id: string | null; status: string; starttime: number | null; endtime: number | null; upid: string }
export interface PbsData {
  available: boolean; error: string | null; version: string | null;
  hostname: string; addresses: string[]; fingerprint: string | null; subscription: string | null;
  datastores: PbsDatastore[]; jobs: PbsJob[]; groups: PbsGroup[];
  failed_tasks: PbsTask[];       // backup related, not OK, last 24 h
  stale_backup_hours: number; check_verify: boolean;
}
// Backup coverage (PVE guests ↔ PBS groups), computed by backup_coverage.yml from the stored PVE / PBS results
export type CoverageState = "ok" | "missing" | "stale" | "name_mismatch" | "not_in_job" | "unmonitored" | "other_storage" | "ignored";
export interface CoverageStorage {
  storage: string; server: string; datastore: string; namespace: string;
  pbs_server_id: number | null; pbs_server: string | null; matched_by: "fingerprint" | "address" | "hostname" | null; datastore_found: boolean;
}
export interface CoverageTarget {
  storage: string; pbs_server: string | null; datastore: string; namespace: string; group: string; state: CoverageState;
  last_backup: number | null; count: number; comment: string | null; verify_state: string | null;
}
export interface CoverageGuest {
  vmid: number; name: string; kind: "qemu" | "lxc"; node: string; template: boolean; jobs: string[];
  state: CoverageState; message: string; targets: CoverageTarget[];
}
export interface CoverageOrphan { pbs_server: string; datastore: string; namespace: string; group: string; last_backup: number | null; count: number; comment: string | null; size_bytes: number | null }
export interface BackupCoverageData {
  node: string | null; cluster_name: string | null; error: string | null; max_age_hours: number; report_not_in_job: boolean;
  storages: CoverageStorage[]; guests: CoverageGuest[]; orphans: CoverageOrphan[];
}
// pfSense / OPNsense (same structure)
export interface CarpVip { interface: string; vhid: number; state: string }   // MASTER | BACKUP | INIT
export interface FwGateway { name: string; monitor: string | null; delay_ms: number | null; loss_percent: number | null; status: string }  // online | down | loss | delay | …
export interface FwService { name: string; description: string; running: boolean }
export interface FirewallData {
  flavor: "pfsense" | "opnsense"; available: boolean; version: string | null;
  pf_enabled: boolean | null; states_current: number | null; states_limit: number | null; rules: number | null;
  carp: CarpVip[];
  gateways: FwGateway[] | null;  // null = could not be determined
  services: FwService[] | null;  // pfSense only
  errors: string[];              // parts that could not be collected
}
// Apache / nginx
export interface WebCertificate { path: string; subject: string | null; not_after: string | null; days_left: number | null; error: string | null }
export interface WebServerInfo {
  software: "apache" | "nginx"; installed: boolean; version: string | null; running: boolean;
  enabled: boolean | null;       // enabled at boot (systemd)
  config_ok: boolean | null;     // null = config test could not run (permissions)
  config_error: string | null; listen: string[]; vhosts: string[]; certificates: WebCertificate[];
  access_logs?: string[];        // existing log files of this web server
  error_logs?: string[];
  usage?: AccessLogUsage[];      // per access log
}
// usage statistics of the newest `stats_lines` lines of an access log
export interface AccessLogUsage {
  path: string; lines: number; requests: number; bytes: number; unique_clients: number;
  first: string | null; last: string | null; period_seconds: number | null;   // timestamps in log format
  status_classes: Record<string, number>;          // "2xx" -> count
  status_codes: { code: string; count: number }[];
  top_paths: { path: string; requests: number }[];
  top_clients: { client: string; requests: number }[];
}
export interface WebserverData {
  servers: WebServerInfo[];      // installed web servers only
  // transferred log files (stored like the "Log files" task; open them via log_file_id)
  log_files?: { path: string; exists: boolean; size: number; truncated: boolean; log_file_id: number | null; error: string | null; error_count: number; warning_count: number }[];
}
// result of "Clear cache and temp files"
export interface CleanupData { dry_run: boolean; freed_bytes: number; steps: { name: string; freed_bytes: number; detail: string }[] }
export interface AutoremoveData { pkg_mgr: string; removed: string[]; remaining: number }
export interface RebootData { rebooted: boolean; reboot_required: boolean; boot_id_before: string; boot_id_after: string; elapsed_seconds: number | null }
export interface LogAnalysisFinding { severity: "info" | "warning" | "critical"; title: string; description: string; evidence: string[]; recommendation: string }
export interface LogAnalysisData {
  period_hours: number; from: string; to: string; provider: string; model: string;
  files: string[]; input_lines: number; input_chars: number; truncated: boolean;
  severity: "ok" | "warning" | "critical"; summary: string; findings: LogAnalysisFinding[];
  input_tokens: number | null; output_tokens: number | null;
}
// result of the "Update server" task; reboot_required = reboot needed and not performed
export interface UpgradeData { pkg_mgr: string; upgraded: UpdateEntry[]; removed: string[]; remaining: number; reboot_required: boolean; rebooted: boolean; boot_id: string }
/** Release upgrade: check report and outcome (also stored when the run stopped or failed). */
export interface ReleaseUpgradeData {
  distribution: string;
  from: { version: string; codename: string };
  to: { version: string; codename: string; name: string } | null;
  check_only: boolean;
  ready: boolean;                       // no check reported an error
  phase: string;                        // checks | prepare | switch sources | upgrade | download | offline upgrade | reboot | verify | done
  error: string | null;                 // why the upgrade failed (failed checks: see checks)
  checks: { name: string; status: "ok" | "warning" | "error"; message: string }[];
  repos: ReleaseRepo[];
  upgraded: boolean;                    // upgraded and verified
  rebooted: boolean;
  boot_id: string;
}
export interface ReleaseRepo {
  name: string; file: string; uri: string; suite: string; new_suite: string;
  official: boolean;
  affected: boolean;                    // depends on the release (tested for the target)
  available: boolean;
  error: string | null;
}
export interface LogsData { files: { path: string; exists: boolean; size: number; truncated: boolean; log_file_id: number | null }[] }

export interface ResultPoint<T = unknown> { id: number; collected_at: string; data: T }
// GET /api/servers/:id/results?kind=cpu&limit=200&since=<rfc3339> -> ResultPoint[]  (oldest first, for charts)
// GET /api/servers/:id/packages -> ResultPoint<PackagesData> | null   (latest)

// ---------- Logs ----------
export interface LogFinding { line_no: number; severity: "error" | "warning"; line: string }
export interface LogFile {
  id: number;
  server_id: number;
  path: string;           // remote path, or "journalctl" for the systemd journal
  collected_at: string;
  size_bytes: number;
  truncated: boolean;     // only the tail of the file was transferred
  error_count: number;
  warning_count: number;
}
export interface LogFileDetail extends LogFile { findings: LogFinding[]; content: string }
// GET /api/servers/:id/logs?latest=true -> LogFile[]  (latest=true: only newest per path; default true)
// GET /api/logs/:id -> LogFileDetail

// ---------- Status ----------
export interface Issue {
  severity: "warning" | "critical";
  category: TaskKind | "contact";
  subject?: string | null;              // the entry within the category (mount point, storage, VM, …); null = the category as a whole
  message: string;
  muted: boolean;                       // muted issues do not influence the status color
}

// ---------- Server groups ----------
export interface Group {
  id: number;
  name: string;
  description: string;
  server_ids: number[];
  created_at: string;
  updated_at: string;
}
export interface GroupInput { name: string; description?: string; server_ids?: number[] }  // PUT: omitted server_ids keep members
// GET/POST /api/groups, GET/PUT/DELETE /api/groups/:id (deleting removes the group from task targets)
// POST /api/groups/:id/run  body { task_ids?: number[] } -> { queued: number; servers: number }
//      without task_ids: all enabled monitoring tasks on every enabled member (where they apply)

// ---------- LLM (log analysis) ----------
export interface LlmSettings {
  enabled: boolean;
  provider: "anthropic" | "openai";   // openai = any OpenAI-compatible endpoint (Ollama, vLLM, …)
  base_url: string;                   // "" = default_base_url
  default_base_url: string;
  model: string;                      // default claude-opus-5-5
  has_api_key: boolean;               // the key itself is never returned
  effort: string;                     // Anthropic output_config.effort: "" | low | medium | high | xhigh | max
  max_input_chars: number;            // size limit of the log excerpt per analysis
  max_output_tokens: number;
  timeout_seconds: number;
}
export interface LlmSettingsInput extends Omit<LlmSettings, "default_base_url" | "has_api_key"> {
  api_key?: string | null;            // omitted/null = keep, "" = remove
}
// GET /api/settings/llm -> LlmSettings;  PUT /api/settings/llm body LlmSettingsInput -> LlmSettings
// POST /api/settings/llm/test  body LlmSettingsInput (optional, unsaved values) -> { success: boolean; message: string; latency_ms?: number }
export interface LlmModel { id: string; name: string }
// POST /api/settings/llm/models  body LlmSettingsInput (optional, unsaved values) -> { models: LlmModel[] }   (400 with error message on failure)

// ---------- Muted alarms ----------
export type MuteCategory = TaskKind | "contact" | "*";   // "*" = all alarms of the server
export interface Mute {
  id: number;
  server_id: number;
  category: MuteCategory;
  subject: string;                      // one entry of the category (an issue's subject); "" = the whole category
  muted_until: string | null;           // null = indefinitely
  reason: string;
  created_at: string;
}
export interface MuteInput {
  server_id: number;
  category: MuteCategory;
  subject?: string | null;              // mute only this entry (an issue's subject); omitted / "" = the whole category
  duration_seconds?: number | null;     // null / 0 = indefinitely; muting again replaces the mute
  reason?: string;
}
// GET    /api/mutes?server_id=  -> Mute[]   (active mutes only)
// POST   /api/mutes   body MuteInput -> Mute (201)
// DELETE /api/mutes/:id -> 204

// ---------- Configuration export / import ----------
// The file references objects by name (portable between installations). Collected data is not included.
export interface ConfigFile {
  format: "symoi-config"; format_version: number; app_version: string; exported_at: string | null;
  includes_secrets: boolean;     // passwords, private keys, LLM API key
  settings?: Settings | null; llm?: Record<string, unknown> | null;
  ssh_keys: unknown[]; groups: unknown[]; servers: unknown[]; tasks: unknown[]; mutes: unknown[]; net_analysis: unknown[];
}
// GET  /api/config/export?secrets=true|false -> ConfigFile (download)
// POST /api/config/import  body { config: ConfigFile; mode: "merge" | "replace"; dry_run?: boolean } -> ImportReport
//      merge: create/update by name; replace: also delete what is not in the file (servers incl. their collected data).
//      Validated like the dialogs and applied in one transaction; 400 with the first error otherwise.
export interface ImportCounts { created: number; updated: number; deleted: number }
export interface ImportReport {
  dry_run: boolean; mode: "merge" | "replace";
  changes: Record<"ssh_keys" | "groups" | "servers" | "tasks" | "mutes", ImportCounts>;
  settings_changed: boolean; llm_changed: boolean; warnings: string[];
}

// ---------- Version ----------
export interface VersionInfo { name: string; version: string; commit?: string | null; features?: { custom_playbooks: boolean } }  // commit: git commit of the build, null = unknown
// POST /api/playbooks/check  body { content } -> { ok: boolean; message: string }   (ansible-playbook --syntax-check, runs nothing)
// GET /api/version -> VersionInfo
export interface StatusSummary {
  os: string | null;                    // "Fedora Linux 42"
  cpu_load_per_core: number | null;     // load5 / cpu_count
  mem_used_percent: number | null;
  disk_max_used_percent: number | null;
  io_some_avg60: number | null;         // PSI "some" avg60 (method "psi" only)
  io_pressure_pct: number | null;       // PSI avg60, or iowait % on servers without PSI
  disk_io_max_util: number | null;      // highest disk busy % of the last disk IO sample
  net_max_util: number | null;          // highest link utilization % (interfaces with known speed)
  network_reachable: boolean | null;
  upgradable_count: number | null;
  removable_count: number | null;
  log_errors: number | null;
  log_warnings: number | null;
  log_analysis: "ok" | "warning" | "critical" | null;   // latest LLM log analysis
  containers_running: number | null;    // null = no container engine installed
  containers_total: number | null;
  vms_running: number | null;           // null = libvirt not available
  vms_total: number | null;
  lxc_running: number | null;           // LXC / LXD / Incus containers; null = none installed
  lxc_total: number | null;
  lvm_thin_max_percent: number | null;  // fullest LVM thin pool (data or metadata)
  pve_guests_running: number | null;    // Proxmox VE VMs + containers (no templates)
  pve_guests_total: number | null;
  firewall_states_percent: number | null;   // pf state table usage (pfSense / OPNsense)
  web_running: number | null;           // Apache / nginx running / installed
  web_total: number | null;
  cert_min_days_left: number | null;    // first web server TLS certificate to expire
}
export interface ServerStatus {
  server: Server;
  status: StatusColor;
  issues: Issue[];
  last_contact: string | null;          // last successful run of any task
  summary: StatusSummary;
  mutes: Mute[];                        // active mutes of this server
}
export interface ServerStatusDetail extends ServerStatus {
  latest: Partial<Record<TaskKind, ResultPoint>>;   // newest result per kind; packages data is reduced to { count }
  custom: CustomResult[];                           // newest result per custom task running on the server
}
export interface CustomResult { task_id: number; task_name: string; id: number; collected_at: string; data: Record<string, unknown> }
// GET /api/status            -> ServerStatus[]
// GET /api/servers/:id/status -> ServerStatusDetail

// ---------- Settings ----------
export interface Settings {
  default_interval_seconds: number;   // default 600
  stale_after_seconds: number;        // no successful contact for this long => red (default 1800)
  retention_days: number;             // results/logs older than this are deleted (default 30)
  mac_retention_days: number;         // MAC history not seen for this long is deleted (1–3650, default 90)
  cpu_load_warn: number;              // load5 per core (default 1.0)
  cpu_load_crit: number;              // (default 2.0)
  memory_warn: number;                // percent (85)
  memory_crit: number;                // (95)
  disk_warn: number;                  // percent (80)
  disk_crit: number;                  // (90)
  io_pressure_warn: number;           // percent; PSI "some" avg60 or iowait (10)
  io_pressure_crit: number;           // (25)
  disk_io_warn: number;               // disk busy % (80)
  disk_io_crit: number;               // (95)
  net_util_warn: number;              // network link utilization % (80)
  net_util_crit: number;              // (95)
  timezone: string;                   // "" = browser local time; else IANA name e.g. "UTC", "Europe/Berlin"
  mute_durations_seconds: number[];   // durations offered when muting; 0 = indefinitely ([300, 86400, 604800, 0])
  vuln_min_severity: VulnMinSeverity; // vulnerability filter: list and issues ("high")
  vuln_only_fixable: boolean;         // only vulnerabilities with an available fix (true)
}
// GET /api/settings -> Settings
// PUT /api/settings body Settings -> Settings

// ---------- Network analysis (live capture) ----------
export type NetTool = "auto" | "tshark" | "tcpdump";
export interface NetAnalysisPrefs { server_id: number; filter: string; interface: string; tool: NetTool; updated_at: string }
export interface NetPrefsInput { filter?: string; interface?: string; tool?: NetTool }
export interface NetInterface { name: string; addresses: string[] }        // e.g. { name: "ens3", addresses: ["192.168.1.5/24"] }
export interface NetTools { tshark: boolean; tcpdump: boolean }
export interface NetProbe { interfaces: NetInterface[]; tools: NetTools; error: string | null }
export interface NetCaptureState {
  server_id: number;
  server_name: string;
  tool: string;               // resolved tool: tshark | tcpdump
  interface: string;
  filter: string;
  started_at: string;
}
export interface NetStartItem extends NetPrefsInput { server_id: number }
export interface NetStartResult {
  started: { server_id: number; server_name: string; tool: string }[];
  errors: { server_id: number; error: string }[];
}
/** One capture output line, streamed via /api/net-analysis/stream (SSE). */
export interface NetLine {
  server_id: number;
  server_name: string;
  tool: string;
  err: boolean;               // stderr: banners and errors
  text: string;               // remote packet timestamp already stripped
  ts: string;                 // capture time on the controller clock, RFC3339 ms – the only
                              // timestamp; remote clocks are anchored onto it (see README)
  seq: number;                // global order, used to replay history
}
export type NetEvent =
  | ({ type: "line" } & NetLine)
  | { type: "status"; server_id: number; server_name: string; state: "running" | "stopped" | "error" | "timeout"; detail: string };
// GET  /api/net-analysis/prefs          -> NetAnalysisPrefs[]   (stored settings per server)
// PUT  /api/net-analysis/prefs/:id      body NetPrefsInput -> NetAnalysisPrefs (omitted fields are kept)
// POST /api/net-analysis/probe/:id      -> NetProbe            (interfaces with subnets + available tools, via SSH)
// POST /api/net-analysis/start          body { servers: NetStartItem[] } -> NetStartResult (persists the settings)
// POST /api/net-analysis/stop           body { server_ids: number[] } -> { stopped: number[] }  (empty = all)
// GET  /api/net-analysis/state          -> NetCaptureState[]
// GET  /api/net-analysis/stream         -> SSE stream of NetEvent (history of running captures first)

// ---------- users, login, audit log ----------
export type Role = "viewer" | "operator" | "admin";
// GET /api/auth/me, POST /api/auth/login {username, password}, POST /api/auth/password
export interface Me { id: number; username: string; role: Role; must_change_password: boolean }
export interface User {
  id: number;
  username: string;
  role: Role;
  must_change_password: boolean;
  disabled: boolean;
  created_at: string;
  last_login_at: string | null;
}
// POST /api/users {username, role}, POST /api/users/{id}/reset-password -> one-time password
export interface UserWithPassword { user: User; password: string }
// Notifications (Settings → Notifications, admins only)
export type ChannelKind = "email" | "webhook" | "ntfy" | "gotify";
export type MinSeverity = "warning" | "critical";
export interface NotificationChannel {
  id: number; name: string; kind: ChannelKind; enabled: boolean;
  config: Record<string, unknown>;   // settings without secrets
  secrets_set: string[];             // secret settings that are stored: password | token | authorization
  min_severity: MinSeverity; notify_recovery: boolean;
  repeat_minutes: number | null;     // remind about open issues; null = never
  quiet_start: string | null; quiet_end: string | null;  // "HH:MM", Symoi host time
  created_at: string;
}
/** Create / update. Secrets left out keep their stored value, "" removes them. */
export interface NotificationChannelInput {
  name: string; kind: ChannelKind; enabled: boolean; config: Record<string, unknown>;
  min_severity: MinSeverity; notify_recovery: boolean; repeat_minutes: number | null;
  quiet_start: string | null; quiet_end: string | null;
}
export interface NotificationLogEntry {
  id: number; at: string; channel_id: number | null; channel_name: string; server_id: number | null; server_name: string | null;
  event: "problem" | "recovery" | "reminder" | "test"; title: string; ok: boolean; error: string | null;
}
export interface AuditEntry { id: number; at: string; username: string | null; ip: string | null; action: string; detail: string }

/** GET /api/console/{id} */
export interface ConsoleInfo {
  server_id: number; name: string; target: string;
  /** mosh installed on the Symoi host */
  mosh_local: boolean;
  /** mosh installed on the server (latest package inventory; null = unknown) */
  mosh_remote: boolean | null;
  use_become: boolean; idle_timeout_secs: number;
  /** a switch: plain ssh only (no mosh, no root shell) */
  switch: boolean;
}
