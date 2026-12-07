# Symoi REST API

Base path: `/api`. All bodies are JSON. Timestamps are RFC 3339 strings (UTC).
Errors: non-2xx status with body `{ "error": "human readable message", "code"?: string }`.

**Authentication.** Every endpoint except `GET /health`, `GET /version` and
`POST /auth/login` needs the session cookie `symoi_session` (set by the login;
HttpOnly, SameSite=Strict). Without it: `401 {code: "login_required"}`. Changing
requests (POST/PUT/DELETE) must have a JSON body or the header `X-Symoi: 1`,
otherwise `403 {code: "csrf"}`. Missing role: `403 {code: "forbidden"}`; pending
forced password change: `403 {code: "password_change_required"}` (only
`/auth/me`, `/auth/password`, `/auth/logout` work). Too many failed logins:
`429 {code: "backoff"}` with `Retry-After`. Minimum role per endpoint:
`backend/src/auth.rs::access` – viewers read, operators also run tasks / mute /
network analysis, admins change everything and read SSH keys, LLM settings,
config export, users and the audit log.
In development the Vite dev server proxies `/api` to `http://localhost:8080`.

The TypeScript types below are the contract between backend (Rust/serde) and frontend.

```ts
// ---------- common ----------
export type TaskKind =
  | "cpu" | "memory" | "io_pressure" | "disk" | "disk_io"    // health
  | "network" | "net_io"
  | "os_info" | "packages" | "updates" | "logs"              // status
  | "containers" | "libvirt" | "lxc" | "lvm"
  | "services" | "disk_health"
  | "vulnerabilities"
  | "snmp"                                                   // SNMP from the Symoi host (capability snmp: switches, servers with SNMP)
  | "mac_table"                                              // forwarding table + ARP table → MAC history: SNMP, else the switch CLI (capability snmp or ssh; param mac_source auto|snmp|cli)
  | "net_info"                                               // switch CLI over SSH, read-only show commands (capability ssh; Lenovo CNOS)
  | "net_topology"                                            // LLDP neighbors over the switch CLI (capability ssh; Lenovo CNOS)
  | "proxmox" | "pfsense" | "opnsense" | "webserver"         // only on servers with that capability
  | "upgrade" | "autoremove" | "cleanup" | "reboot"          // maintenance: changes the server
  | "release_upgrade"
  | "pbs"                                                    // Proxmox Backup Server (capability pbs)
  | "backup_coverage"                                        // PVE guests ↔ PBS backups, playbook on stored data, no connection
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

// ---------- Devices (servers and switches; the API keeps the name "servers") ----------
export type AuthMethod = "password" | "key";
export type DeviceType = "server" | "switch";     // switch: SSH (username set), SNMP or both
export type Platform = "" | "fs_fsos" | "lenovo_cnos" | "lenovo_enos" | "generic";   // switch driver hint, "" = detect
export type SnmpVersion = "1" | "2c" | "3";
export type SnmpLevel = "noAuthNoPriv" | "authNoPriv" | "authPriv";
export interface SnmpView {        // stored SNMP access without secrets
  version: SnmpVersion; port: number;                   // port default 161
  community_set: boolean;                               // false: the global default community is used (v1 / v2c)
  user: string; level: SnmpLevel;                       // v3
  auth_protocol: string; auth_password_set: boolean;    // MD5 | SHA | SHA-224 | SHA-256 | SHA-384 | SHA-512
  priv_protocol: string; priv_password_set: boolean;    // DES | AES | AES-192 | AES-256
}
// Secrets (community, passphrases): omitted = keep the stored value, "" = remove it.
// Communities, v3 user names and passphrases: printable ASCII without spaces, quotes and
// backslashes; community 1–64, user 1–32, passphrases 8–64 characters.
export interface SnmpInput {
  enabled: boolean;                // false = SNMP off (a switch without SSH needs SNMP: 400)
  version?: SnmpVersion; port?: number; community?: string;
  user?: string; level?: SnmpLevel; auth_protocol?: string; auth_password?: string; priv_protocol?: string; priv_password?: string;
}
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
  // opnsense, apache, nginx, docker, podman, libvirt, lvm, lxc; null = not detected yet.
  // Derived (never stored from input): switches ["switch", "snmp"?, "ssh"?] ("ssh" when a username is set),
  // "snmp" added when SNMP is configured.
  // Switches only run kinds that require one of their capabilities (snmp).
  capabilities: string[] | null;
  device_type: DeviceType;
  platform: Platform;
  snmp: SnmpView | null;   // null = SNMP off
  created_at: string;
  updated_at: string;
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
  device_type?: DeviceType;    // default "server"; switches: empty username = no SSH (then snmp is required),
                               // a username = SSH access (password auth needs a password)
  platform?: Platform;
  snmp?: SnmpInput;            // on PUT: omitted keeps the SNMP settings
}
// GET    /api/servers           -> Server[]
// POST   /api/servers           body ServerInput -> Server (201)
// GET    /api/servers/:id       -> Server
// PUT    /api/servers/:id       body ServerInput -> Server
// DELETE /api/servers/:id       -> 204 (cascades results/runs/logs)
// POST   /api/servers/:id/test  -> { success: boolean; message: string }  (ansible ping, synchronous;
//        switches: SSH login check (raw, no Python) when a username is set and one SNMP query when
//        SNMP is configured; servers with SNMP: both; message "SSH: … · SNMP …" when both run)
// GET    /api/settings/snmp     -> { community_set: boolean }        (admins; global default community)
// PUT    /api/settings/snmp     body { community?: string } -> { community_set: boolean }  ("" removes, omitted keeps)
// POST   /api/servers/probe     body ServerInput & { server_id?: number } -> ProbeResult
//        connects with the unsaved values (server_id: use that server's stored password if none is given),
//        runs the OS information playbook once and returns the detected capabilities; stores nothing
export interface ProbeResult { success: boolean; message: string; os?: string; hostname?: string; capabilities: string[] | null }
// POST   /api/servers/:id/run   body { task_ids?: number[]; overrides?: RunOverrides } -> { queued: number }
//        without task_ids: all enabled monitoring tasks of the server (never maintenance or analyze tasks);
//        with task_ids: exactly these tasks (each must be assigned to the server; 400 otherwise)
// RunOverrides: parameter values for this run only (the stored task is not changed), e.g.
//        { "check_only": false } for "Upgrade to next release". Only parameters a selected task
//        allows per run (release_upgrade: check_only) – any other key is a 400; values are validated.
export type RunOverrides = Record<string, unknown>;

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
// POST   /api/tasks/:id/run  body { server_id?: number | null; overrides?: RunOverrides } -> { queued: number }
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
// systemd units (services.yml)
export interface FailedUnit { unit: string; load: string; active: string; sub: string; description: string; ignored: boolean }
export interface RequiredUnit { unit: string; load: string; active: string; sub: string; enabled: string | null; result: string | null; description: string }
export interface ServicesData { available: boolean; error: string | null; system_state: string | null; failed: FailedUnit[]; required: RequiredUnit[] }
// disk health (disk_health.yml): smartctl -j, /proc/mdstat, zpool list
export interface SmartDisk {
  name: string;                    // unique; "/dev/bus/0 [megaraid_disk_00]" for disks behind a RAID controller
  device_type: string | null;      // smartctl -d type: sat, nvme, megaraid,0, …
  protocol: string | null; model: string | null; serial: string | null; capacity_bytes: number | null;
  smart_available: boolean; passed: boolean | null; temperature_c: number | null; power_on_hours: number | null;
  reallocated: number | null; pending: number | null; offline_uncorrectable: number | null; crc_errors: number | null;  // ATA attributes 5/197/198/199
  nvme_critical_warning: number | null; percentage_used: number | null; available_spare: number | null;
  available_spare_threshold: number | null; media_errors: number | null; grown_defects: number | null;  // grown defects: SCSI
  error: string | null;
}
export interface MdArray {
  name: string; state: string; level: string | null; devices: string[]; failed_devices: string[];
  raid_disks: number | null; active_disks: number | null; status: string | null;  // "UU_"
  degraded: boolean; sync_action: string | null; sync_progress: number | null;
}
export interface ZPool { name: string; health: string; size_bytes: number; alloc_bytes: number; free_bytes: number; capacity_percent: number; fragmentation_percent: number | null }
export interface DiskHealthData { smartctl: boolean; error: string | null; temp_warn_c: number; temp_crit_c: number; disks: SmartDisk[]; md: MdArray[]; zpools: ZPool[] }
// snmp (snmp.yml from the Symoi host with the net-snmp tools; vendor / model / platform by src/snmp.rs)
export interface SnmpInterface {
  index: number; name: string; descr: string; alias: string;   // name = ifName (else ifDescr), alias = ifAlias
  if_type: number | null;                                       // IANAifType (6 = Ethernet, 24 = loopback, 136 = VLAN …)
  admin: string; oper: string;                                  // up | down | testing | unknown | dormant | notPresent | lowerLayerDown
  speed_mbps: number | null; mtu: number | null; mac: string | null;
  in_octets: number | null; out_octets: number | null;          // 64-bit counters where available (not v1)
  in_errors: number | null; out_errors: number | null; in_discards: number | null; out_discards: number | null;
}
export interface SnmpData {
  available: boolean; error: string | null; version: "1" | "2c" | "3" | null;
  system: { descr: string; object_id: string; uptime_seconds: number | null; contact: string; name: string; location: string };
  vendor: string | null; model: string | null; os_version: string | null;   // from sysObjectID / sysDescr (FS, Lenovo, …)
  platform: "fs_fsos" | "lenovo_cnos" | "lenovo_enos" | null;
  interfaces: SnmpInterface[]; watch_ports: string[];
}
// mac_table (mac_table.yml + backend normalization; every successful run also updates the MAC history)
export interface MacEntry { mac: string; vlan: number | null; bridge_port: number | null; if_index: number | null; port: string; status: string }   // CLI: no bridge port / ifIndex, status dynamic|static
export interface ArpEntry { ip: string; mac: string; if_index: number | null; interface: string | null }   // CLI: interface name
export interface MacTableData {
  available: boolean; error: string | null; version: "1" | "2c" | "3" | null;
  source: "q-bridge" | "bridge" | "cli" | null;   // null: no forwarding table
  entries: MacEntry[];                    // own MACs (self), invalid, bridge port 0 and multicast left out; lower-case MACs
  arp: ArpEntry[];
}
// net_info (net_info.yml, switch CLI over SSH; issues category "hardware": PSU not "Normal ON" critical,
// fan 0 RPM warning, temperature "Warning" warning / other non-OK critical; not available → warning)
export interface NetInfoData {
  available: boolean; platform: "lenovo_cnos" | null; error: string | null;
  model: string | null; description: string | null; os_version: string | null; bootloader_version: string | null;
  device_name: string | null; cpu: string | null; memory_mb: number | null; uptime_seconds: number | null; last_reset: string | null;
  mtm: string | null; serial: string | null;
  power_supplies: { id: number; name: string; manufacturer: string | null; model: string | null; serial: string | null; state: string; ok: boolean }[];
  fans: { module: number; id: number; name: string; airflow: string; speed_pct: number | null; rpm: number | null; ok: boolean }[];
  temperatures: { id: number; name: string; celsius: number | null; state: string; ok: boolean }[];
  ports: { port: string; name: string; status: string; vlan: string; duplex: string; speed: string }[];
}
// net_topology (net_topology.yml, switch CLI over SSH; issues category "topology": LLDP off → warning,
// not available → warning; neighbors of all devices together form the topology, GET /api/topology)
export interface LldpNeighbor {
  local_port: string;              // port on this device
  device_id: string;               // neighbor's system name (Device ID)
  port_id: string;                 // port on the neighbor
  hold_time: number | null;        // seconds
  capabilities: string;            // raw letters, e.g. "PBR" (R Router, B Bridge, W WLAN AP, S Station, …)
  chassis_id: string | null;       // detail view (often a management address or a MAC)
  mgmt_addresses: string[];        // detail view; what the discovery crawls to
  system_description: string | null; // detail view (platform hint)
}
export interface NetTopologyData {
  available: boolean; platform: "lenovo_cnos" | null; error: string | null;
  lldp_enabled: boolean;
  device_name: string | null;      // "show version" (identity in the graph)
  neighbors: LldpNeighbor[];       // natural port order, deduped (local port + device)
}
// vulnerabilities (vulnerabilities.yml + backend normalization, src/vulns.rs)
export type VulnSeverity = "critical" | "high" | "medium" | "low" | "unknown";
export type VulnMinSeverity = "critical" | "high" | "medium" | "low" | "all";
export interface Vulnerability {
  id: string; aliases: string[];   // id: CVE, DSA-…, UBUNTU-CVE-…, VuXML-…; aliases: CVE ids
  package: string; binaries: string[];
  installed: string | null; fixed: string | null;   // fixed null = no fix yet
  summary: string | null; url: string | null;
  rating: string | null;           // distribution rating (Debian urgency, Ubuntu priority, Red Hat severity)
  cvss: string[]; cvss_score: number | null;        // CVSS v3 base score computed from the vector
  severity: VulnSeverity;          // rating wins, else CVSS (>= 9 critical, >= 7 high, >= 4 medium, > 0 low)
}
export interface VulnerabilitiesData {
  available: boolean; source: "osv" | "dnf" | "pkg" | null; ecosystem: string | null; error: string | null;
  checked_packages: number; not_covered: string[]; vulns: Vulnerability[];
  filter: { min_severity: VulnMinSeverity | null; only_fixable: boolean | null };   // task override, null = global
}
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
  backups: PveBackup[];
  // backup configuration (missing in data of older versions)
  pbs_storages?: { name: string; server: string; datastore: string; namespace: string; fingerprint: string | null; username: string | null; disabled: boolean }[];
  backup_jobs?: { id: string; comment: string | null; enabled: boolean; schedule: string | null; storage: string | null;
                  next_run: number | null; notes_template: string | null; guests: number[]; error: string | null }[];   // guests: resolved by PVE
  not_backed_up?: { vmid: number; name: string; kind: string }[];          // last vzdump jobs of this node, newest first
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
// Proxmox Backup Server (unix times). Flags (stale, full_soon, gc_too_old, ignored) are computed with the task parameters.
export interface PbsData {
  available: boolean; error: string | null; version: string | null;
  hostname: string; addresses: string[];
  fingerprint: string | null;    // sha256 of the API certificate, lowercase – matches the PVE storage fingerprint
  subscription: string | null;
  datastores: { name: string; path: string; total_bytes: number | null; used_bytes: number | null; avail_bytes: number | null;
    estimated_full: number | null; full_soon: boolean; maintenance: string | null; mount_status: string | null; error: string | null;
    gc_state: string | null; gc_last_run: number | null; gc_next_run: number | null; gc_schedule: string | null;
    gc_removed_bytes: number | null; gc_pending_bytes: number | null; gc_too_old: boolean;
    snapshots: number; unverified: number; verify_failed: number; has_verify_job: boolean; verify_new: boolean }[];
  jobs: { kind: "verify" | "sync" | "prune"; id: string; store: string; schedule: string | null; disabled: boolean;
    last_run_end: number | null; last_run_state: string | null; next_run: number | null; comment: string | null }[];
  groups: { store: string; ns: string; kind: string; id: string; count: number; last_backup: number | null; size_bytes: number | null;
    comment: string | null; owner: string | null; verify_state: "ok" | "failed" | null; verify_failed: number; unverified: number;
    stale: boolean; ignored: boolean }[];
  failed_tasks: { worker_type: string; worker_id: string | null; status: string; starttime: number | null; endtime: number | null; upid: string }[];
  stale_backup_hours: number; check_verify: boolean;
}
// result of "Backup coverage" (stored on the Proxmox VE server)
export interface BackupCoverageData {
  node: string | null; cluster_name: string | null; error: string | null; max_age_hours: number; report_not_in_job: boolean;
  storages: { storage: string; server: string; datastore: string; namespace: string; pbs_server_id: number | null;
    pbs_server: string | null; matched_by: "fingerprint" | "address" | "hostname" | null; datastore_found: boolean }[];
  guests: { vmid: number; name: string; kind: "qemu" | "lxc"; node: string; template: boolean; jobs: string[];
    state: "ok" | "missing" | "stale" | "name_mismatch" | "not_in_job" | "unmonitored" | "other_storage" | "ignored";
    message: string;
    targets: { storage: string; pbs_server: string | null; datastore: string; namespace: string; group: string; state: string;
      last_backup: number | null; count: number; comment: string | null; verify_state: string | null }[] }[];
  orphans: { pbs_server: string; datastore: string; namespace: string; group: string; last_backup: number | null;
    count: number; comment: string | null; size_bytes: number | null }[];   // groups without a guest of the cluster
}
// result of "Upgrade to next release" (also stored when the run failed: blocked checks, failed upgrade)
export interface ReleaseUpgradeData {
  distribution: string;                          // Fedora | Debian | Ubuntu | …
  from: { version: string; codename: string };
  to: { version: string; codename: string; name: string } | null;   // null: target not determined
  check_only: boolean;
  ready: boolean;                                // no check reported an error
  phase: string;                                 // checks, prepare, switch sources, upgrade, download, offline upgrade, reboot, verify, done
  error: string | null;                          // why the upgrade failed (blocked checks: see checks)
  checks: { name: string; status: "ok" | "warning" | "error"; message: string }[];   // error = blocks the upgrade
  repos: ReleaseRepo[];
  upgraded: boolean;
  rebooted: boolean;
  boot_id: string;
}
export interface ReleaseRepo {
  name: string;          // host (apt) or repository id (dnf)
  file: string;          // sources file (apt)
  uri: string; suite: string; new_suite: string;
  official: boolean;     // distribution's own repository
  affected: boolean;     // depends on the release (tested for the target)
  available: boolean;    // exists for the target release
  error: string | null;
}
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
export interface LogsData { files: { path: string; exists: boolean; size: number; truncated: boolean; log_file_id: number | null; error: string | null; error_count: number; warning_count: number }[] }

export interface ResultPoint<T = unknown> { id: number; collected_at: string; data: T }
// GET /api/servers/:id/results?kind=cpu&limit=200&since=<rfc3339> -> ResultPoint[]  (oldest first, for charts; limit <= 20000)
// GET /api/servers/:id/packages -> ResultPoint<PackagesData> | null   (latest)

// ---------- MAC history / MAC trace (viewers) ----------
export interface MacSighting {
  server_id: number; server_name: string; port: string; if_index: number | null; vlan: number | null;
  first_seen: string; last_seen: string;
  current: boolean;      // seen by the device's latest successful mac_table run
  port_macs: number;     // MACs currently on that port (many = uplink)
  access: boolean;       // current sighting on the port with the fewest MACs = likely access port
}
export interface MacIpSighting { ip: string; server_id: number; server_name: string; first_seen: string; last_seen: string }
export interface MacOwner { server_id: number; server_name: string; interface: string }   // from the latest snmp results
export interface TracedMac { mac: string; last_seen: string | null; owners: MacOwner[]; ips: MacIpSighting[]; sightings: MacSighting[] }
export interface MacTrace { query: string; kind: "mac" | "mac_part" | "ip"; truncated: boolean; macs: TracedMac[] }
// GET /api/mac-trace?q=<aa:bb:cc:dd:ee:ff | aa-bb-… | aabb.ccdd.eeff | 4–11 hex digits | IPv4> -> MacTrace
//   400 for anything else; at most 50 MACs (truncated); sightings: access port first, then current, then newest
export interface MacHistoryRow { mac: string; port: string; if_index: number | null; vlan: number | null; first_seen: string; last_seen: string; current: boolean; ips: string[] }
// GET /api/servers/:id/mac-history -> { collected_at: string | null; truncated: boolean; rows: MacHistoryRow[] }
//   current rows first (by port), then newest; at most 5000 rows; 404 unknown device

// ---------- Topology ----------
// GET /api/topology -> Topology (viewer): the graph built from the latest net_topology result of every
//   enabled device. A neighbor matches a device by its LLDP system name (device_name / server name) or
//   its announced management address (the device's address); everything else is an unmanaged node.
export interface TopologyNode {
  id: string;                      // "d<server id>" | "u:<lldp system name>"
  label: string;
  kind: "device" | "unmanaged";
  server_id: number | null;
  address: string | null;          // unmanaged: announced management address, if any
}
export interface TopologyEdge {
  a: string; a_port: string;       // node ids + the port on that node
  b: string; b_port: string;
  both_seen: boolean;              // false: seen from one side only (dashed in the graph)
}
export interface Topology { nodes: TopologyNode[]; edges: TopologyEdge[] }
// POST /api/topology/discover (operator) -> DiscoveryResult; body:
//   { seeds: number[], max_depth?: 1–10 (default 5), allowed_networks?: string[] (CIDR; default: the /24
//     of every seed address), timeout_secs?: 5–120 (default 30) }
//   Crawls the network from the seed switches along LLDP neighbors: every hop runs net_topology.yml
//   (read-only show commands) on the new hosts, logging in with the credentials of the device the
//   neighbor was found on. Only addresses inside the allowed networks are contacted. The request
//   returns when the crawl is done (minutes with many hops); the report is also stored (latest only).
// GET /api/topology/discovery (viewer) -> DiscoveryResult | null (the latest stored report)
export type LoginState = "ok" | "unsupported" | { failed: string };
export interface DiscoveredDevice {
  address: string;
  name: string | null;             // device name from "show version" / LLDP system name
  platform: string | null;
  login: LoginState;               // "unsupported": logged in, platform not supported by the CLI yet
  lldp_enabled: boolean | null;
  known: boolean;                  // already a Symoi device with this address
  via: [string, string] | null;    // (address, local port) of the device it was found on; null = seed
  neighbor_count: number;
}
export interface UnmanagedHost { name: string; address: string | null; via: [string, string]; reason: string }
export interface DiscoveredLink { from: string; from_port: string; to: string; to_address: string | null; to_port: string }
export interface DiscoveryParams { seeds: number[]; max_depth: number; allowed_networks: string[]; timeout_secs: number }
export interface DiscoveryReport {
  started_at: string; finished_at: string;
  params: DiscoveryParams;
  devices: DiscoveredDevice[];     // seeds and crawled devices, in contact order
  unmanaged: UnmanagedHost[];      // LLDP neighbors not contacted (no address, outside the networks) or login failed
  links: DiscoveredLink[];         // as seen from the crawled devices
}
export interface DiscoveryResult { created_by: string; report: DiscoveryReport }
// Discovered devices are never added automatically: the report is shown with an *Add as device*
// button (POST /api/servers with the found address, platform and chosen credentials).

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
  subject: string | null;               // the entry within the category (mount point, storage, VM, …); null = the category as a whole
  message: string;
  muted: boolean;                       // muted issues do not influence the status color
}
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
// POST /api/groups/:id/run  body { task_ids?: number[]; overrides?: RunOverrides } -> { queued: number; servers: number }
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
  subject?: string | null;              // mute only this entry (an issue's subject); omitted / "" = the whole category; not with "*"
  duration_seconds?: number | null;     // null / 0 = indefinitely; muting the same category + subject again replaces the mute
  reason?: string;
}
// GET    /api/mutes?server_id=  -> Mute[]   (active mutes only; expired mutes are ignored and cleaned up hourly)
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
export interface VersionInfo { name: string; version: string; features?: { custom_playbooks: boolean } }
// POST /api/playbooks/check  body { content } -> { ok: boolean; message: string }   (ansible-playbook --syntax-check, runs nothing)
// GET /api/version -> VersionInfo      (also included in GET /api/health)

// ---------- Settings ----------
export interface Settings {
  default_interval_seconds: number;   // default 600
  stale_after_seconds: number;        // no successful contact for this long => red (default 1800)
  retention_days: number;             // results/logs older than this are deleted (default 30)
  mac_retention_days: number;         // MAC history (MAC trace) not seen for this long is deleted (1–3650, default 90)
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
  mute_durations_seconds: number[];
  vuln_min_severity: "critical" | "high" | "medium" | "low" | "all";   // vulnerability filter ("high")
  vuln_only_fixable: boolean;                                          // only with an available fix (true)   // durations offered when muting; 0 = indefinitely ([300, 86400, 604800, 0])
}
// GET /api/settings -> Settings
// PUT /api/settings body Settings -> Settings
```

## Console (ssh / mosh in the browser)

Operators and admins. The WebSocket bridges a pseudo terminal running `ssh` or
`mosh` with the server's stored credentials. Requests with an `Origin` header whose
host differs from `Host` / `X-Forwarded-Host` are refused (403). Opening and closing
are audited (`console_opened`, `console_closed`). Idle timeout 30 minutes, at most
32 sessions (409 when exceeded).

```ts
export interface ConsoleInfo {
  server_id: number; name: string; target: string;   // "user@host:port"
  mosh_local: boolean;                               // mosh installed on the Symoi host
  mosh_remote: boolean | null;                       // mosh in the server's package inventory (null = unknown)
  use_become: boolean; idle_timeout_secs: number;
  switch: boolean;                                   // a switch: plain ssh only (no mosh, no root shell)
}
// GET /api/console/:id -> ConsoleInfo   (400 for a switch without SSH access)
// GET /api/console/:id/ws?mode=ssh|mosh&root=true|false&cols=80&rows=24   (WebSocket upgrade)
//   400 bad mode / mosh missing on the host / unsafe host or user name, 404 unknown server
//   400 also for a switch without SSH access, and for mosh / root on a switch (plain ssh only)
//   client -> server: binary frames = terminal input
//                     text {"type":"resize","cols":120,"rows":40} | {"type":"input","data":"ls\r"}
//   server -> client: binary frames = terminal output
//                     text {"type":"exit","code":0|null} (then close) | {"type":"error","message":"..."}
```

## Network analysis (live capture)

Runs tshark (Wireshark's CLI) or tcpdump on one or more of the defined
servers over SSH and streams the output live to the browser. tshark/tcpdump
need root on the server – set "use sudo" on servers whose login user is not
root. Password authentication additionally requires `sshpass` on the
controller (like Ansible). Captures auto-stop after 15 minutes.

```typescript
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
```

* `filter` is a capture filter (BPF) executed on the server, e.g. `port 443` –
  it is single-quoted, so no shell metacharacters can escape.
* Starting a server that is already capturing restarts it with the new
  settings (the UI does this automatically when the filter, interface or
  tool of a running capture is changed).
* Time synchronization: every line carries exactly one absolute timestamp –
  the packet's capture time on the controller clock. The remote timestamp
  printed by tcpdump/tshark is stripped and only used to anchor a constant
  per-capture offset to the controller clock (see README, "Network
  Analysis – time synchronization"), because server clocks can run fast or
  slow and live in other time zones.
* Interfaces are detected with `ip -o addr show` (Linux) or `ifconfig -a`
  (BSD systems such as pfSense / OPNsense).


## Status rules

* `unknown` – server never contacted successfully (or disabled).
* `red` – any critical issue: no successful contact within `stale_after_seconds`
  (or the latest run of a health task failed), CPU/memory/disk/IO above the
  critical threshold, network target unreachable or port closed.
* `yellow` – any warning: thresholds above warn level, packet loss, upgradable
  or removable packages, errors found in log files.
* `green` – otherwise.
* Disk IO load: a disk busier than `disk_io_warn` / `disk_io_crit` percent; network
  interface load: link utilization above `net_util_warn` / `net_util_crit` (only interfaces
  that report a link speed) and any interface errors during the sample (warning).
* Containers: unhealthy / restarting / dead containers and engine errors (warning).
  libvirt: crashed VM (critical), paused VM, autostart VM not running, inactive storage pool,
  pool usage above the disk thresholds, inactive autostart network.
* LVM (`lvm`): partial VG / missing PV, invalid snapshot, LV health partial / failed / needs
  repair, thin pool data or metadata above `disk_crit` (critical); thin pool or snapshot usage
  above `disk_warn`, other health flags, lvm errors (warning).
* Systemd services (`services`, subject = unit): a required unit that is not installed, masked or
  not active (critical); any other failed unit that is not ignored (warning).
* Disk health (`disk_health`): SMART failed, NVMe critical warning, pending or uncorrectable
  sectors, spare at or below the threshold, 100 % endurance used, temperature ≥ `temp_crit_c`,
  degraded or inactive md array, ZFS pool not ONLINE, pool capacity above `disk_crit` (critical);
  reallocated sectors, media errors, grown defects, CRC errors, ≥ 90 % endurance used,
  temperature ≥ `temp_warn_c`, md resync / recovery / reshape, pool capacity above `disk_warn`
  (warning).
* Vulnerabilities (`vulnerabilities`, subject = package): entries the filter admits (global
  `vuln_min_severity` / `vuln_only_fixable`, overridable by the task's `min_severity` /
  `only_fixable`), one issue per package – critical when one of them is critical / high and has a
  fix, otherwise warning; a failed check (OSV.dev unreachable, dnf error) is a warning; a check
  that cannot run here (OSV off, no ecosystem) is no issue.
* SNMP (`snmp`): no SNMP response or no credentials – critical when SNMP is the only data source
  (switches), otherwise warning; a watched port (`watch_ports`, subject = port) that is not up or
  not found (warning).
* LXC (`lxc`): container in an error state (critical); autostart container not running,
  frozen container, manager error (warning).
* Proxmox VE (`proxmox`): cluster without quorum or offline node (critical), storage not
  `available`, storage usage above the disk thresholds, failed last backup job (newest finished
  vzdump task of the node), pvesh errors (warning).
* pfSense / OPNsense (`pfsense` / `opnsense`): packet filter disabled or gateway down
  (critical); state table usage above the disk thresholds; gateway with loss/delay status,
  CARP VIP in INIT state, pfSense service not running (warning).
* Web server (`webserver`): Apache/nginx enabled at boot but not running (critical), failed
  configuration test (warning), TLS certificate expired or expiring in < 7 days (critical),
  < 30 days (warning); 5xx responses in an access log ≥ 25 % (critical) / ≥ 5 % (warning)
  of at least 50 analyzed requests.
* Capabilities: data and failed runs of task kinds the server does not support (according
  to its latest detected `capabilities`, e.g. nginx removed) are ignored.
* Proxmox Backup Server (`pbs`): datastore not available (critical), in maintenance, above the
  disk thresholds (subject `datastore <name>`); estimated full within `full_warn_days` or already
  (`forecast <name>`); GC failed / too old (`gc <name>`); snapshots without verify job
  (`verify <store>`); failed verify job (critical) / sync / prune job (`<kind> <id>`); newest
  snapshot of a group failed verification (critical) or outdated (`group <store>[/<ns>]/<type>/<id>`);
  failed backup tasks of the last 24 h, per task type (`task <type>`).
* Backup coverage (`backup_coverage`, subject `guest <vmid>`, only guests on the node of the
  server): no backup on the PBS (critical), outdated backup, snapshot of another guest (VMID
  reused?), guest in no backup job (warning; not for templates).
* Upgrade to next release (`release_upgrade`, subject `check`): the latest check-only run
  found errors that block the upgrade (warning).
* After an "Update server" run that needs a reboot, a warning (`upgrade`) is shown until
  `os_info` reports a different `boot_id`.

Muted issues are still returned with `muted: true` but are ignored when computing the
color. An issue is muted by a mute of exactly its entry (same `category` and `subject`,
e.g. `disk` + `/backup` – other full filesystems stay active), of its whole category
(`subject` ""), or by `*` (all alarms of the server).

## Login, users, audit log

```ts
export type Role = "viewer" | "operator" | "admin";
export interface Me { id: number; username: string; role: Role; must_change_password: boolean }
// POST /api/auth/login     {username, password}                 -> Me + Set-Cookie (public)
// POST /api/auth/logout                                          -> 204, cookie cleared
// GET  /api/auth/me                                              -> Me
// POST /api/auth/password  {current_password, new_password}     -> Me (ends the user's other sessions)

export interface User {
  id: number; username: string; role: Role; must_change_password: boolean;
  disabled: boolean; created_at: string; last_login_at: string | null;
}
// admin:
// GET    /api/users                                  -> User[]
// POST   /api/users {username, role}                 -> 201 {user: User, password: string}  (one-time password)
// PUT    /api/users/{id} {role?, disabled?}          -> User   (ends the user's sessions; 409 for the last admin / own account)
// POST   /api/users/{id}/reset-password              -> {user: User, password: string}
// DELETE /api/users/{id}                             -> 204    (409 for the last admin / own account)

export interface AuditEntry { id: number; at: string; username: string | null; ip: string | null; action: string; detail: string }
// GET /api/audit?limit=200 (admin)                   -> AuditEntry[] (newest first)
// actions: login, login_failed (detail = attempted user name), logout, password_changed,
//          password_reset, user_created, user_changed, user_deleted, user_set
```

`TaskRun.triggered_by`: user who started the run, `null` = scheduler / automatic follow-up.

## Notifications (admin only)

```ts
export type ChannelKind = "email" | "webhook" | "ntfy" | "gotify";
export interface NotificationChannel {
  id: number; name: string; kind: ChannelKind; enabled: boolean;
  config: Record<string, unknown>;   // without secrets, see below
  secrets_set: string[];             // secret settings that are stored
  min_severity: "warning" | "critical"; notify_recovery: boolean;
  repeat_minutes: number | null;     // 5–10080; null = no reminders
  quiet_start: string | null; quiet_end: string | null;  // "HH:MM" (Symoi host time), both or none
  created_at: string;
}
// config per kind (secrets marked *):
//   email:   {host, port?, security: "starttls"|"tls"|"none", username?, password*?, from, to: string[]}
//   webhook: {url, authorization*?}           // value of the Authorization header
//   ntfy:    {server = "https://ntfy.sh", topic, token*?}
//   gotify:  {url, token*}
// A secret left out (or null) keeps the stored value, "" removes it.
// GET    /api/notifications/channels               -> NotificationChannel[]
// POST   /api/notifications/channels  {name, kind, enabled?, config, min_severity?, notify_recovery?,
//                                       repeat_minutes?, quiet_start?, quiet_end?}   -> 201 NotificationChannel
// PUT    /api/notifications/channels/{id}  (same body)  -> NotificationChannel (resets what the channel reported)
// DELETE /api/notifications/channels/{id}           -> 204 (log entries stay)
// POST   /api/notifications/channels/{id}/test      -> {ok: boolean, error: string | null}

export interface NotificationLogEntry {
  id: number; at: string; channel_id: number | null; channel_name: string; server_id: number | null; server_name: string | null;
  event: "problem" | "recovery" | "reminder" | "test"; title: string; ok: boolean; error: string | null;
}
// GET /api/notifications/log?limit=50&channel_id=   -> NotificationLogEntry[] (newest first, limit ≤ 1000)
// audit actions: notification_channel_created / _updated / _deleted
```

Webhook body (POST, `application/json`):

```ts
interface NotificationEvent {
  event: "problem" | "recovery" | "reminder" | "test";
  server_id: number | null; server: string;
  status: StatusColor;                       // of the server
  severity: "warning" | "critical" | null;   // highest open issue; null for recovery / test
  title: string; text: string;               // the same texts email / ntfy / Gotify get
  issues: NotifiedIssue[];                   // open issues at or above the channel's minimum severity
  new_issues: NotifiedIssue[]; resolved_issues: NotifiedIssue[];
  at: string;
}
interface NotifiedIssue { severity: "warning" | "critical"; category: string; subject: string | null; message: string }
```

ntfy gets `{topic, title, message, priority (4 critical, else 3), tags}` at the server root; Gotify
`{title, message, priority (8 critical, 5 warning, 4 else)}` at `/message` with `X-Gotify-Key`.

