import type { TaskKind } from "../api/types";

/**
 * Capabilities a server detail tab needs (one of them), mirroring the task
 * kinds' `requires` in the backend. Tabs not listed work on every server.
 */
export const TAB_REQUIRES: Record<string, string[]> = {
  io: ["linux"],
  disk_io: ["linux"],
  net_io: ["linux"],
  updates: ["linux"],
  containers: ["docker", "podman"],
  vms: ["libvirt"],
  lxc: ["lxc"],
  lvm: ["lvm"],
  services: ["linux"],
  disk_health: ["linux"],
  proxmox: ["proxmox"],
  pbs: ["pbs"],
  firewall: ["pfsense", "opnsense"],
  web: ["apache", "nginx"],
  snmp: ["snmp"],
  macs: ["snmp", "ssh"],
  hardware: ["ssh"],
  topology: ["ssh"],
};

/** The only tabs of a switch (no shell; data over SNMP and / or the CLI via SSH). */
export const SWITCH_TABS = ["hardware", "snmp", "macs", "topology", "tasks", "runs"];

/** Task kinds whose data a tab shows (to keep tabs with data before detection). */
export const TAB_KINDS: Record<string, TaskKind[]> = {
  io: ["io_pressure"],
  disk_io: ["disk_io"],
  net_io: ["net_io"],
  updates: ["updates", "upgrade", "autoremove", "cleanup"],
  containers: ["containers"],
  vms: ["libvirt"],
  lxc: ["lxc"],
  lvm: ["lvm"],
  services: ["services"],
  disk_health: ["disk_health"],
  vulnerabilities: ["vulnerabilities"],
  proxmox: ["proxmox", "backup_coverage"],
  pbs: ["pbs"],
  firewall: ["pfsense", "opnsense"],
  web: ["webserver"],
  snmp: ["snmp"],
  macs: ["mac_table"],
  hardware: ["net_info"],
  topology: ["net_topology"],
};

/**
 * Whether a tab is shown for a server: with detected capabilities only if the
 * server has one of the required ones; before detection (null) generic and
 * Linux tabs are shown, capability specific ones only when data exists.
 */
export function tabVisible(tab: string, caps: string[] | null | undefined, hasData: (k: TaskKind) => boolean): boolean {
  // switches: their tab set, as far as their access (SSH, SNMP) or existing data allows
  if (caps?.includes("switch")) return SWITCH_TABS.includes(tab) && (!TAB_REQUIRES[tab] || TAB_REQUIRES[tab].some((r) => caps.includes(r)) || (TAB_KINDS[tab] ?? []).some(hasData));
  const req = TAB_REQUIRES[tab];
  if (!req) return true;
  if (caps == null) return (req.length === 1 && req[0] === "linux") || (TAB_KINDS[tab] ?? []).some(hasData);
  return req.some((r) => caps.includes(r));
}
