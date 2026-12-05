import { useState } from "react";
import { Link, useParams, useSearchParams } from "react-router-dom";
import { ArrowLeft, Pencil, RefreshCw, SquareTerminal } from "lucide-react";
import { api, errorMessage } from "../../api/client";
import type { BackupCoverageData, CpuData, DiskData, PbsData, LvmData, IoPressureData, MemoryData, Mute, MuteCategory, NetworkData, OsInfoData, ServerStatusDetail, Settings, StatusColor, UpdatesData } from "../../api/types";
import { ActiveMutes, MuteMenu, UnmuteButton } from "../../components/Mute";
import { useAuth } from "../../components/Auth";
import { RunTasksMenu } from "../../components/RunTasksMenu";
import { MUTE_ALL, findMute, muteDurationLabel, muteLabel } from "../../lib/mute";
import { useAsync } from "../../lib/useAsync";
import { useThresholds } from "../../lib/settings";
import { formatDuration, formatKb, formatMs, formatNumber, formatPercent, relativeTime, formatDateTime } from "../../lib/format";
import { levelToStatus, metricLevel } from "../../lib/status";
import { ErrorBox, IssueList, Section, Spinner, StatTile, StatusBadge, StatusLight, Tabs } from "../../components/ui";
import { useToast } from "../../components/Toast";
import { CpuTab, DiskTab, IO_METHOD_LABELS, IoTab, MemoryTab, NetworkTab } from "./HealthTabs";
import { OsTab, PackagesTab, UpdatesTab } from "./InfoTabs";
import { LogsTab } from "./LogsTab";
import { RunsTab } from "./RunsTab";
import { AnalysisTab } from "./AnalysisTab";
import { DiskIoTab, NetIoTab } from "./IoLoadTabs";
import { ContainersTab, VmsTab } from "./VirtTabs";
import { FirewallTab, ProxmoxTab, WebserverTab } from "./ServiceTabs";
import { PbsTab, pbsTile } from "./BackupTabs";
import { TasksTab } from "./TasksTab";
import { LvmTab, LxcTab } from "./LvmLxcTabs";
import { CustomTab } from "./CustomTab";
import { tabVisible } from "../../lib/tabs";
import { DiskHealthTab, ServicesTab } from "./SystemTabs";
import { VulnerabilitiesTab } from "./VulnerabilitiesTab";
import { SnmpTab } from "./SnmpTab";
import { MacTableTab } from "./MacTableTab";
import { HardwareTab } from "./HardwareTab";
import { TopologyTab } from "./TopologyTab";
import { consoleAvailable } from "../../lib/console";

export type TabId = "overview" | "cpu" | "memory" | "io" | "disk" | "disk_io" | "disk_health" | "network" | "net_io" | "os" | "packages" | "updates" | "vulnerabilities" | "snmp" | "macs" | "hardware" | "topology" | "services" | "containers" | "vms" | "lxc" | "lvm" | "proxmox" | "pbs" | "firewall" | "web" | "custom" | "logs" | "analysis" | "tasks" | "runs";

const TABS: { id: TabId; label: string }[] = [
  { id: "overview", label: "Overview" },
  { id: "cpu", label: "CPU" },
  { id: "memory", label: "Memory" },
  { id: "io", label: "IO pressure" },
  { id: "disk", label: "Disk" },
  { id: "disk_io", label: "Disk IO" },
  { id: "disk_health", label: "Disk health" },
  { id: "network", label: "Network" },
  { id: "net_io", label: "Network IO" },
  { id: "os", label: "OS" },
  { id: "packages", label: "Packages" },
  { id: "updates", label: "Updates" },
  { id: "vulnerabilities", label: "Vulnerabilities" },
  { id: "services", label: "Services" },
  { id: "hardware", label: "Hardware" },
  { id: "snmp", label: "SNMP" },
  { id: "macs", label: "MAC table" },
  { id: "topology", label: "Topology" },
  { id: "containers", label: "Containers" },
  { id: "vms", label: "VMs" },
  { id: "lxc", label: "LXC" },
  { id: "lvm", label: "LVM" },
  { id: "proxmox", label: "Proxmox VE" },
  { id: "pbs", label: "Backup Server" },
  { id: "firewall", label: "Firewall" },
  { id: "web", label: "Web server" },
  { id: "custom", label: "Custom" },
  { id: "logs", label: "Logs" },
  { id: "analysis", label: "Analysis" },
  { id: "tasks", label: "Tasks" },
  { id: "runs", label: "Task runs" },
];

/** Model of a switch: from the CLI (net_info), else SNMP. */
function switchModel(d: ServerStatusDetail): string | null {
  const ni = d.latest.net_info?.data as { model?: string | null } | undefined;
  const sn = d.latest.snmp?.data as { model?: string | null } | undefined;
  return ni?.model ?? sn?.model ?? null;
}

export interface TabProps {
  serverId: number;
  detail: ServerStatusDetail;
  t: Settings;
}

function latestData<T>(d: ServerStatusDetail, kind: keyof ServerStatusDetail["latest"]): { data: T; at: string } | null {
  const p = d.latest[kind];
  return p ? { data: p.data as T, at: p.collected_at } : null;
}

/** Tile color from the (unmuted) issues of these categories. */
function issueStatus(detail: ServerStatusDetail, categories: string[]): StatusColor {
  const own = detail.issues.filter((i) => !i.muted && categories.includes(i.category));
  return own.some((i) => i.severity === "critical") ? "red" : own.length ? "yellow" : "green";
}

function Overview({ detail, t, go, visible }: TabProps & { go: (t: TabId) => void; visible: (t: TabId) => boolean }) {
  const s = detail.summary;
  const cpu = latestData<CpuData>(detail, "cpu");
  const mem = latestData<MemoryData>(detail, "memory");
  const io = latestData<IoPressureData>(detail, "io_pressure");
  const disk = latestData<DiskData>(detail, "disk");
  const net = latestData<NetworkData>(detail, "network");
  const os = latestData<OsInfoData>(detail, "os_info");
  const upd = latestData<UpdatesData>(detail, "updates");
  const pkgCount = (detail.latest.packages?.data as { count?: number } | undefined)?.count;
  const netStatus: StatusColor = s.network_reachable === null ? "unknown" : s.network_reachable ? (net && net.data.packet_loss_percent > 0 ? "yellow" : "green") : "red";
  const updCount = (s.upgradable_count ?? 0) + (s.removable_count ?? 0);
  const at = (x: { at: string } | null) => (x ? `updated ${relativeTime(x.at)}` : "no data yet");

  return (
    <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
      <StatTile
        label="CPU load per core"
        value={formatNumber(s.cpu_load_per_core)}
        sub={cpu ? `load ${cpu.data.load1.toFixed(2)} / ${cpu.data.load5.toFixed(2)} / ${cpu.data.load15.toFixed(2)} · ${cpu.data.cpu_count} CPUs` : at(cpu)}
        status={levelToStatus(metricLevel(s.cpu_load_per_core, t.cpu_load_warn, t.cpu_load_crit))}
        onClick={() => go("cpu")}
      />
      <StatTile
        label="Memory used"
        value={formatPercent(s.mem_used_percent)}
        sub={mem ? `${formatKb(mem.data.mem_total_kb - mem.data.mem_available_kb)} of ${formatKb(mem.data.mem_total_kb)}` : at(mem)}
        status={levelToStatus(metricLevel(s.mem_used_percent, t.memory_warn, t.memory_crit))}
        onClick={() => go("memory")}
      />
      <StatTile
        label="Disk (fullest filesystem)"
        value={formatPercent(s.disk_max_used_percent)}
        sub={disk ? `${disk.data.filesystems.length} filesystems` : at(disk)}
        status={levelToStatus(metricLevel(s.disk_max_used_percent, t.disk_warn, t.disk_crit))}
        onClick={() => go("disk")}
      />
      <StatTile
        label="IO pressure"
        value={io && !io.data.available ? "n/a" : formatPercent(s.io_pressure_pct)}
        sub={io ? (io.data.available ? `via ${IO_METHOD_LABELS[io.data.method] ?? "PSI"} · ${at(io)}` : "no IO pressure interface available") : at(io)}
        status={levelToStatus(metricLevel(s.io_pressure_pct, t.io_pressure_warn, t.io_pressure_crit))}
        onClick={() => go("io")}
      />
      <StatTile
        label="Network"
        value={s.network_reachable === null ? "–" : s.network_reachable ? "Reachable" : "Unreachable"}
        sub={net ? `${net.data.target} · ${formatPercent(net.data.packet_loss_percent, 0)} loss · ${formatMs(net.data.rtt_avg_ms)}` : at(net)}
        status={netStatus}
        onClick={() => go("network")}
      />
      <StatTile
        label="Outstanding updates"
        value={s.upgradable_count === null ? "–" : String(s.upgradable_count)}
        sub={upd ? `${s.removable_count ?? 0} removable · ${upd.data.pkg_mgr}` : at(upd)}
        status={s.upgradable_count === null ? undefined : updCount > 0 ? "yellow" : "green"}
        onClick={() => go("updates")}
      />
      <StatTile
        label="Log findings"
        value={s.log_errors === null ? "–" : `${s.log_errors} err`}
        sub={s.log_warnings === null ? "no logs collected" : `${s.log_warnings} warnings`}
        status={s.log_errors === null ? undefined : s.log_errors > 0 ? "yellow" : "green"}
        onClick={() => go("logs")}
      />
      <StatTile
        label="Operating system"
        value={<span className="text-lg">{s.os ?? "–"}</span>}
        sub={os ? `${os.data.kernel} · up ${formatDuration(os.data.uptime_seconds)}${pkgCount !== undefined ? ` · ${pkgCount} pkgs` : ""}` : at(os)}
        onClick={() => go("os")}
      />
      {visible("lxc") && s.lxc_total !== null && (
        <StatTile
          label="LXC containers"
          value={`${s.lxc_running ?? 0} / ${s.lxc_total}`}
          sub="running"
          status={issueStatus(detail, ["lxc"])}
          onClick={() => go("lxc")}
        />
      )}
      {visible("lvm") && detail.latest.lvm && (
        <StatTile
          label="LVM"
          value={s.lvm_thin_max_percent === null ? `${(detail.latest.lvm.data as LvmData).vgs.length} VG` : formatPercent(s.lvm_thin_max_percent)}
          sub={s.lvm_thin_max_percent === null ? "volume groups" : "fullest thin pool"}
          status={issueStatus(detail, ["lvm"])}
          onClick={() => go("lvm")}
        />
      )}
      {visible("proxmox") && s.pve_guests_total !== null && (
        <StatTile
          label="Proxmox VE guests"
          value={`${s.pve_guests_running ?? 0} / ${s.pve_guests_total}`}
          sub="running VMs and containers"
          status={issueStatus(detail, ["proxmox"])}
          onClick={() => go("proxmox")}
        />
      )}
      {visible("pbs") && detail.latest.pbs && (() => {
        const tile = pbsTile(detail.latest.pbs.data as PbsData);
        return <StatTile label="Backup Server" value={tile.value} sub={tile.sub} status={issueStatus(detail, ["pbs"])} onClick={() => go("pbs")} />;
      })()}
      {visible("proxmox") && detail.latest.backup_coverage && (() => {
        const c = detail.latest.backup_coverage.data as BackupCoverageData;
        const own = c.guests.filter((g) => !c.node || g.node === c.node);
        const okCount = own.filter((g) => g.state === "ok").length;
        const inJob = own.filter((g) => g.jobs.length > 0 && g.state !== "ignored").length;
        return (
          <StatTile label="Backup coverage" value={`${okCount} / ${inJob}`} sub="guests of this node backed up"
            status={issueStatus(detail, ["backup_coverage"])} onClick={() => go("proxmox")} />
        );
      })()}
      {visible("firewall") && (detail.latest.pfsense || detail.latest.opnsense) && (
        <StatTile
          label="Firewall state table"
          value={formatPercent(s.firewall_states_percent)}
          sub={detail.latest.pfsense ? "pfSense" : "OPNsense"}
          status={issueStatus(detail, ["pfsense", "opnsense"])}
          onClick={() => go("firewall")}
        />
      )}
      {visible("web") && s.web_total !== null && s.web_total > 0 && (
        <StatTile
          label="Web servers running"
          value={`${s.web_running ?? 0} / ${s.web_total}`}
          sub={s.cert_min_days_left === null ? "no TLS certificates found" : `first certificate expires in ${s.cert_min_days_left} d`}
          status={issueStatus(detail, ["webserver"])}
          onClick={() => go("web")}
        />
      )}
    </div>
  );
}

export function ServerDetailPage() {
  const { id } = useParams();
  const serverId = Number(id);
  const [params, setParams] = useSearchParams();
  const requested = (TABS.some((x) => x.id === params.get("tab")) ? params.get("tab") : "overview") as TabId;
  const go = (t: TabId) => setParams(t === "overview" ? {} : { tab: t }, { replace: false });
  const res = useAsync(() => api.serverStatus(serverId), [serverId], { refreshMs: 30_000, enabled: Number.isFinite(serverId) });
  const { can } = useAuth();
  const canOperate = can("operator");
  const t = useThresholds();
  const toast = useToast();
  const [muting, setMuting] = useState(false);
  // subject: mute only this entry of the category (e.g. one of several full filesystems)
  const mute = async (category: MuteCategory, seconds: number, subject?: string | null) => {
    setMuting(true);
    try {
      await api.createMute({ server_id: serverId, category, subject: subject || null, duration_seconds: seconds });
      toast.success(`Muted ${muteLabel({ category, subject })}${seconds === 0 ? " indefinitely" : ` for ${muteDurationLabel(seconds)}`}`);
      await res.reload();
    } catch (e) {
      toast.error(errorMessage(e));
    } finally {
      setMuting(false);
    }
  };
  const unmute = async (m: Mute) => {
    setMuting(true);
    try {
      await api.deleteMute(m.id);
      toast.success(`Unmuted ${muteLabel(m)}`);
      await res.reload();
    } catch (e) {
      toast.error(errorMessage(e));
    } finally {
      setMuting(false);
    }
  };

  if (!Number.isFinite(serverId)) return <ErrorBox error="Invalid server id" />;
  if (res.loading) return <Spinner />;
  if (!res.data) return <ErrorBox error={res.error ?? "Not found"} onRetry={() => void res.reload()} />;
  const d = res.data;
  const props: TabProps = { serverId, detail: d, t };
  // tabs for capabilities the server does not have (e.g. Proxmox, firewall, Linux-only data on BSD) are hidden
  const tabs = TABS.filter((x) => (x.id === "custom" ? (d.custom ?? []).length > 0 : tabVisible(x.id, d.server.capabilities, (k) => !!d.latest[k])));
  // switches have no overview tab: the first visible one
  const tab: TabId = tabs.some((x) => x.id === requested) ? requested : tabs.some((x) => x.id === "overview") ? "overview" : tabs[0].id;

  return (
    <div>
      <Link to="/" className="mb-3 inline-flex items-center gap-1 text-sm text-zinc-500 hover:text-zinc-800 dark:hover:text-zinc-200">
        <ArrowLeft className="size-4" /> Status
      </Link>
      <div className="card mb-5 p-4">
        <div className="flex flex-wrap items-start gap-4">
          <StatusLight status={d.status} />
          <div className="min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2">
              <h1 className="text-xl font-semibold tracking-tight">{d.server.name}</h1>
              <StatusBadge status={d.status} />
              {!d.server.enabled && <span className="rounded bg-zinc-200 px-1.5 py-0.5 text-xs text-zinc-600 dark:bg-zinc-800 dark:text-zinc-400">disabled</span>}
            </div>
            <div className="text-sm text-zinc-500 dark:text-zinc-400">
              {d.server.device_type === "switch" ? (
                <>
                  Switch{switchModel(d) ? ` ${switchModel(d)}` : ""} · {d.server.username ? `${d.server.username}@` : ""}{d.server.hostname}
                  {d.server.username ? ` · SSH` : ""}
                  {d.server.snmp ? ` · SNMP v${d.server.snmp.version}` : ""}
                </>
              ) : (
                <>
                  {d.server.username}@{d.server.hostname}:{d.server.port}
                  {d.summary.os ? ` · ${d.summary.os}` : ""}
                </>
              )}
            </div>
            <div className="text-xs text-zinc-500 dark:text-zinc-400" title={formatDateTime(d.last_contact)}>
              Last successful contact: {relativeTime(d.last_contact)}
            </div>
            {d.server.description && <p className="mt-1 text-sm text-zinc-600 dark:text-zinc-300">{d.server.description}</p>}
          </div>
          <div className="flex flex-wrap gap-2">
            <button className="btn-ghost" onClick={() => void res.reload()} disabled={res.refreshing} title="Refresh">
              <RefreshCw className={`size-4 ${res.refreshing ? "animate-spin" : ""}`} />
            </button>
            {can("admin") && (
              <Link className="btn-secondary" to={`/servers?edit=${serverId}`}>
                <Pencil className="size-4" /> Edit
              </Link>
            )}
            {canOperate && !d.mutes.some((m) => m.category === MUTE_ALL) && (
              <MuteMenu label="Mute all alarms" durations={t.mute_durations_seconds} onMute={(s) => void mute(MUTE_ALL, s)} disabled={muting} />
            )}
            {canOperate && consoleAvailable(d.server) && (
              <Link className="btn-secondary" to={`/console/${serverId}`} target="_blank" rel="noopener" title="Open an ssh / mosh console in a new tab">
                <SquareTerminal className="size-4" /> Console
              </Link>
            )}
            {canOperate && (
              <RunTasksMenu target={{ type: "server", server: d.server }} onQueued={() => window.setTimeout(() => void res.reload(), 3000)} />
            )}
          </div>
        </div>
        {(d.issues.length > 0 || d.mutes.length > 0) && (
          <div className="mt-4 space-y-2 border-t border-zinc-100 pt-3 dark:border-zinc-800">
            <IssueList
              issues={d.issues}
              actions={(i) => {
                if (!canOperate) return null;
                const m = findMute(d.mutes, i.category, i.subject);
                if (!m)
                  return (
                    <MuteMenu
                      compact
                      durations={t.mute_durations_seconds}
                      onMute={(s) => void mute(i.category, s, i.subject)}
                      disabled={muting}
                    />
                  );
                // muted through "all alarms": unmuting happens via the chip below
                return m.category === MUTE_ALL ? null : <UnmuteButton onClick={() => void unmute(m)} disabled={muting} />;
              }}
            />
            <ActiveMutes mutes={d.mutes} onUnmute={canOperate ? (m) => void unmute(m) : undefined} busy={muting} />
          </div>
        )}
        {res.error && (
          <div className="mt-3">
            <ErrorBox error={res.error} />
          </div>
        )}
      </div>

      <Tabs tabs={tabs} value={tab} onChange={go} />

      {tab === "overview" && (
        <div className="space-y-5">
          <Overview {...props} go={go} visible={(id) => tabs.some((x) => x.id === id)} />
          <Section title="Recent task runs">
            <RunsTab {...props} limit={10} compact />
          </Section>
        </div>
      )}
      {tab === "cpu" && <CpuTab {...props} />}
      {tab === "memory" && <MemoryTab {...props} />}
      {tab === "io" && <IoTab {...props} />}
      {tab === "disk" && <DiskTab {...props} />}
      {tab === "disk_io" && <DiskIoTab {...props} />}
      {tab === "disk_health" && <DiskHealthTab {...props} />}
      {tab === "network" && <NetworkTab {...props} />}
      {tab === "net_io" && <NetIoTab {...props} />}
      {tab === "os" && <OsTab {...props} />}
      {tab === "packages" && <PackagesTab {...props} />}
      {tab === "updates" && <UpdatesTab {...props} />}
      {tab === "vulnerabilities" && <VulnerabilitiesTab {...props} />}
      {tab === "snmp" && <SnmpTab {...props} />}
      {tab === "macs" && <MacTableTab {...props} />}
      {tab === "topology" && <TopologyTab {...props} />}
      {tab === "hardware" && <HardwareTab {...props} />}
      {tab === "services" && <ServicesTab {...props} />}
      {tab === "containers" && <ContainersTab {...props} />}
      {tab === "vms" && <VmsTab {...props} />}
      {tab === "lxc" && <LxcTab {...props} />}
      {tab === "lvm" && <LvmTab {...props} />}
      {tab === "proxmox" && <ProxmoxTab {...props} />}
      {tab === "pbs" && <PbsTab {...props} />}
      {tab === "firewall" && <FirewallTab {...props} />}
      {tab === "web" && <WebserverTab {...props} />}
      {tab === "custom" && <CustomTab {...props} />}
      {tab === "logs" && <LogsTab {...props} />}
      {tab === "analysis" && <AnalysisTab {...props} />}
      {tab === "tasks" && <TasksTab {...props} />}
      {tab === "runs" && <RunsTab {...props} />}
    </div>
  );
}
