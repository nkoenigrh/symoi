import { useState } from "react";
import { api } from "../api/client";
import type { DeviceType, DiscoveredDevice, DiscoveryResult, Platform, ServerInput, SshKey } from "../api/types";
import { EmptyState, ErrorBox, Section, Spinner } from "../components/ui";
import { formatDateTime, relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";

const LOGIN_LABEL = (l: DiscoveredDevice["login"]): { label: string; ok: boolean } =>
  l === "ok" ? { label: "logged in", ok: true } : l === "unsupported" ? { label: "platform not supported", ok: false } : { label: "login failed", ok: false };

/** One line of the discovery report: a device that is not yet in Symoi. */
function AddDeviceButton({ d, onAdded }: { d: DiscoveredDevice; onAdded: (name: string) => void }) {
  const [open, setOpen] = useState(false);
  const keys = useAsync(() => api.listSshKeys(), [open]);
  const [form, setForm] = useState<{ name: string; username: string; auth: "password" | "key"; password: string; ssh_key_id: number | null }>({
    name: d.name ?? d.address,
    username: "",
    auth: "password",
    password: "",
    ssh_key_id: null,
  });
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  if (!open)
    return (
      <button className="btn-primary py-1 text-xs" onClick={() => setOpen(true)}>
        Add as device
      </button>
    );
  const submit = async () => {
    setBusy(true);
    setError(null);
    const body: ServerInput = {
      name: form.name,
      hostname: d.address,
      username: form.username,
      auth_method: form.auth,
      device_type: "switch" as DeviceType,
      platform: (d.platform ?? "") as Platform,
      ...(form.auth === "password" ? { password: form.password } : { ssh_key_id: form.ssh_key_id }),
    };
    try {
      await api.createServer(body);
      onAdded(form.name);
      setOpen(false);
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="flex flex-wrap items-center gap-2">
      <input className="input w-36 py-1" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} aria-label="Device name" />
      <input className="input w-28 py-1" placeholder="SSH user" value={form.username} onChange={(e) => setForm({ ...form, username: e.target.value })} aria-label="SSH user" />
      <select className="input w-24 py-1" value={form.auth} onChange={(e) => setForm({ ...form, auth: e.target.value as "password" | "key" })} aria-label="Authentication">
        <option value="password">password</option>
        <option value="key">SSH key</option>
      </select>
      {form.auth === "password" ? (
        <input className="input w-32 py-1" type="password" placeholder="password" value={form.password} onChange={(e) => setForm({ ...form, password: e.target.value })} aria-label="Password" />
      ) : keys.loading ? (
        <Spinner label="" />
      ) : (
        <select
          className="input w-40 py-1"
          value={form.ssh_key_id ?? ""}
          onChange={(e) => setForm({ ...form, ssh_key_id: e.target.value ? Number(e.target.value) : null })}
          aria-label="SSH key"
        >
          <option value="">– select key –</option>
          {(keys.data ?? []).map((k: SshKey) => (
            <option key={k.id} value={k.id}>
              {k.name}
            </option>
          ))}
        </select>
      )}
      <button className="btn-primary py-1 text-xs" disabled={busy || !form.username || (form.auth === "password" ? !form.password : form.ssh_key_id == null)} onClick={() => void submit()}>
        Save
      </button>
      <button className="btn py-1 text-xs" onClick={() => setOpen(false)}>
        Cancel
      </button>
      {error && <span className="text-xs text-red-500">{error}</span>}
    </div>
  );
}

/**
 * The discovery report: found devices (with a one-click add for unknown ones
 * – the user stays in the loop), unmanaged hosts and the crawl settings.
 */
export function DiscoveryReportView({ report, onChanged }: { report: DiscoveryResult; onChanged?: () => void }) {
  const r = report.report;
  const [added, setAdded] = useState<string[]>([]);
  const candidates = r.devices.filter((d) => !d.known && typeof d.login !== "object" && !added.includes(d.address));
  return (
    <div className="space-y-4">
      <Section title={`Discovered devices · ${formatDateTime(r.finished_at)} (by ${report.created_by}, ${relativeTime(r.finished_at)})`}>
        {r.devices.length === 0 ? (
          <EmptyState title="No devices discovered" />
        ) : (
          <div className="overflow-x-auto">
            <table className="table-base">
              <thead>
                <tr>
                  <th>Address</th>
                  <th>Name</th>
                  <th>Platform</th>
                  <th>Login</th>
                  <th>LLDP</th>
                  <th>Found on</th>
                  <th>Neighbors</th>
                  <th></th>
                </tr>
              </thead>
              <tbody>
                {r.devices.map((d) => {
                  const login = LOGIN_LABEL(d.login);
                  return (
                    <tr key={d.address}>
                      <td className="font-mono">{d.address}</td>
                      <td>{d.name ?? "–"}</td>
                      <td>{d.platform ?? "–"}</td>
                      <td>
                        <span className={login.ok ? "text-green-600" : "text-zinc-500"}>{login.label}</span>
                        {typeof d.login === "object" && <span className="block max-w-48 truncate text-xs text-zinc-400" title={d.login.failed}>{d.login.failed}</span>}
                      </td>
                      <td>{d.lldp_enabled == null ? "–" : d.lldp_enabled ? "on" : "off"}</td>
                      <td className="text-xs">{d.via ? `${d.via[0]} · ${d.via[1]}` : "seed"}</td>
                      <td>{d.neighbor_count}</td>
                      <td>
                        {d.known ? (
                          <span className="text-xs text-zinc-500">already a device</span>
                        ) : login.ok ? (
                          <AddDeviceButton d={d} onAdded={() => { setAdded([...added, d.address]); onChanged?.(); }} />
                        ) : null}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
        {candidates.length > 0 && (
          <p className="mt-2 text-xs text-zinc-500">
            {candidates.length} device{candidates.length > 1 ? "s" : ""} not in Symoi yet – review and add {candidates.length > 1 ? "them" : "it"} above. Nothing is added
            automatically.
          </p>
        )}
      </Section>
      <Section title={`Unmanaged hosts (seen as LLDP neighbors, not contacted or no login) · ${r.unmanaged.length}`}>
        {r.unmanaged.length === 0 ? (
          <EmptyState title="No unmanaged hosts" />
        ) : (
          <div className="overflow-x-auto">
            <table className="table-base">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Address</th>
                  <th>Seen on</th>
                  <th>Reason</th>
                </tr>
              </thead>
              <tbody>
                {r.unmanaged.map((u, i) => (
                  <tr key={i}>
                    <td>{u.name}</td>
                    <td className="font-mono">{u.address ?? "–"}</td>
                    <td className="text-xs">
                      {u.via[0]} · {u.via[1]}
                    </td>
                    <td className="text-xs">{u.reason}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Section>
      <Section title="Crawl">
        <p className="text-xs text-zinc-500">
          Seeds: {r.params.seeds.join(", ")} · max depth {r.params.max_depth} · allowed networks:{" "}
          {r.params.allowed_networks.length > 0 ? r.params.allowed_networks.join(", ") : "the /24 of every seed"} · timeout {r.params.timeout_secs} s ·{" "}
          {r.links.length} LLDP links seen · took {Math.max(1, Math.round((new Date(r.finished_at).getTime() - new Date(r.started_at).getTime()) / 1000))} s
        </p>
      </Section>
    </div>
  );
}

export function LatestDiscovery({ onChanged }: { onChanged?: () => void }) {
  const rep = useAsync(() => api.latestDiscovery(), []);
  if (rep.loading) return <Spinner />;
  if (rep.error) return <ErrorBox error={rep.error} onRetry={() => void rep.reload()} />;
  if (!rep.data) return <EmptyState title="No discovery run yet">Start one with Discover in the Network section.</EmptyState>;
  return <DiscoveryReportView report={rep.data} onChanged={onChanged} />;
}
