import { useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api/client";
import type { DiscoveryResult, Server } from "../api/types";
import { EmptyState, ErrorBox, PageHeader, Section, Spinner } from "../components/ui";
import { useAsync } from "../lib/useAsync";
import { DiscoveryReportView } from "./DiscoveryReportView";

/**
 * The discovery dialog (Network → Discover): pick the seed switches and the
 * limits, then crawl the network along LLDP neighbors. The crawl only reads
 * (show commands); found devices are reviewed and added by the user.
 */
export function DiscoverPage() {
  const servers = useAsync(() => api.listServers(), []);
  // seeds must be switches with an SSH login
  const switches = ((servers.data ?? []) as Server[]).filter((s) => s.device_type === "switch" && s.username);
  const [seeds, setSeeds] = useState<number[]>([]);
  const [maxDepth, setMaxDepth] = useState(5);
  const [networks, setNetworks] = useState("");
  const [timeout_, setTimeout_] = useState(30);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<DiscoveryResult | null>(null);

  const run = async () => {
    setBusy(true);
    setError(null);
    try {
      setResult(
        await api.discover({
          seeds,
          max_depth: maxDepth,
          allowed_networks: networks
            .split(/[,\s]+/)
            .map((s) => s.trim())
            .filter(Boolean),
          timeout_secs: timeout_,
        }),
      );
    } catch (e) {
      setError(String(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div>
      <PageHeader title="Discover" subtitle="Crawl the network from seed switches along LLDP neighbors" />
      <div className="space-y-4">
        <Section title="Discovery">
          {servers.loading ? (
            <Spinner />
          ) : servers.error ? (
            <ErrorBox error={servers.error} onRetry={() => void servers.reload()} />
          ) : switches.length === 0 ? (
            <EmptyState title="No seed switches">
              Discovery starts at switches with an SSH login. <Link className="link" to="/servers">Add a device</Link> with SSH access first.
            </EmptyState>
          ) : (
            <div className="space-y-3">
              <div>
                <label className="label">Seed switches (start of the crawl)</label>
                <div className="flex flex-wrap gap-2">
                  {switches.map((s) => (
                    <label key={s.id} className="flex cursor-pointer items-center gap-1.5 rounded border border-zinc-700 px-2 py-1 text-sm">
                      <input
                        type="checkbox"
                        checked={seeds.includes(s.id)}
                        onChange={(e) => setSeeds(e.target.checked ? [...seeds, s.id] : seeds.filter((id) => id !== s.id))}
                      />
                      {s.name}
                    </label>
                  ))}
                </div>
              </div>
              <div className="grid gap-3 sm:grid-cols-3">
                <div>
                  <label className="label" htmlFor="max-depth">Max depth (hops)</label>
                  <input id="max-depth" className="input" type="number" min={1} max={10} value={maxDepth} onChange={(e) => setMaxDepth(Number(e.target.value))} />
                </div>
                <div>
                  <label className="label" htmlFor="timeout">Timeout per device (s)</label>
                  <input id="timeout" className="input" type="number" min={5} max={120} value={timeout_} onChange={(e) => setTimeout_(Number(e.target.value))} />
                </div>
                <div>
                  <label className="label" htmlFor="networks">Allowed networks (CIDR, comma-separated)</label>
                  <input id="networks" className="input" placeholder="the /24 of every seed" value={networks} onChange={(e) => setNetworks(e.target.value)} />
                </div>
              </div>
              <p className="text-xs text-zinc-500">
                The crawl logs in to every LLDP neighbor with an address inside the allowed networks, using the credentials of the device it was found on –
                read-only <code>show</code> commands only. Discovered devices are listed in a report; you decide which to add.
              </p>
              {error && <ErrorBox error={error} />}
              <button type="button" className="btn-primary" disabled={busy || seeds.length === 0} onClick={() => void run()}>
                {busy ? "Crawling…" : "Start discovery"}
              </button>
            </div>
          )}
        </Section>
        {busy && <Spinner label="Crawling the network (one hop at a time)…" />}
        {result && <DiscoveryReportView report={result} />}
        {!result && !busy && (
          <Section title="Last discovery">
            <p className="text-xs text-zinc-500">
              The last report is shown on the <Link className="link" to="/topology">Topology</Link> page.
            </p>
          </Section>
        )}
      </div>
    </div>
  );
}
