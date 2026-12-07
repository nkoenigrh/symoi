import { useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api/client";
import type { ServerStatus, Topology } from "../api/types";
import { EmptyState, ErrorBox, PageHeader, Section, Spinner } from "../components/ui";
import { layoutNodes, nodeDegrees } from "../lib/topology";
import { useAsync } from "../lib/useAsync";
import { LatestDiscovery } from "./DiscoveryReportView";

const W = 800;
const H = 500;

/**
 * The network topology: LLDP links of all devices (`GET /api/topology`) as a
 * graph, plus the last discovery report. A first simple layout (ellipse) –
 * the automatic layered layout with drag & drop is planned (SPEC. § 12.4).
 */
export function TopologyPage() {
  const topo = useAsync(() => api.topology(), []);
  const statusAll = useAsync(() => api.status(), []);
  const [hover, setHover] = useState<string | null>(null);

  const status = useMemo(() => {
    const m = new Map<number, string>();
    for (const s of (statusAll.data ?? []) as ServerStatus[]) m.set(s.server.id, s.status);
    return m;
  }, [statusAll.data]);

  const graph = useMemo(() => {
    const t: Topology | null = topo.data ?? null;
    if (!t || t.nodes.length === 0) return null;
    const degrees = nodeDegrees(t);
    const pos = layoutNodes(t.nodes, degrees);
    const p = (id: string) => ({ x: (pos.get(id)?.x ?? 0.5) * W, y: (pos.get(id)?.y ?? 0.5) * H });
    return { t, p, degrees };
  }, [topo.data]);

  return (
    <div>
      <PageHeader title="Topology" subtitle="LLDP links of all devices" />
      <div className="space-y-4">
        <Section title="Graph" actions={<Link className="btn py-1 text-xs" to="/discover">Discover…</Link>}>
          {topo.loading ? (
            <Spinner />
          ) : topo.error ? (
            <ErrorBox error={topo.error} onRetry={() => void topo.reload()} />
          ) : !graph ? (
            <EmptyState title="No LLDP data yet">
              Topology discovery needs LLDP on the switches. Run the <strong>LLDP neighbors (topology)</strong> task on your devices, or start a discovery.
            </EmptyState>
          ) : (
            <>
              <svg viewBox={`0 0 ${W} ${H}`} className="h-[500px] w-full select-none" role="img" aria-label="Topology graph">
                {graph.t.edges.map((e) => {
                  const a = graph.p(e.a);
                  const b = graph.p(e.b);
                  const dim = hover != null && e.a !== hover && e.b !== hover;
                  return (
                    <g key={`${e.a}-${e.b}`} opacity={dim ? 0.15 : 1}>
                      <line x1={a.x} y1={a.y} x2={b.x} y2={b.y} stroke="#71717a" strokeWidth={1.5} strokeDasharray={e.both_seen ? undefined : "5 5"} />
                      <title>{`${e.a_port} ↔ ${e.b_port}${e.both_seen ? "" : " (seen from one side)"}`}</title>
                </g>
                  );
                })}
                {graph.t.nodes.map((n) => {
                  const p = graph.p(n.id);
                  const isDevice = n.kind === "device";
                  const color = isDevice ? (n.server_id != null && status.get(n.server_id) === "red" ? "#dc2626" : n.server_id != null && status.get(n.server_id) === "yellow" ? "#d97706" : "#16a34a") : "#a1a1aa";
                  const dim = hover != null && hover !== n.id && !graph.t.edges.some((e) => (e.a === hover && e.b === n.id) || (e.b === hover && e.a === n.id));
                  const label = n.label.length > 18 ? n.label.slice(0, 17) + "…" : n.label;
                  return (
                    <g key={n.id} opacity={dim ? 0.25 : 1} onMouseEnter={() => setHover(n.id)} onMouseLeave={() => setHover(null)}>
                      {isDevice && n.server_id != null ? (
                        <a href={`/servers/${n.server_id}`}>
                          <circle cx={p.x} cy={p.y} r={9} fill={color} />
                          <text x={p.x} y={p.y - 14} textAnchor="middle" className="fill-zinc-200 text-[11px]">{label}</text>
                          <title>{`${n.label}${n.address ? ` (${n.address})` : ""} – ${graph.degrees.get(n.id) ?? 0} links`}</title>
                        </a>
                      ) : (
                        <>
                          <rect x={p.x - 7} y={p.y - 7} width={14} height={14} rx={3} fill="none" stroke={color} strokeWidth={2} />
                          <text x={p.x} y={p.y - 14} textAnchor="middle" className="fill-zinc-400 text-[11px]">{label}</text>
                          <title>{`${n.label}${n.address ? ` (${n.address})` : ""} – unmanaged`}</title>
                        </>
                      )}
                    </g>
                  );
                })}
              </svg>
              <p className="text-xs text-zinc-500">
                {graph.t.nodes.filter((n) => n.kind === "device").length} devices, {graph.t.nodes.filter((n) => n.kind === "unmanaged").length} unmanaged,{" "}
                {graph.t.edges.length} links (dashed = seen from one side). Hover a node to highlight its links, click a device to open its page.
              </p>
            </>
          )}
        </Section>
        <LatestDiscovery onChanged={() => void topo.reload()} />
      </div>
    </div>
  );
}
