import type { NetTopologyData, ResultPoint } from "../../api/types";
import { EmptyState, ErrorBox, Section } from "../../components/ui";
import { relativeTime } from "../../lib/format";
import type { TabProps } from "./ServerDetailPage";

/** LLDP capability letters (CNOS "show lldp neighbors"). */
const CAPABILITY: Record<string, string> = {
  R: "Router",
  B: "Bridge",
  T: "Telephone",
  C: "DOCSIS Cable Device",
  W: "WLAN Access Point",
  P: "Repeater",
  S: "Station",
  O: "Other",
};

export function TopologyTab({ detail }: TabProps) {
  const p = detail.latest.net_topology as ResultPoint<NetTopologyData> | undefined;

  if (!p)
    return (
      <Section>
        <EmptyState title="No LLDP data collected yet">Make sure the "LLDP neighbors (topology)" task targets this device, then run it.</EmptyState>
      </Section>
    );
  const d = p.data;
  return (
    <div className="space-y-4">
      <Section title={`LLDP neighbors · updated ${relativeTime(p.collected_at)}`}>
        {!d.available ? (
          <ErrorBox error={d.error ?? "CLI query failed"} />
        ) : !d.lldp_enabled ? (
          <EmptyState title="LLDP is off on this switch">
            Without LLDP the device reports no neighbors, so it has no links in the topology. Enabling LLDP is an explicit step (Network → Topology →
            Discover, planned).
          </EmptyState>
        ) : d.neighbors.length === 0 ? (
          <EmptyState title="No LLDP neighbors">The switch sees no other LLDP-capable devices on its ports.</EmptyState>
        ) : (
          <div className="overflow-x-auto">
            <table className="table-base">
              <thead>
                <tr>
                  <th>Local port</th>
                  <th>Neighbor</th>
                  <th>Neighbor port</th>
                  <th>Hold-time</th>
                  <th>Capabilities</th>
                </tr>
              </thead>
              <tbody>
                {d.neighbors.map((n) => (
                  <tr key={`${n.local_port}/${n.device_id}`}>
                    <td className="font-mono">{n.local_port}</td>
                    <td>{n.device_id}</td>
                    <td className="font-mono">{n.port_id}</td>
                    <td>{n.hold_time != null ? `${n.hold_time} s` : "–"}</td>
                    <td title={n.capabilities.split("").map((c) => CAPABILITY[c] ?? c).join(", ")}>
                      {n.capabilities || "–"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {d.available && d.lldp_enabled && d.neighbors.length > 0 && (
          <p className="mt-2 text-xs text-zinc-500">
            Links of all devices together form the network topology (Network → Topology, planned). Capabilities:{" "}
            {Object.entries(CAPABILITY)
              .map(([l, name]) => `${l} = ${name}`)
              .join(", ")}
            .
          </p>
        )}
      </Section>
    </div>
  );
}
