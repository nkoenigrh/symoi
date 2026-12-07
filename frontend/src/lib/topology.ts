import type { Topology, TopologyNode } from "../api/types";

/** Degree (number of links) per node id. */
export function nodeDegrees(t: Topology): Map<string, number> {
  const d = new Map<string, number>();
  for (const e of t.edges) {
    d.set(e.a, (d.get(e.a) ?? 0) + 1);
    d.set(e.b, (d.get(e.b) ?? 0) + 1);
  }
  return d;
}

/**
 * Positions for the graph: nodes on an ellipse around the center, ordered by
 * degree (most-linked nodes first, so they end up spread out), unmanaged
 * nodes last on the outer ring. Returns `x`/`y` in `[0, 1]` – scale with the
 * SVG size. A first step before the planned automatic layered layout
 * (elkjs / cytoscape, SPECIFICATION § 12.4).
 */
export function layoutNodes(nodes: TopologyNode[], degrees: Map<string, number>): Map<string, { x: number; y: number }> {
  const pos = new Map<string, { x: number; y: number }>();
  const sorted = [...nodes].sort((a, b) => {
    const d = (degrees.get(b.id) ?? 0) - (degrees.get(a.id) ?? 0);
    return d !== 0 ? d : a.kind === b.kind ? a.id.localeCompare(b.id) : a.kind === "device" ? -1 : 1;
  });
  const n = sorted.length;
  sorted.forEach((node, i) => {
    const angle = (2 * Math.PI * i) / n - Math.PI / 2;
    const ring = node.kind === "unmanaged" ? 0.48 : 0.34;
    pos.set(node.id, { x: 0.5 + ring * Math.cos(angle), y: 0.5 + ring * Math.sin(angle) });
  });
  return pos;
}

/** "Ethernet1/52 ↔ ethernet1/1/50" style label for an edge. */
export function edgeLabel(t: Topology, id: string): string {
  const e = t.edges.find((x) => x.a === id || x.b === id);
  return e ? `${e.a_port} ↔ ${e.b_port}` : "";
}
