import { describe, expect, it } from "vitest";
import type { Topology, TopologyNode } from "../api/types";
import { edgeLabel, layoutNodes, nodeDegrees } from "./topology";

const node = (id: string, kind: "device" | "unmanaged"): TopologyNode => ({ id, label: id, kind, server_id: null, address: null });

describe("nodeDegrees", () => {
  it("counts both endpoints of every edge", () => {
    const t: Topology = {
      nodes: [node("a", "device"), node("b", "device"), node("c", "unmanaged")],
      edges: [
        { a: "a", a_port: "1", b: "b", b_port: "2", both_seen: true },
        { a: "a", a_port: "3", b: "c", b_port: "4", both_seen: false },
      ],
    };
    expect(nodeDegrees(t)).toEqual(new Map([["a", 2], ["b", 1], ["c", 1]]));
  });
});

describe("layoutNodes", () => {
  it("places every node inside the unit square, devices on the inner ring", () => {
    const nodes = [node("a", "device"), node("b", "device"), node("c", "unmanaged"), node("d", "unmanaged")];
    const pos = layoutNodes(nodes, new Map([["a", 3], ["b", 1]]));
    expect(pos.size).toBe(4);
    for (const p of pos.values()) {
      expect(p.x).toBeGreaterThanOrEqual(0);
      expect(p.x).toBeLessThanOrEqual(1);
      expect(p.y).toBeGreaterThanOrEqual(0);
      expect(p.y).toBeLessThanOrEqual(1);
    }
    // devices on the inner ring (distance from the center <= 0.35), unmanaged further out
    const dist = (p: { x: number; y: number }) => Math.hypot(p.x - 0.5, p.y - 0.5);
    expect(dist(pos.get("a")!)).toBeLessThanOrEqual(0.35);
    expect(dist(pos.get("c")!)).toBeGreaterThan(0.35);
  });

  it("handles a single node without NaN", () => {
    const pos = layoutNodes([node("only", "device")], new Map());
    expect(Number.isFinite(pos.get("only")!.x)).toBe(true);
    expect(Number.isFinite(pos.get("only")!.y)).toBe(true);
  });
});

describe("edgeLabel", () => {
  it("joins the ports of both sides", () => {
    const t: Topology = {
      nodes: [],
      edges: [{ a: "a", a_port: "Ethernet1/52", b: "b", b_port: "ethernet1/1/50", both_seen: true }],
    };
    expect(edgeLabel(t, "a")).toBe("Ethernet1/52 ↔ ethernet1/1/50");
    expect(edgeLabel(t, "x")).toBe("");
  });
});
