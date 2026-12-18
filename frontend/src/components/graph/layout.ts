import { graphlib, layout } from "@dagrejs/dagre";

export const NODE_W = 232;
export const NODE_H = 68;

export interface Placed { x: number; y: number }

export type Direction = "LR" | "TB";

/** Layered layout: entry points first (left or top), crown jewels last. */
export function place(
  nodes: { id: string; role: string }[],
  edges: { source: string; target: string }[],
  direction: Direction = "LR",
): Map<string, Placed> {
  const g = new graphlib.Graph({ multigraph: true });
  g.setGraph({ rankdir: direction, nodesep: direction === "LR" ? 28 : 60, ranksep: direction === "LR" ? 150 : 74, edgesep: 14, marginx: 24, marginy: 24, ranker: "network-simplex" });
  g.setDefaultEdgeLabel(() => ({}));
  for (const n of nodes) g.setNode(n.id, { width: NODE_W, height: NODE_H });
  edges.forEach((e, i) => {
    if (g.hasNode(e.source) && g.hasNode(e.target)) g.setEdge(e.source, e.target, { minlen: 1 }, `e${i}`);
  });
  layout(g);
  const out = new Map<string, Placed>();
  for (const n of nodes) {
    const p = g.node(n.id) as { x: number; y: number } | undefined;
    if (p) out.set(n.id, { x: p.x - NODE_W / 2, y: p.y - NODE_H / 2 });
  }
  return out;
}
