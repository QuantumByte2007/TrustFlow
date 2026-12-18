import {
  Background, BackgroundVariant, BaseEdge, Controls, EdgeLabelRenderer, getBezierPath, Handle, MarkerType,
  Position, ReactFlow, ReactFlowProvider, useNodesInitialized, useReactFlow,
  type Edge, type EdgeProps, type Node, type NodeProps,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { memo, useEffect, useMemo, useRef } from "react";
import type { EdgeStatus, Role } from "../../api/types";
import { family, KindIcon } from "./icons";
import { NODE_H, place, type Direction } from "./layout";
import "./graph.css";

export type GNode = { id: string; label: string; kind: string; role: Role; choke?: boolean; cut?: boolean };
export type GEdge = { id: string; source: string; target: string; kind: string; status: EdgeStatus };

interface Props {
  nodes: GNode[];
  edges: GEdge[];
  /** Edge ids to emphasise (a path); everything else is dimmed. Empty = nothing dimmed. */
  focus?: Set<string>;
  selected?: { type: "node" | "edge"; id: string } | null;
  onNode?: (id: string) => void;
  onEdge?: (id: string) => void;
  height?: number | string;
  legend?: boolean;
  /** LR (default) for maps; TB for one path, read top to bottom. */
  direction?: Direction;
  /** Zoom with the mouse wheel. Off on pages that scroll, so scrolling the page never zooms the graph. */
  scrollZoom?: boolean;
}

/** Height that shows a top-to-bottom chain of n nodes at full size. */
export const chainHeight = (n: number) => n * NODE_H + (n - 1) * 74 + 90;

type NodeData = GNode & { dim: boolean; selected: boolean; vertical: boolean };
type EdgeData = GEdge & { dim: boolean; selected: boolean; onClick?: (id: string) => void };

// ---- nodes ---------------------------------------------------------------------------------------------------

const AttackNode = memo(function AttackNode({ data }: NodeProps<Node<NodeData>>) {
  const cls = [
    "tf-node", `tf-role-${data.role}`, `tf-fam-${family(data.kind)}`,
    data.dim ? "tf-dim" : "", data.selected ? "tf-selected" : "",
  ].join(" ");
  return (
    <div className={cls} title={`${data.label}\n${data.kind}`}>
      <Handle type="target" position={data.vertical ? Position.Top : Position.Left} className="tf-handle" />
      <div className="tf-node-icon"><KindIcon kind={data.kind} /></div>
      <div className="tf-node-text">
        <div className="tf-node-label">{data.label}</div>
        <div className="tf-node-kind">
          {data.kind}
          {data.role === "entry" && <span className="tf-chip tf-chip-entry">entry</span>}
          {data.role === "jewel" && <span className="tf-chip tf-chip-jewel">crown jewel</span>}
          {data.cut && <span className="tf-chip tf-chip-cut">in cut</span>}
          {!data.cut && data.choke && <span className="tf-chip tf-chip-choke">choke</span>}
        </div>
      </div>
      <Handle type="source" position={data.vertical ? Position.Bottom : Position.Right} className="tf-handle" />
    </div>
  );
});

// ---- edges ---------------------------------------------------------------------------------------------------

const AttackEdge = memo(function AttackEdge(props: EdgeProps<Edge<EdgeData>>) {
  const { id, sourceX, sourceY, targetX, targetY, sourcePosition, targetPosition, markerEnd, data } = props;
  const [path, lx, ly] = getBezierPath({ sourceX, sourceY, targetX, targetY, sourcePosition, targetPosition });
  if (!data) return null;
  const cls = ["tf-edge", `tf-edge-${data.status}`, data.dim ? "tf-dim" : "", data.selected ? "tf-selected" : ""].join(" ");
  return (
    <>
      <BaseEdge id={id} path={path} markerEnd={markerEnd} className={cls} interactionWidth={18} />
      <EdgeLabelRenderer>
        <button
          type="button"
          className={`tf-edge-label tf-edge-label-${data.status} ${data.dim ? "tf-dim" : ""} ${data.selected ? "tf-selected" : ""}`}
          style={{ transform: `translate(-50%, -50%) translate(${lx}px, ${ly}px)` }}
          onClick={(e) => { e.stopPropagation(); data.onClick?.(data.id); }}
          title={`${data.kind} (${data.status})`}
        >
          {data.kind.length > 26 ? `${data.kind.slice(0, 25)}…` : data.kind}
        </button>
      </EdgeLabelRenderer>
    </>
  );
});

const nodeTypes = { attack: AttackNode };
const edgeTypes = { attack: AttackEdge };

const MARKER: Record<EdgeStatus, string> = {
  validated: "#d91515", static: "#5f6b7a", conditional: "#b06b00", refuted: "#037f0c",
};

// ---- the graph -------------------------------------------------------------------------------------------------

function Inner({ nodes, edges, focus, selected, onNode, onEdge, direction = "LR", scrollZoom = false }: Props) {
  const { fitView } = useReactFlow();
  const measured = useNodesInitialized();
  const positions = useMemo(() => place(nodes, edges, direction), [nodes, edges, direction]);
  const focused = focus && focus.size > 0 ? focus : null;
  const focusNodes = useMemo(() => {
    if (!focused) return null;
    const s = new Set<string>();
    for (const e of edges) if (focused.has(e.id)) { s.add(e.source); s.add(e.target); }
    return s;
  }, [edges, focused]);

  const rfNodes: Node<NodeData>[] = useMemo(() => nodes.map((n) => ({
    id: n.id, type: "attack", position: positions.get(n.id) ?? { x: 0, y: 0 },
    data: { ...n, dim: !!focusNodes && !focusNodes.has(n.id), selected: selected?.type === "node" && selected.id === n.id, vertical: direction === "TB" },
    draggable: true, connectable: false,
  })), [nodes, positions, focusNodes, selected, direction]);

  const rfEdges: Edge<EdgeData>[] = useMemo(() => edges.map((e) => ({
    id: e.id, source: e.source, target: e.target, type: "attack",
    markerEnd: { type: MarkerType.ArrowClosed, width: 16, height: 16, color: MARKER[e.status] ?? "#5f6b7a" },
    data: { ...e, dim: !!focused && !focused.has(e.id), selected: selected?.type === "edge" && selected.id === e.id, onClick: onEdge },
  })), [edges, focused, selected, onEdge]);

  // fit once React Flow has measured the nodes (fitting earlier uses wrong bounds), and again when they change
  useEffect(() => {
    if (!measured) return;
    const t = window.setTimeout(() => fitView({ padding: 0.08, duration: 200, maxZoom: 1 }), 0);
    return () => window.clearTimeout(t);
  }, [measured, nodes, edges, direction, fitView]);

  // re-centre when the container changes size (the detail panel opens or closes)
  const box = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const el = box.current?.closest(".tf-graph");
    if (!el) return;
    let t = 0;
    let first = true;
    const ro = new ResizeObserver(() => {
      if (first) { first = false; return; }
      window.clearTimeout(t);
      t = window.setTimeout(() => fitView({ padding: 0.12, duration: 200, maxZoom: 1 }), 120);
    });
    ro.observe(el);
    return () => { ro.disconnect(); window.clearTimeout(t); };
  }, [fitView]);

  return (
    <ReactFlow
      nodes={rfNodes}
      edges={rfEdges}
      nodeTypes={nodeTypes}
      edgeTypes={edgeTypes}
      onNodeClick={(_, n) => onNode?.(n.id)}
      onEdgeClick={(_, e) => onEdge?.(e.id)}
      nodesConnectable={false}
      minZoom={0.15}
      maxZoom={2}
      proOptions={{ hideAttribution: true }}
      forceColorMode="dark"
      zoomOnScroll={scrollZoom}
      preventScrolling={scrollZoom}
      fitView
    >
      <div ref={box} style={{ display: "none" }} />
      <Background variant={BackgroundVariant.Dots} gap={18} size={1} color="#d5dbdb" />
      <Controls showInteractive={false} position="top-right" />
    </ReactFlow>
  );
}

function Legend() {
  return (
    <div className="tf-legend">
      <span><i className="tf-swatch tf-sw-validated" /> validated: proven to work</span>
      <span><i className="tf-swatch tf-sw-static" /> from configuration</span>
      <span><i className="tf-swatch tf-sw-conditional" /> conditional</span>
      <span><i className="tf-swatch tf-sw-refuted" /> refuted: proven blocked</span>
      <span><i className="tf-dot tf-dot-entry" /> entry point</span>
      <span><i className="tf-dot tf-dot-jewel" /> crown jewel</span>
      <span><b className="tf-chip tf-chip-cut">in cut</b> part of the cheapest fix plan</span>
    </div>
  );
}

export default function AttackGraph(props: Props) {
  return (
    <div>
      <div className="tf-graph" style={{ height: props.height ?? 560 }}>
        <ReactFlowProvider>
          <Inner {...props} />
        </ReactFlowProvider>
      </div>
      {props.legend !== false && <Legend />}
    </div>
  );
}
