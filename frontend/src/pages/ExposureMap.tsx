import Autosuggest from "@cloudscape-design/components/autosuggest";
import ContentLayout from "@cloudscape-design/components/content-layout";
import Header from "@cloudscape-design/components/header";
import Select, { type SelectProps } from "@cloudscape-design/components/select";
import SpaceBetween from "@cloudscape-design/components/space-between";
import Toggle from "@cloudscape-design/components/toggle";
import { useMemo, useState } from "react";
import type { AttackPath, Graph } from "../api/types";
import { useApi } from "../api/useApi";
import { usePanel } from "../app/context";
import AttackGraph from "../components/graph/AttackGraph";
import { Await, Info } from "../components/page";

export default function ExposureMap() {
  const graph = useApi<Graph>("/api/graph");
  const paths = useApi<AttackPath[]>("/api/paths");
  const { show, detail } = usePanel();
  const [onlyPaths, setOnlyPaths] = useState(true);
  const [pathOpt, setPathOpt] = useState<SelectProps.Option | null>(null);
  const [find, setFind] = useState("");

  const onPath = useMemo(() => {
    const s = new Set<string>();
    for (const p of paths.data ?? []) for (const h of p.hops) s.add(h.edge);
    return s;
  }, [paths.data]);

  const focus = useMemo(() => {
    const p = paths.data?.find((x) => x.key === pathOpt?.value);
    return new Set(p?.hops.map((h) => h.edge) ?? []);
  }, [paths.data, pathOpt]);

  const view = useMemo(() => {
    if (!graph.data) return null;
    if (!onlyPaths) return graph.data;
    const edges = graph.data.edges.filter((e) => onPath.has(e.id));
    const ids = new Set(edges.flatMap((e) => [e.source, e.target]));
    return { nodes: graph.data.nodes.filter((n) => ids.has(n.id)), edges };
  }, [graph.data, onlyPaths, onPath]);

  const selected = detail && (detail.type === "node" || detail.type === "edge") ? { type: detail.type, id: detail.id } : null;

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          info={<Info title="Exposure map">
            <p>The whole graph: every node a collector found and every step between them. Orange marks entry points,
              red crown jewels; <b>in cut</b> marks the pivots of the cheapest fix plan, <b>choke</b> the pivots many
              paths share.</p>
            <p>Pick a path to highlight it. Click a node or a step for its details.</p>
          </Info>}
          description={graph.data ? `${graph.data.nodes.length} nodes, ${graph.data.edges.length} edges` : undefined}
          actions={
            <SpaceBetween size="s" direction="horizontal" alignItems="center">
              <Autosuggest
                value={find}
                onChange={(e) => setFind(e.detail.value)}
                onSelect={(e) => { if (e.detail.value) show({ type: "node", id: e.detail.value }); setFind(""); }}
                options={(graph.data?.nodes ?? []).map((n) => ({ value: n.id, label: n.label, description: n.kind }))}
                placeholder="Find a node"
                enteredTextLabel={(v) => `Find "${v}"`}
                empty="No node"
              />
              <Select
                selectedOption={pathOpt}
                onChange={(e) => setPathOpt(e.detail.selectedOption.value ? e.detail.selectedOption : null)}
                options={[{ value: "", label: "No path highlighted" }].concat(
                  (paths.data ?? []).map((p) => ({ value: p.key, label: `${p.label}: ${p.names[0]} → ${p.names[p.names.length - 1]}` })),
                )}
                placeholder="Highlight a path"
              />
              <Toggle checked={onlyPaths} onChange={(e) => setOnlyPaths(e.detail.checked)}>Only nodes on a path</Toggle>
            </SpaceBetween>
          }
        >
          Exposure map
        </Header>
      }
    >
      <Await q={graph}>{() => view && (
        <AttackGraph
          nodes={view.nodes}
          edges={view.edges}
          focus={focus}
          selected={selected}
          onNode={(id) => show({ type: "node", id })}
          onEdge={(id) => show({ type: "edge", id })}
          height="calc(100vh - 230px)"
          scrollZoom
        />
      )}</Await>
    </ContentLayout>
  );
}
