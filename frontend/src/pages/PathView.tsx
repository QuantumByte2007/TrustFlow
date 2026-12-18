import Alert from "@cloudscape-design/components/alert";
import Container from "@cloudscape-design/components/container";
import ContentLayout from "@cloudscape-design/components/content-layout";
import Header from "@cloudscape-design/components/header";
import KeyValuePairs from "@cloudscape-design/components/key-value-pairs";
import SpaceBetween from "@cloudscape-design/components/space-between";
import Table from "@cloudscape-design/components/table";
import Toggle from "@cloudscape-design/components/toggle";
import { useMemo, useState } from "react";
import { useParams } from "react-router-dom";
import type { AttackPath, Graph } from "../api/types";
import { useApi } from "../api/useApi";
import { usePanel } from "../app/context";
import { EdgeLink, NodeLink } from "../components/details/common";
import { EdgeStatusIndicator, pct, TierStatus } from "../components/format";
import AttackGraph, { chainHeight } from "../components/graph/AttackGraph";
import { Await, Info } from "../components/page";

export default function PathView() {
  const { key = "" } = useParams();
  const paths = useApi<AttackPath[]>("/api/paths");
  const graph = useApi<Graph>("/api/graph");
  const { show, detail } = usePanel();
  const [context, setContext] = useState(false);

  const path = paths.data?.find((p) => p.key === key);
  const focus = useMemo(() => new Set(path?.hops.map((h) => h.edge) ?? []), [path]);
  const view = useMemo(() => {
    if (!graph.data || !path) return null;
    if (context) return graph.data;
    const ids = new Set(path.nodes);
    return {
      nodes: graph.data.nodes.filter((n) => ids.has(n.id)),
      edges: graph.data.edges.filter((e) => focus.has(e.id)),
    };
  }, [graph.data, path, context, focus]);

  if (paths.data && !path) {
    return <Alert type="warning" header="Path not found">This path is not in the current snapshot. It may have been fixed.</Alert>;
  }
  const selected = detail && (detail.type === "node" || detail.type === "edge") ? { type: detail.type, id: detail.id } : null;

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          info={<Info title="Attack path">
            <p>Entry point on the left, crown jewel on the right. Click a node or a step for its evidence, ATT&CK
              technique, validation verdicts and the fixes that cut it.</p>
            <p><b>Show surroundings</b> draws the rest of the graph, dimmed, to see other routes to the same jewel.</p>
          </Info>}
          description={path ? `${path.names[0]} → ${path.names[path.names.length - 1]}` : undefined}
          actions={<Toggle checked={context} onChange={(e) => setContext(e.detail.checked)}>Show surroundings</Toggle>}
        >
          {path ? `Path ${path.label}` : "Attack path"}
        </Header>
      }
    >
      <Await q={paths}>{() => path && (
        <SpaceBetween size="l">
          <Container>
            <KeyValuePairs
              columns={4}
              items={[
                { label: "Tier", value: <TierStatus tier={path.tier} /> },
                { label: "Likelihood", value: pct(path.likelihood) },
                { label: "Steps", value: String(path.hops.length) },
                { label: "Validated", value: path.validated ? "Proven by a live test" : "Not yet" },
              ]}
            />
          </Container>
          {view && (
            <AttackGraph
              nodes={view.nodes}
              edges={view.edges}
              focus={context ? focus : undefined}
              selected={selected}
              onNode={(id) => show({ type: "node", id })}
              onEdge={(id) => show({ type: "edge", id })}
              direction={context ? "LR" : "TB"}
              height={context ? 620 : chainHeight(view.nodes.length)}
              legend={context}
            />
          )}
          <Table
            header={<Header variant="h2">Steps</Header>}
            items={path.hops.map((h, i) => ({ ...h, i, fromName: path.names[i], toName: path.names[i + 1] }))}
            trackBy="edge"
            onRowClick={(e) => show({ type: "edge", id: e.detail.item.edge })}
            columnDefinitions={[
              { id: "i", header: "#", cell: (h) => h.i + 1, width: 50 },
              { id: "from", header: "From", cell: (h) => <NodeLink id={h.from} name={h.fromName} /> },
              { id: "kind", header: "Step", cell: (h) => <EdgeLink id={h.edge}>{h.kind}</EdgeLink> },
              { id: "to", header: "To", cell: (h) => <NodeLink id={h.to} name={h.toName} /> },
              { id: "status", header: "Status", cell: (h) => <EdgeStatusIndicator status={h.status} /> },
              { id: "p", header: "Likelihood", cell: (h) => pct(h.p) },
              { id: "attack", header: "ATT&CK", cell: (h) => h.attack.join(", ") || "-" },
            ]}
          />
        </SpaceBetween>
      )}</Await>
    </ContentLayout>
  );
}
