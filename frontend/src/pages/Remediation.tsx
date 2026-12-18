import { useCollection } from "@cloudscape-design/collection-hooks";
import Alert from "@cloudscape-design/components/alert";
import Box from "@cloudscape-design/components/box";
import Container from "@cloudscape-design/components/container";
import ContentLayout from "@cloudscape-design/components/content-layout";
import Header from "@cloudscape-design/components/header";
import KeyValuePairs from "@cloudscape-design/components/key-value-pairs";
import ProgressBar from "@cloudscape-design/components/progress-bar";
import SpaceBetween from "@cloudscape-design/components/space-between";
import Table from "@cloudscape-design/components/table";
import Tabs from "@cloudscape-design/components/tabs";
import TextFilter from "@cloudscape-design/components/text-filter";
import type { Fixes, FixRank, Graph } from "../api/types";
import { useApi } from "../api/useApi";
import { usePanel } from "../app/context";
import { NodeLink } from "../components/details/common";
import { Effort, num } from "../components/format";
import { Await, Empty, Info } from "../components/page";

function Ranking({ ranking }: { ranking: FixRank[] }) {
  const { show } = usePanel();
  const { items, collectionProps, filterProps } = useCollection(ranking.map((r, i) => ({ ...r, rank: i + 1 })), {
    filtering: { empty: <Empty title="No fixes" />, noMatch: <Empty title="No match" /> },
    sorting: { defaultState: { sortingColumn: { sortingField: "rank" } } },
  });
  return (
    <Table
      wrapLines
      {...collectionProps}
      variant="embedded"
      items={items}
      trackBy="node"
      onRowClick={(e) => show({ type: "node", id: e.detail.item.node })}
      filter={<TextFilter {...filterProps} filteringPlaceholder="Find a fix or a node" />}
      columnDefinitions={[
        { id: "rank", header: "#", sortingField: "rank", cell: (r) => r.rank, width: 60 },
        { id: "fix", header: "Fix", cell: (r) => r.fix ?? <Box color="text-status-warning">No fix designed yet</Box>, minWidth: 260 },
        { id: "node", header: "Removes pivot", cell: (r) => <NodeLink id={r.node} name={r.name} /> },
        { id: "effort", header: "Effort", sortingField: "effort", cell: (r) => <Effort effort={r.effort} /> },
        {
          id: "share", header: "Exposure removed", sortingField: "deltaExposure",
          cell: (r) => <ProgressBar value={r.share * 100} additionalInfo={`${num(r.deltaExposure)} (${(r.share * 100).toFixed(0)}%)`} />,
          minWidth: 180,
        },
        { id: "perDay", header: "Per person-day", sortingField: "deltaPerDay", cell: (r) => num(r.deltaPerDay) },
      ]}
    />
  );
}

export default function Remediation() {
  const fixes = useApi<Fixes>("/api/fixes");
  const graph = useApi<Graph>("/api/graph");
  const { show } = usePanel();
  const name = (id: string) => graph.data?.nodes.find((n) => n.id === id)?.label ?? id;

  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          info={<Info title="Remediation">
            <p><b>Fix ranking</b>: each fix alone, by how much exposure it removes.</p>
            <p><b>Cheapest cut</b>: the set of fixes with the least total effort that leaves no path from any entry
              point to any crown jewel (a weighted minimum cut).</p>
            <p><b>Choke points</b>: pivots many paths go through.</p>
            <p><b>Sensitivity</b>: whether the top fixes stay the same when every likelihood moves by ±0.2. If not,
              the order rests on guesses worth checking.</p>
          </Info>}
        >
          Remediation
        </Header>
      }
    >
      <Await q={fixes}>{(f) => (
        <SpaceBetween size="l">
          {!f.sensitivity.stable && (
            <Alert type="warning" header="The order of the top fixes depends on the likelihood estimates">
              Moving every likelihood by ±{f.sensitivity.delta} changes the top {f.sensitivity.top}. Validate the steps
              of the leading paths before committing to the order.
            </Alert>
          )}
          <Container>
            <Tabs
              tabs={[
                { id: "ranking", label: `Fix ranking (${f.ranking.length})`, content: <Ranking ranking={f.ranking} /> },
                {
                  id: "cut", label: "Cheapest cut",
                  content: (
                    <SpaceBetween size="m">
                      <KeyValuePairs columns={3} items={[
                        { label: "Total effort", value: f.minCut.cost == null ? "Not cuttable" : `${num(f.minCut.cost, 0)} person-days` },
                        { label: "Fixes", value: String(f.minCut.nodes.length) },
                        { label: "Fixes still to design", value: String(f.minCut.fixToDesign.length) },
                      ]} />
                      {f.minCut.uncuttable.length > 0 && (
                        <Alert type="error" header="Some entry points touch a crown jewel directly">
                          {f.minCut.uncuttable.map(([a, b]) => `${name(a)} → ${name(b)}`).join("; ")}. No pivot sits in between,
                          so the fix has to be on the entry or the jewel itself.
                        </Alert>
                      )}
                      <Table
      wrapLines
                        variant="embedded"
                        items={f.minCut.fixes}
                        trackBy="node"
                        onRowClick={(e) => show({ type: "node", id: e.detail.item.node })}
                        columnDefinitions={[
                          { id: "fix", header: "Fix", cell: (r) => r.fix ?? <Box color="text-status-warning">To design</Box> },
                          { id: "node", header: "Removes pivot", cell: (r) => <NodeLink id={r.node} name={name(r.node)} /> },
                          { id: "effort", header: "Effort", cell: (r) => <Effort effort={r.effort} /> },
                        ]}
                      />
                    </SpaceBetween>
                  ),
                },
                {
                  id: "choke", label: `Choke points (${f.chokePoints.length})`,
                  content: (
                    <Table
      wrapLines
                      variant="embedded"
                      items={f.chokePoints}
                      trackBy="node"
                      onRowClick={(e) => show({ type: "node", id: e.detail.item.node })}
                      columnDefinitions={[
                        { id: "node", header: "Pivot", cell: (r) => <NodeLink id={r.node} name={r.name} /> },
                        { id: "paths", header: "Paths through it", cell: (r) => r.pathsThrough },
                        { id: "pairs", header: "Entry → jewel pairs it cuts alone", cell: (r) => r.pairsCut },
                        { id: "fix", header: "Fix", cell: (r) => r.fix ?? "-" },
                        { id: "effort", header: "Effort", cell: (r) => <Effort effort={r.effort} /> },
                      ]}
                    />
                  ),
                },
                {
                  id: "sensitivity", label: "Sensitivity",
                  content: (
                    <Table
      wrapLines
                      variant="embedded"
                      items={Object.entries(f.sensitivity.rankings).map(([shift, nodes]) => ({ shift, nodes }))}
                      trackBy="shift"
                      columnDefinitions={[
                        { id: "shift", header: "Likelihoods moved by", cell: (r) => r.shift, width: 200 },
                        { id: "top", header: `Top ${f.sensitivity.top} fixes`, cell: (r) => r.nodes.map(name).join(" · ") },
                      ]}
                    />
                  ),
                },
              ]}
            />
          </Container>
        </SpaceBetween>
      )}</Await>
    </ContentLayout>
  );
}
