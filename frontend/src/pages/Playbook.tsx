import { useCollection } from "@cloudscape-design/collection-hooks";
import Alert from "@cloudscape-design/components/alert";
import Badge from "@cloudscape-design/components/badge";
import Box from "@cloudscape-design/components/box";
import Header from "@cloudscape-design/components/header";
import KeyValuePairs from "@cloudscape-design/components/key-value-pairs";
import SpaceBetween from "@cloudscape-design/components/space-between";
import Table from "@cloudscape-design/components/table";
import TextFilter from "@cloudscape-design/components/text-filter";
import { useState } from "react";
import type { Playbook as PlaybookT, PlaybookCheck } from "../api/types";
import { useApi } from "../api/useApi";
import { usePanel } from "../app/context";
import { EdgeLink, Section } from "../components/details/common";
import { Mono } from "../components/format";
import { Empty, Info } from "../components/page";

function CheckDetail({ c }: { c: PlaybookCheck }) {
  return (
    <SpaceBetween size="m">
      <KeyValuePairs columns={2} items={[
        { label: "Mode", value: c.mode === "live" ? <Badge color="severity-high">live</Badge> : <Badge>read-only</Badge> },
        { label: "Technique", value: <Mono>{c.technique}</Mono> },
        { label: "Paths it can prove", value: c.paths.join(", ") || "-" },
        { label: "Edges", value: <SpaceBetween size="xxs" direction="horizontal">{c.edges.map((e) => <EdgeLink key={e} id={e} />)}</SpaceBetween> },
      ]} />
      <Section title={`Steps (${c.results.length})`}>
        <Table
      wrapLines
          variant="embedded"
          items={c.results}
          trackBy="label"
          columnDefinitions={[
            { id: "label", header: "Step", cell: (r) => r.label },
            { id: "strength", header: "Proof", cell: (r) => (r.strength === "exercised" ? <Badge color="red">exercised</Badge> : <Badge>{r.strength}</Badge>) },
            { id: "edges", header: "Edges", cell: (r) => r.edges.join(", ") },
          ]}
        />
      </Section>
    </SpaceBetween>
  );
}

export default function Playbook() {
  const q = useApi<PlaybookT>("/api/playbook");
  const { show } = usePanel();
  const [selected, setSelected] = useState<PlaybookCheck[]>([]);
  const { items, collectionProps, filterProps } = useCollection(q.data?.checks ?? [], {
    filtering: { empty: <Empty title="No playbook">This project has no playbook.yaml.</Empty>, noMatch: <Empty title="No match" /> },
    sorting: {},
  });
  const open = (c: PlaybookCheck) => {
    setSelected([c]);
    show({ type: "custom", title: `${c.id}: ${c.title}`, key: c.id, body: <CheckDetail c={c} /> });
  };

  if (q.error) return <Alert type="error">{q.error.message}</Alert>;
  return (
    <Table
      wrapLines
      {...collectionProps}
      variant="full-page"
      loading={q.loading && !q.data}
      items={items}
      trackBy="id"
      selectionType="single"
      selectedItems={selected}
      onSelectionChange={(e) => e.detail.selectedItems[0] && open(e.detail.selectedItems[0])}
      onRowClick={(e) => open(e.detail.item)}
      header={
        <Header
          variant="awsui-h1-sticky"
          counter={q.data ? `(${q.data.checks.length})` : undefined}
          description={q.data?.name ? <>Playbook <Mono>{q.data.name}</Mono></> : undefined}
          info={<Info title="Playbook">
            <p>The checks that can prove or refute the steps of an attack path. <b>Read-only</b> checks read
              configuration; <b>live</b> checks run the technique in a sandbox and need a second person's approval.</p>
          </Info>}
        >
          Playbook
        </Header>
      }
      filter={<TextFilter {...filterProps} filteringPlaceholder="Find a check" />}
      columnDefinitions={[
        { id: "id", header: "Check", sortingField: "id", cell: (c) => <b>{c.id}</b>, width: 110 },
        { id: "title", header: "What it proves", sortingField: "title", cell: (c) => c.title },
        { id: "mode", header: "Mode", sortingField: "mode", cell: (c) => (c.mode === "live" ? <Badge color="severity-high">live</Badge> : <Badge>read-only</Badge>) },
        { id: "paths", header: "Paths", cell: (c) => c.paths.join(", ") || <Box color="text-status-inactive">-</Box> },
        { id: "edges", header: "Edges", cell: (c) => c.edges.length },
      ]}
    />
  );
}
