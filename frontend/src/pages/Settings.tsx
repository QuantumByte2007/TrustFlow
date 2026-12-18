import Badge from "@cloudscape-design/components/badge";
import Box from "@cloudscape-design/components/box";
import Header from "@cloudscape-design/components/header";
import KeyValuePairs from "@cloudscape-design/components/key-value-pairs";
import SpaceBetween from "@cloudscape-design/components/space-between";
import Table from "@cloudscape-design/components/table";
import { useState } from "react";
import type { Connection, Member } from "../api/types";
import { useApi } from "../api/useApi";
import { usePanel } from "../app/context";
import { Section } from "../components/details/common";
import { Mono, when } from "../components/format";
import { Empty, Info } from "../components/page";

const list = (xs: string[]) => (xs.length ? xs.join(", ") : <Box color="text-status-inactive">-</Box>);

function ConnectionDetail({ c }: { c: Connection }) {
  return (
    <SpaceBetween size="m">
      <KeyValuePairs columns={2} items={[
        { label: "Type", value: c.type },
        { label: "Mode", value: c.mode },
        { label: "Owner", value: c.owner },
        { label: "Sandbox", value: c.sandbox ? "Yes" : "No" },
        { label: "Approved by", value: c.approvedBy ?? "-" },
        { label: "Expires", value: when(c.expiresAt) },
        { label: "Authentication", value: c.authDescription },
      ]} />
      <Section title="Scope">
        <KeyValuePairs columns={1} items={[
          { label: "Clusters", value: list(c.scope.clusters) },
          { label: "Namespaces", value: list(c.scope.namespaces) },
          { label: "Excluded namespaces", value: list(c.scope.excludeNamespaces) },
          { label: "Accounts / regions", value: list([...c.scope.accounts, ...c.scope.regions]) },
          { label: "Networks", value: list(c.scope.cidrs) },
        ]} />
      </Section>
      <Section title={`Allowed techniques (${c.scope.techniques.length})`}>
        <ul className="tf-evidence">{c.scope.techniques.map((t) => <li key={t}><Mono>{t}</Mono></li>)}</ul>
      </Section>
    </SpaceBetween>
  );
}

export function Connections() {
  const q = useApi<Connection[]>("/api/connections");
  const { show } = usePanel();
  const [selected, setSelected] = useState<Connection[]>([]);
  const open = (c: Connection) => { setSelected([c]); show({ type: "custom", title: c.name, key: c.id, body: <ConnectionDetail c={c} /> }); };
  return (
    <Table
      variant="full-page"
      loading={q.loading && !q.data}
      items={q.data ?? []}
      trackBy="id"
      selectionType="single"
      selectedItems={selected}
      onSelectionChange={(e) => e.detail.selectedItems[0] && open(e.detail.selectedItems[0])}
      onRowClick={(e) => open(e.detail.item)}
      empty={<Empty title="No connections">Add them to connections.yaml.</Empty>}
      header={<Header variant="awsui-h1-sticky" counter={q.data ? `(${q.data.length})` : undefined}
                      info={<Info title="Connections"><p>The clusters and accounts TrustFlow may reach, how it signs in (short-lived,
                        federated credentials only) and what it may do there. Anything not listed is denied.</p></Info>}>
        Connections</Header>}
      columnDefinitions={[
        { id: "name", header: "Name", cell: (c) => <b>{c.name}</b> },
        { id: "id", header: "Id", cell: (c) => <Mono>{c.id}</Mono> },
        { id: "type", header: "Type", cell: (c) => c.type },
        { id: "mode", header: "Mode", cell: (c) => (c.mode === "validation" ? <Badge color="severity-high">validation</Badge> : <Badge>{c.mode}</Badge>) },
        { id: "auth", header: "Sign-in", cell: (c) => c.authMethod },
        { id: "expires", header: "Expires", cell: (c) => when(c.expiresAt) },
      ]}
    />
  );
}

export function Team() {
  const q = useApi<Member[]>("/api/actors");
  return (
    <Table
      variant="full-page"
      loading={q.loading && !q.data}
      items={q.data ?? []}
      trackBy="id"
      empty={<Empty title="No team">This project has no team.yaml.</Empty>}
      header={<Header variant="awsui-h1-sticky" counter={q.data ? `(${q.data.length})` : undefined}
                      info={<Info title="Team"><p>Who may do what. A live check needs a <b>validator</b> to request it and a
                        different human <b>approver</b> to approve it. Agents never hold the approver role.</p></Info>}>
        Team</Header>}
      columnDefinitions={[
        { id: "name", header: "Name", cell: (m) => <b>{m.name}</b> },
        { id: "id", header: "Id", cell: (m) => <Mono>{m.id}</Mono> },
        { id: "kind", header: "Kind", cell: (m) => (m.kind === "agent" ? <Badge color="blue">agent</Badge> : "human") },
        { id: "roles", header: "Roles", cell: (m) => <SpaceBetween size="xxs" direction="horizontal">{m.roles.map((r) => <Badge key={r}>{r}</Badge>)}</SpaceBetween> },
        { id: "owns", header: "Owns", cell: (m) => list(m.owns) },
      ]}
    />
  );
}
