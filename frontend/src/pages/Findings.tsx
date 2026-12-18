import Badge from "@cloudscape-design/components/badge";
import Box from "@cloudscape-design/components/box";
import Container from "@cloudscape-design/components/container";
import ContentLayout from "@cloudscape-design/components/content-layout";
import Header from "@cloudscape-design/components/header";
import KeyValuePairs from "@cloudscape-design/components/key-value-pairs";
import SpaceBetween from "@cloudscape-design/components/space-between";
import StatusIndicator from "@cloudscape-design/components/status-indicator";
import Table from "@cloudscape-design/components/table";
import type { Finding, Findings as FindingsT } from "../api/types";
import { useApi } from "../api/useApi";
import { usePanel } from "../app/context";
import { EdgeLink, NodeLink, Section } from "../components/details/common";
import { Mono, pct, TierStatus, VerdictStatus, when } from "../components/format";
import { Await, Empty, Info } from "../components/page";

function FindingDetail({ f }: { f: Finding }) {
  return (
    <SpaceBetween size="m">
      <KeyValuePairs columns={2} items={[
        { label: "Status", value: f.status === "proven" ? <StatusIndicator type="error">Proven</StatusIndicator> : <StatusIndicator type="info">{f.status}</StatusIndicator> },
        { label: "Tier", value: <TierStatus tier={f.tier} /> },
        { label: "Crown jewel", value: <NodeLink id={f.jewel} /> },
        { label: "Owner", value: f.owner ?? "-" },
        { label: "Likelihood", value: pct(f.likelihood) },
        { label: "Recommended fix", value: f.recommended_fix ?? "-" },
      ]} />
      <Section title="Steps">
        <Table
      wrapLines
          variant="embedded"
          items={f.hops}
          trackBy="edge"
          columnDefinitions={[
            { id: "edge", header: "Edge", cell: (h) => <EdgeLink id={h.edge} /> },
            { id: "route", header: "Step", cell: (h) => <Mono>{h.from} → {h.to}</Mono> },
            { id: "proven", header: "Proven", cell: (h) => (h.proven ? <StatusIndicator type="error">Yes</StatusIndicator> : <StatusIndicator type="pending">No</StatusIndicator>) },
          ]}
        />
      </Section>
    </SpaceBetween>
  );
}

export default function Findings() {
  const q = useApi<FindingsT>("/api/findings");
  const { show } = usePanel();
  return (
    <ContentLayout
      header={
        <Header
          variant="h1"
          info={<Info title="Findings">
            <p>What the latest validation run proved: each path whose steps a live or read-only check exercised,
              with the owner to notify and the fix to apply.</p>
          </Info>}
          description={q.data?.latest ? `Run ${q.data.latest.run.id}, ${when(q.data.latest.run.finishedAt)}` : undefined}
        >
          Findings
        </Header>
      }
    >
      <Await q={q}>{(d) => !d.latest
        ? <Container><Empty title="No validation run yet">Run a campaign, or `trustflow validate run`, to get findings.</Empty></Container>
        : (
          <SpaceBetween size="l">
            <Container header={<Header variant="h2">Run</Header>}>
              <KeyValuePairs columns={4} items={[
                { label: "Operator", value: `${d.latest.run.operator} (${d.latest.run.operatorKind})` },
                { label: "Connection", value: d.latest.run.connectionId },
                { label: "Live", value: d.latest.run.live ? <Badge color="severity-high">live</Badge> : "read-only" },
                { label: "Approved by", value: d.latest.run.approvedBy ?? "-" },
              ]} />
            </Container>
            <Table
      wrapLines
              header={<Header variant="h2" counter={`(${d.latest.findings.length})`}>Findings</Header>}
              items={d.latest.findings}
              trackBy="id"
              onRowClick={(e) => show({ type: "custom", title: e.detail.item.title, key: e.detail.item.id, body: <FindingDetail f={e.detail.item} /> })}
              empty={<Empty title="Nothing proven">The run did not prove any path.</Empty>}
              columnDefinitions={[
                { id: "title", header: "Finding", cell: (f) => f.title },
                { id: "tier", header: "Tier", cell: (f) => <TierStatus tier={f.tier} /> },
                { id: "status", header: "Status", cell: (f) => (f.status === "proven" ? <StatusIndicator type="error">Proven</StatusIndicator> : f.status) },
                { id: "owner", header: "Owner", cell: (f) => f.owner ?? "-" },
                { id: "fix", header: "Recommended fix", cell: (f) => f.recommended_fix ?? "-" },
              ]}
            />
            <Table
      wrapLines
              header={<Header variant="h2" counter={`(${d.latest.run.steps.length})`}>Steps of the run</Header>}
              items={d.latest.run.steps}
              trackBy={(s) => `${s.checkId}-${s.label}`}
              columnDefinitions={[
                { id: "verdict", header: "Verdict", cell: (s) => <VerdictStatus verdict={s.verdict} /> },
                { id: "check", header: "Check", cell: (s) => s.checkId },
                { id: "label", header: "Step", cell: (s) => s.label },
                { id: "edges", header: "Edges", cell: (s) => <SpaceBetween size="xxs" direction="horizontal">{s.edges.map((e) => <EdgeLink key={e} id={e} />)}</SpaceBetween> },
                { id: "detail", header: "Detail", cell: (s) => <Box variant="small">{s.detail ?? "-"}</Box> },
              ]}
            />
          </SpaceBetween>
        )}</Await>
    </ContentLayout>
  );
}
