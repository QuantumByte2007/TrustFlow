import Alert from "@cloudscape-design/components/alert";
import Badge from "@cloudscape-design/components/badge";
import Box from "@cloudscape-design/components/box";
import Button from "@cloudscape-design/components/button";
import Cards from "@cloudscape-design/components/cards";
import ColumnLayout from "@cloudscape-design/components/column-layout";
import Header from "@cloudscape-design/components/header";
import SpaceBetween from "@cloudscape-design/components/space-between";
import StatusIndicator from "@cloudscape-design/components/status-indicator";
import TextFilter from "@cloudscape-design/components/text-filter";
import { useState } from "react";
import type { ProjectSummary, Tier } from "../api/types";
import { useWorkspace } from "../app/context";
import ContentLayout from "@cloudscape-design/components/content-layout";
import { Info } from "../components/page";
import { TierStatus, when } from "../components/format";

function Tiers({ tiers }: { tiers: Record<string, number> }) {
  const shown = (["Act", "Attend", "Track"] as Tier[]).filter((t) => (tiers[t] ?? 0) > 0);
  if (!shown.length) return <>-</>;
  return (
    <SpaceBetween direction="horizontal" size="s">
      {shown.map((t) => <span key={t}>{tiers[t]} <TierStatus tier={t} /></span>)}
    </SpaceBetween>
  );
}

function Status({ p }: { p: ProjectSummary }) {
  if (p.error) return <StatusIndicator type="warning">{p.error}</StatusIndicator>;
  if (!p.scanned) return <StatusIndicator type="pending">Not scanned yet</StatusIndicator>;
  return <StatusIndicator type="success">Scanned {when(p.takenAt)}</StatusIndicator>;
}

export default function Projects() {
  const ws = useWorkspace();
  const [filter, setFilter] = useState("");
  const shown = ws.projects.filter((p) =>
    `${p.id} ${p.name} ${p.description} ${p.context ?? ""}`.toLowerCase().includes(filter.toLowerCase()));
  return (
      <Cards<ProjectSummary>
        items={shown}
        trackBy="id"
        cardsPerRow={[{ cards: 1 }, { minWidth: 700, cards: 2 }, { minWidth: 1200, cards: 3 }]}
        selectedItems={ws.current ? [ws.current] : []}
        variant="full-page"
        header={<Header variant="awsui-h1-sticky" counter={`(${ws.projects.length})`}
          description={`Workspace ${ws.name}: each project is one cluster, with its own scans, campaigns and sessions.`}
          info={<Info title="Projects"><p>A project is a folder of the workspace. Add one from any kubectl context,
            then scan it:</p><pre>{"trustflow project add WORKSPACE --context CTX\ntrustflow project scan WORKSPACE PROJECT"}</pre>
            <p>New folders show up here without a restart.</p></Info>}
          actions={<Button iconName="refresh" onClick={ws.reload} ariaLabel="Refresh" />}>Projects</Header>}
        filter={<TextFilter filteringText={filter} filteringPlaceholder="Find a project"
          onChange={(e) => setFilter(e.detail.filteringText)} />}
        empty={<Box textAlign="center" color="inherit"><b>No project yet</b>
          <Box variant="p" color="inherit">trustflow project add WORKSPACE --context CTX</Box></Box>}
        cardDefinition={{
          header: (p) => (
            <SpaceBetween direction="horizontal" size="xs" alignItems="center">
              <Button variant="inline-link" onClick={() => ws.switchTo(p.id)}>{p.name}</Button>
              {ws.current?.id === p.id && <Badge color="blue">open</Badge>}
            </SpaceBetween>
          ),
          sections: [
            { id: "description", content: (p) => p.description || <Box color="text-status-inactive">{p.id}</Box> },
            { id: "status", content: (p) => <Status p={p} /> },
            {
              id: "numbers",
              content: (p) => p.scanned ? (
                <ColumnLayout columns={3} variant="text-grid">
                  <div><Box variant="awsui-key-label">Exposure</Box><Box fontSize="heading-l">{p.exposure?.toFixed(2) ?? "-"}</Box></div>
                  <div><Box variant="awsui-key-label">Attack paths</Box><Box fontSize="heading-l">{p.paths}</Box></div>
                  <div><Box variant="awsui-key-label">Validated edges</Box><Box fontSize="heading-l">{p.validated}</Box></div>
                </ColumnLayout>
              ) : null,
            },
            { id: "tiers", header: "Paths by tier", content: (p) => p.scanned ? <Tiers tiers={p.tiers} /> : "-" },
            {
              id: "cluster", header: "Cluster",
              content: (p) => (
                <SpaceBetween size="xxs">
                  <span>{p.context ? <>kubectl context <code>{p.context}</code></> : "a graph without a cluster"}</span>
                  <span>{p.nodes} nodes, {p.edges} edges, {p.connections} connection{p.connections === 1 ? "" : "s"}</span>
                  <span>{p.sessions ? <StatusIndicator type="success">Validation sessions on</StatusIndicator>
                    : <StatusIndicator type="stopped">Read-only (no sandbox)</StatusIndicator>}</span>
                </SpaceBetween>
              ),
            },
          ],
        }}
      />
  );
}

export function NotScanned({ project }: { project: ProjectSummary }) {
  return (
    <ContentLayout header={<Header variant="h1" description={project.description}>{project.name}</Header>}>
      <Alert type="info" header="This project has not been scanned yet">
        <SpaceBetween size="s">
          <span>Its cluster is the kubectl context <code>{project.context ?? "-"}</code>. Scan it, and the dashboard,
            attack paths and campaigns appear here:</span>
          <pre style={{ margin: 0 }}>{`trustflow project scan WORKSPACE ${project.id}`}</pre>
        </SpaceBetween>
      </Alert>
    </ContentLayout>
  );
}
