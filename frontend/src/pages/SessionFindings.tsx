import Badge from "@cloudscape-design/components/badge";
import Box from "@cloudscape-design/components/box";
import Button from "@cloudscape-design/components/button";
import Header from "@cloudscape-design/components/header";
import KeyValuePairs from "@cloudscape-design/components/key-value-pairs";
import Link from "@cloudscape-design/components/link";
import SegmentedControl from "@cloudscape-design/components/segmented-control";
import SpaceBetween from "@cloudscape-design/components/space-between";
import Table from "@cloudscape-design/components/table";
import { useState } from "react";
import { useNavigate } from "react-router-dom";
import type { EdgeStatus, SessionResult } from "../api/types";
import { useApi } from "../api/useApi";
import { scoped } from "../api/client";
import { useAuth, usePanel } from "../app/context";
import { EdgeLink, Section } from "../components/details/common";
import { ago, attackUrl, EdgeStatusIndicator, Mono, SessionStateStatus, VerdictStatus, when } from "../components/format";
import { Empty } from "../components/page";
import { NeedsLogin } from "./Validation";

const short = (technique: string) => technique.split(".").slice(1).join(" · ") || technique;
const title = (r: SessionResult) => (r.source === "manual" ? r.technique : short(r.technique));

function AttackLinks({ ids }: { ids: string[] }) {
  if (!ids.length) return <>-</>;
  return (
    <SpaceBetween size="xs" direction="horizontal">
      {ids.map((id) => <Link key={id} href={attackUrl(id)} external>{id}</Link>)}
    </SpaceBetween>
  );
}

function Operator({ r }: { r: SessionResult }) {
  if (r.source === "manual")
    return <SpaceBetween size="xxs" direction="horizontal"><Badge color="grey">by hand</Badge><span>{r.recordedBy ?? r.operator}</span></SpaceBetween>;
  return r.mode === "agentic"
    ? <SpaceBetween size="xxs" direction="horizontal"><Badge color="blue">agent</Badge><span>{r.operator}</span></SpaceBetween>
    : <span>{r.operator}</span>;
}

function ResultDetail({ r }: { r: SessionResult }) {
  const nav = useNavigate();
  const onPaths = r.edges.filter((e) => e.onCampaignPath).length;
  const validated = r.edges.filter((e) => e.validated).length;
  return (
    <SpaceBetween size="m">
      <SpaceBetween size="s" direction="horizontal" alignItems="center">
        <VerdictStatus verdict={r.verdict} />
        <Box variant="small">{r.summary}</Box>
      </SpaceBetween>
      <KeyValuePairs columns={3} items={[
        { label: r.source === "manual" ? "Finding" : "Technique",
          value: r.source === "manual" ? r.technique : <Mono>{r.technique}</Mono> },
        { label: "ATT&CK", value: <AttackLinks ids={r.attack} /> },
        { label: "When", value: when(r.at) },
        { label: "Campaign", value: r.campaignTitle },
        { label: "Run by", value: <Operator r={r} /> },
        { label: "Approved by", value: r.approvedBy ?? "-" },
        { label: "Session", value: <Mono>{r.sessionId}</Mono> },
        { label: "Session state", value: <SessionStateStatus state={r.sessionState} /> },
        { label: "Started by", value: r.startedBy },
      ]} />
      <Button iconName="script" onClick={() => nav("/validation/sessions", { state: { open: r.sessionId } })}>
        Open the session log
      </Button>
      {r.source === "manual" ? (
        <Section title="Evidence">
          <SpaceBetween size="xs">
            {r.note && <Box>{r.note}</Box>}
            {r.evidence.length
              ? r.evidence.map((f) => <Link key={f} external href={scoped(`/api/sessions/${r.sessionId}/files/${f}`)}>{f}</Link>)
              : <Box variant="small" color="text-body-secondary">No file attached: the session's shell recording has the rest.</Box>}
          </SpaceBetween>
        </Section>
      ) : (
        <Section title="Output">
          {r.output.length
            ? <pre className="tf-output">{r.output.join("\n")}</pre>
            : <Box variant="small" color="text-body-secondary">The tool printed nothing.</Box>}
        </Section>
      )}
      <Section title={r.source === "manual" ? `Graph edges (${r.edges.length})` : `Graph edges of the same technique (${r.edges.length})`}>
        <Box variant="small" color="text-body-secondary">
          Edges whose ATT&CK ids match this technique{onPaths ? `, the ${onPaths} on the campaign's paths first` : ""}.{" "}
          {validated > 0
            ? `This verdict validated ${validated} of them: they are on the paths the campaign set out to prove.`
            : r.verdict === "holds"
              ? "A holds verdict validates the matching edges on the campaign's paths: this campaign named none, so it validated none."
              : "Only a holds verdict validates edges. Blocked and error ran as the sandbox's account, not as each edge's own workload, so they refute nothing."}
        </Box>
        {r.edges.length > 0 && (
          <Table
            variant="embedded"
            wrapLines
            items={r.edges}
            trackBy="edge"
            columnDefinitions={[
              { id: "edge", header: "Edge", cell: (e) => <EdgeLink id={e.edge}>{e.source} → {e.target}</EdgeLink> },
              { id: "kind", header: "Kind", cell: (e) => <Mono>{e.kind}</Mono> },
              { id: "status", header: "Status", cell: (e) => <EdgeStatusIndicator status={e.status as EdgeStatus} /> },
              { id: "path", header: "Campaign path", cell: (e) => (e.onCampaignPath ? "yes" : "-") },
              { id: "validated", header: "Validated here", cell: (e) => (e.validated ? <Badge color="severity-high">validated</Badge> : "-") },
            ]}
          />
        )}
      </Section>
    </SpaceBetween>
  );
}

export default function SessionFindings() {
  const auth = useAuth();
  const q = useApi<SessionResult[]>(auth.me ? "/api/findings/sessions" : null, 10000);
  const { show } = usePanel();
  const [filter, setFilter] = useState("all");
  const all = q.data ?? [];
  const count = (v: string) => all.filter((r) => r.verdict === v).length;
  const items = filter === "all" ? all : all.filter((r) => r.verdict === filter);
  const open = (r: SessionResult) =>
    show({ type: "custom", title: `${title(r)}: ${r.verdict}`, key: `${r.sessionId}-${r.seq}`, body: <ResultDetail r={r} /> });
  return (
    <NeedsLogin>
      <Table
        wrapLines
        loading={q.loading && !q.data}
        items={items}
        trackBy={(r) => `${r.sessionId}-${r.seq}`}
        onRowClick={(e) => open(e.detail.item)}
        header={
          <Header
            counter={`(${all.length})`}
            description="Every technique a validation session detonated, with the verdict the sandbox recorded, and every finding an operator recorded by hand. Click one for its output or evidence and the graph edges it is about."
            actions={
              <SegmentedControl
                selectedId={filter}
                onChange={(e) => setFilter(e.detail.selectedId)}
                options={[
                  { id: "all", text: `All ${all.length}` },
                  { id: "holds", text: `Holds ${count("holds")}` },
                  { id: "blocked", text: `Blocked ${count("blocked")}` },
                  { id: "error", text: `Error ${count("error")}` },
                ]}
              />
            }
          >
            Session verdicts
          </Header>
        }
        empty={<Empty title="No session verdict yet">Start a session from an approved campaign: every detonation lands here.</Empty>}
        columnDefinitions={[
          { id: "verdict", header: "Verdict", cell: (r) => <VerdictStatus verdict={r.verdict} /> },
          { id: "technique", header: "Technique", cell: (r) => <Link onFollow={(e) => { e.preventDefault(); open(r); }} href="#">{title(r)}</Link> },
          { id: "attack", header: "ATT&CK", cell: (r) => <AttackLinks ids={r.attack} /> },
          { id: "campaign", header: "Campaign", cell: (r) => r.campaignTitle },
          { id: "operator", header: "Run by", cell: (r) => <Operator r={r} /> },
          { id: "edges", header: "Graph edges", cell: (r) => {
            const v = r.edges.filter((e) => e.validated).length;
            return r.edges.length ? (v ? `${r.edges.length} (${v} validated)` : r.edges.length) : "-";
          } },
          { id: "at", header: "When", cell: (r) => ago(r.at) },
        ]}
      />
    </NeedsLogin>
  );
}
