import Alert from "@cloudscape-design/components/alert";
import Box from "@cloudscape-design/components/box";
import KeyValuePairs from "@cloudscape-design/components/key-value-pairs";
import Link from "@cloudscape-design/components/link";
import SpaceBetween from "@cloudscape-design/components/space-between";
import Spinner from "@cloudscape-design/components/spinner";
import Table from "@cloudscape-design/components/table";
import type { EdgeDetail } from "../../api/types";
import { useApi } from "../../api/useApi";
import { usePanelTitle } from "../../app/context";
import { attackUrl, EdgeStatusIndicator, Effort, Mono, num, pct, VerdictStatus, when } from "../format";
import { EdgeLink, EvidenceList, NodeLink, PathRefs, Section } from "./common";

export default function EdgePanel({ id }: { id: string }) {
  const { data: e, error } = useApi<EdgeDetail>(`/api/graph/edges/${encodeURIComponent(id)}`);
  usePanelTitle(e ? `${e.kind} (${e.id})` : undefined);
  if (error) return <Alert type="error">{error.message}</Alert>;
  if (!e) return <Spinner />;
  const latest = e.verdicts[0];
  return (
    <SpaceBetween size="m">
      <Box>
        <NodeLink id={e.source.id} name={e.source.name} /> <Box variant="span" color="text-status-inactive">→</Box>{" "}
        <NodeLink id={e.target.id} name={e.target.name} />
      </Box>

      {latest && (
        <Alert type={latest.verdict === "holds" ? "error" : latest.verdict === "blocked" ? "success" : "info"}
               header={`Last validation: ${latest.verdict}`}>
          {latest.label} ({latest.checkId}, {when(latest.at)})
        </Alert>
      )}

      <KeyValuePairs
        columns={2}
        items={[
          { label: "Status", value: <EdgeStatusIndicator status={e.status} /> },
          { label: "Likelihood", value: <>{pct(e.likelihood)} <small>(difficulty {num(e.difficulty)})</small></>, info: undefined },
          {
            label: "MITRE ATT&CK",
            value: e.attack.length
              ? <SpaceBetween size="xxs" direction="horizontal">
                  {e.attack.map((t) => <Link key={t} external href={attackUrl(t)}>{t}</Link>)}
                </SpaceBetween>
              : "-",
          },
          { label: "Detected", value: e.detected },
          { label: "Precondition", value: e.precondition ? <>{e.precondition} ({pct(e.preconditionLikelihood ?? 0)})</> : "None" },
          { label: "First seen", value: when(e.firstSeen) },
          { label: "Found by", value: <Mono>{e.producer}</Mono> },
          { label: "Controls", value: e.controls.length ? e.controls.join(", ") : "-" },
        ]}
      />

      {e.parallel.length > 0 && (
        <Box variant="small">
          Other ways between the same two nodes: {e.parallel.map((p) => <EdgeLink key={p} id={p}>{p} </EdgeLink>)}
        </Box>
      )}

      <Section title="Evidence"><EvidenceList items={e.evidence} /></Section>

      <Section title={`Attack paths through this edge (${e.paths.length})`}><PathRefs paths={e.paths} /></Section>

      <Section title="Fixes that cut it">
        <Table
          variant="embedded"
      wrapLines
          items={e.fixes}
          trackBy="node"
          empty={<Box color="text-status-inactive">No fix designed for either end</Box>}
          columnDefinitions={[
            { id: "fix", header: "Fix", cell: (f) => f.fix ?? <i>to design</i> },
            { id: "node", header: "Removes", cell: (f) => <NodeLink id={f.node} name={f.name} /> },
            { id: "effort", header: "Effort", cell: (f) => <Effort effort={f.effort} /> },
            { id: "gain", header: "Exposure removed", cell: (f) => (f.deltaExposure == null ? "-" : num(f.deltaExposure)) },
          ]}
        />
      </Section>

      <Section title="Validation">
        <Table
          variant="embedded"
      wrapLines
          items={e.verdicts}
          trackBy={(v) => `${v.runId}-${v.checkId}-${v.label}`}
          empty={<Box color="text-status-inactive">
            Never exercised.{e.checks.length ? ` Playbook checks that can prove it: ${e.checks.map((c) => c.id).join(", ")}.` : " No playbook check covers it yet."}
          </Box>}
          columnDefinitions={[
            { id: "verdict", header: "Verdict", cell: (v) => <VerdictStatus verdict={v.verdict} /> },
            { id: "step", header: "Step", cell: (v) => v.label },
            { id: "run", header: "Run", cell: (v) => <Mono>{v.runId}</Mono> },
            { id: "at", header: "When", cell: (v) => when(v.at) },
          ]}
        />
      </Section>
    </SpaceBetween>
  );
}
