import Alert from "@cloudscape-design/components/alert";
import Box from "@cloudscape-design/components/box";
import KeyValuePairs from "@cloudscape-design/components/key-value-pairs";
import SpaceBetween from "@cloudscape-design/components/space-between";
import Spinner from "@cloudscape-design/components/spinner";
import Table from "@cloudscape-design/components/table";
import type { EdgeRef, NodeDetail } from "../../api/types";
import { useApi } from "../../api/useApi";
import { usePanelTitle } from "../../app/context";
import { EdgeStatusIndicator, Effort, num, pct, RoleBadge } from "../format";
import { EdgeLink, EvidenceList, NodeLink, PathRefs, Section } from "./common";

function EdgeTable({ items, dir }: { items: EdgeRef[]; dir: "from" | "to" }) {
  return (
    <Table
      variant="embedded"
      wrapLines
      items={items}
      trackBy="id"
      empty={<Box color="text-status-inactive">None</Box>}
      columnDefinitions={[
        { id: "node", header: dir === "from" ? "From" : "To", cell: (r) => <NodeLink id={r.node.id} name={r.node.name} /> },
        { id: "kind", header: "Step", cell: (r) => <EdgeLink id={r.id}>{r.kind}</EdgeLink> },
        { id: "status", header: "Status", cell: (r) => <EdgeStatusIndicator status={r.status} /> },
        { id: "p", header: "Likelihood", cell: (r) => pct(r.likelihood) },
      ]}
    />
  );
}

function describe(obj: Record<string, unknown> | null): string {
  if (!obj) return "-";
  return Object.entries(obj).filter(([, v]) => v !== null && v !== "").map(([k, v]) => `${k}: ${v}`).join(" · ");
}

export default function NodePanel({ id }: { id: string }) {
  const { data: n, error } = useApi<NodeDetail>(`/api/graph/nodes/${encodeURIComponent(id)}`);
  usePanelTitle(n?.name);
  if (error) return <Alert type="error">{error.message}</Alert>;
  if (!n) return <Spinner />;
  return (
    <SpaceBetween size="m">
      <SpaceBetween size="xs" direction="horizontal"><RoleBadge role={n.role} /><Box color="text-body-secondary">{n.kind}</Box></SpaceBetween>

      {n.fix && (
        <Alert type={n.fix.inCut ? "info" : "success"} header={n.fix.fix ?? "Fix not designed yet"}>
          {n.fix.inCut ? "Part of the cheapest cut. " : ""}
          {n.fix.deltaExposure != null ? `Removing this pivot lowers exposure by ${num(n.fix.deltaExposure)}. ` : ""}
          Effort: <Effort effort={n.fix.effort} />
        </Alert>
      )}

      <KeyValuePairs
        columns={2}
        items={[
          { label: "Id", value: n.id },
          { label: "Role", value: n.role },
          ...(n.role === "entry" ? [{ label: "Entry point", value: describe(n.entry) }] : []),
          ...(n.role === "jewel" ? [{ label: "Crown jewel", value: describe(n.crownJewel) }] : []),
          ...(n.choke ? [
            { label: "Paths through it", value: String(n.choke.pathsThrough) },
            { label: "Entry → jewel pairs it cuts alone", value: String(n.choke.pairsCut) },
          ] : []),
        ]}
      />

      <Section title="Evidence"><EvidenceList items={n.evidence} /></Section>
      <Section title={`Reached from (${n.incoming.length})`}><EdgeTable items={n.incoming} dir="from" /></Section>
      <Section title={`Leads to (${n.outgoing.length})`}><EdgeTable items={n.outgoing} dir="to" /></Section>
      <Section title={`Attack paths (${n.paths.length})`}><PathRefs paths={n.paths} /></Section>
    </SpaceBetween>
  );
}
