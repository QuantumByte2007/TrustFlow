import Box from "@cloudscape-design/components/box";
import Link from "@cloudscape-design/components/link";
import SpaceBetween from "@cloudscape-design/components/space-between";
import Table from "@cloudscape-design/components/table";
import { useNavigate } from "react-router-dom";
import type { PathRef } from "../../api/types";
import { usePanel } from "../../app/context";
import { Mono, pct, TierStatus } from "../format";

/** Evidence references (file:line or object refs), shown as code lines. */
export function EvidenceList({ items }: { items: string[] }) {
  if (!items.length) return <Box color="text-status-inactive">No evidence recorded</Box>;
  return (
    <ul className="tf-evidence">
      {items.map((e) => <li key={e}><Mono>{e}</Mono></li>)}
    </ul>
  );
}

export function PathRefs({ paths, empty = "Not on any attack path" }: { paths: PathRef[]; empty?: string }) {
  const nav = useNavigate();
  const { close } = usePanel();
  return (
    <Table
      variant="embedded"
      wrapLines
      items={paths}
      trackBy="key"
      empty={<Box color="text-status-inactive">{empty}</Box>}
      columnDefinitions={[
        {
          id: "label", header: "Path",
          cell: (p) => (
            <Link onFollow={(e) => { e.preventDefault(); close(); nav(`/paths/${encodeURIComponent(p.key)}`); }}
                  href={`/paths/${encodeURIComponent(p.key)}`}>{p.label}</Link>
          ),
        },
        { id: "route", header: "Entry → crown jewel", cell: (p) => <Mono>{p.entry} → {p.jewel}</Mono> },
        { id: "tier", header: "Tier", cell: (p) => <TierStatus tier={p.tier} /> },
        { id: "p", header: "Likelihood", cell: (p) => pct(p.likelihood) },
      ]}
    />
  );
}

/** A link that opens a node in the panel. */
export function NodeLink({ id, name }: { id: string; name?: string }) {
  const { show } = usePanel();
  return (
    <Link onFollow={(e) => { e.preventDefault(); show({ type: "node", id }); }} href="#">
      {name ?? id}
    </Link>
  );
}

export function EdgeLink({ id, children }: { id: string; children?: React.ReactNode }) {
  const { show } = usePanel();
  return (
    <Link onFollow={(e) => { e.preventDefault(); show({ type: "edge", id }); }} href="#">
      {children ?? id}
    </Link>
  );
}

export function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <SpaceBetween size="xs">
      <Box variant="h3" padding={{ top: "s" }}>{title}</Box>
      {children}
    </SpaceBetween>
  );
}
