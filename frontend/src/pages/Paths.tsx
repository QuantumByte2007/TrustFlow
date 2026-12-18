import { useCollection } from "@cloudscape-design/collection-hooks";
import Box from "@cloudscape-design/components/box";
import Button from "@cloudscape-design/components/button";
import Header from "@cloudscape-design/components/header";
import Link from "@cloudscape-design/components/link";
import Pagination from "@cloudscape-design/components/pagination";
import SegmentedControl from "@cloudscape-design/components/segmented-control";
import SpaceBetween from "@cloudscape-design/components/space-between";
import StatusIndicator from "@cloudscape-design/components/status-indicator";
import Table from "@cloudscape-design/components/table";
import TextFilter from "@cloudscape-design/components/text-filter";
import { useMemo, useState, type ReactElement } from "react";
import { useNavigate } from "react-router-dom";
import type { AttackPath, Sla, SlaPoint } from "../api/types";
import { useApi } from "../api/useApi";
import { usePanel } from "../app/context";
import { pct, TierStatus } from "../components/format";
import { Empty, Info } from "../components/page";

type Row = AttackPath & { sla?: SlaPoint; entryName: string; jewelName: string };

const SLA_STATUS: Record<string, ReactElement> = {
  VIOLATED: <StatusIndicator type="error">Late</StatusIndicator>,
  DUE_SOON: <StatusIndicator type="warning">Due soon</StatusIndicator>,
  ON_TRACK: <StatusIndicator type="success">On track</StatusIndicator>,
};

export default function Paths() {
  const paths = useApi<AttackPath[]>("/api/paths");
  const sla = useApi<Sla>("/api/sla");
  const nav = useNavigate();
  const { show } = usePanel();
  const [tier, setTier] = useState("all");
  const [selected, setSelected] = useState<Row[]>([]);

  const rows: Row[] = useMemo(() => {
    const bySla = new Map((sla.data?.points ?? []).map((p) => [p.path.split(" > ").join(">"), p]));
    return (paths.data ?? [])
      .filter((p) => tier === "all" || p.tier === tier)
      .map((p) => ({ ...p, sla: bySla.get(p.key), entryName: p.names[0], jewelName: p.names[p.names.length - 1] }));
  }, [paths.data, sla.data, tier]);

  const { items, collectionProps, filterProps, paginationProps, filteredItemsCount } = useCollection(rows, {
    filtering: {
      empty: <Empty title="No attack paths">Nothing connects an entry point to a crown jewel in this snapshot.</Empty>,
      noMatch: <Empty title="No match" />,
      filteringFunction: (r, text) => {
        const t = text.toLowerCase();
        return [r.label, r.entryName, r.jewelName, ...r.names, ...r.hops.map((h) => h.kind), ...r.hops.flatMap((h) => h.attack)]
          .some((s) => s.toLowerCase().includes(t));
      },
    },
    sorting: { defaultState: { sortingColumn: { sortingField: "likelihood" }, isDescending: true } },
    pagination: { pageSize: 25 },
    selection: {},
  });

  const open = (r: Row) => nav(`/paths/${encodeURIComponent(r.key)}`);

  return (
    <Table
      {...collectionProps}
      variant="full-page"
      stickyHeader
      loading={paths.loading && !paths.data}
      loadingText="Loading attack paths"
      items={items}
      trackBy="key"
      selectionType="single"
      selectedItems={selected}
      onSelectionChange={(e) => {
        setSelected(e.detail.selectedItems);
        const r = e.detail.selectedItems[0];
        if (r) show({ type: "path", key: r.key });
      }}
      onRowClick={(e) => { setSelected([e.detail.item]); show({ type: "path", key: e.detail.item.key }); }}
      header={
        <Header
          variant="awsui-h1-sticky"
          counter={paths.data ? `(${paths.data.length})` : undefined}
          info={<Info title="Attack paths">
            <p>Every route from an entry point (internet, a compromised pod, a leaked credential) to a crown jewel,
              with the chance an attacker gets through: the product of each step's likelihood.</p>
            <p>Click a row for the steps; <b>View on graph</b> draws it.</p>
          </Info>}
          actions={
            <SpaceBetween size="xs" direction="horizontal">
              <SegmentedControl
                selectedId={tier}
                onChange={(e) => setTier(e.detail.selectedId)}
                label="Tier"
                options={[{ id: "all", text: "All" }, { id: "Act", text: "Act" }, { id: "Attend", text: "Attend" }, { id: "Track", text: "Track" }]}
              />
              <Button variant="primary" disabled={!selected.length} onClick={() => selected[0] && open(selected[0])}>View on graph</Button>
            </SpaceBetween>
          }
        >
          Attack paths
        </Header>
      }
      filter={<TextFilter {...filterProps} filteringPlaceholder="Find a path, node, step or ATT&CK id"
                          countText={`${filteredItemsCount ?? 0} matches`} />}
      pagination={<Pagination {...paginationProps} />}
      columnDefinitions={[
        {
          id: "label", header: "Path", sortingField: "label",
          cell: (r) => <Link href={`/paths/${encodeURIComponent(r.key)}`} onFollow={(e) => { e.preventDefault(); open(r); }}>{r.label}</Link>,
        },
        { id: "entry", header: "Entry point", sortingField: "entryName", cell: (r) => r.entryName },
        { id: "jewel", header: "Crown jewel", sortingField: "jewelName", cell: (r) => <b>{r.jewelName}</b> },
        { id: "steps", header: "Steps", cell: (r) => r.hops.length, sortingComparator: (a, b) => a.hops.length - b.hops.length },
        { id: "likelihood", header: "Likelihood", sortingField: "likelihood", cell: (r) => pct(r.likelihood) },
        { id: "tier", header: "Tier", sortingField: "tier", cell: (r) => <TierStatus tier={r.tier} /> },
        { id: "sla", header: "SLA", cell: (r) => (r.sla ? SLA_STATUS[r.sla.status] : "-") },
        { id: "owner", header: "Owner", cell: (r) => r.sla?.owner ?? <Box color="text-status-inactive">-</Box> },
        {
          id: "validated", header: "Validated",
          cell: (r) => (r.validated ? <StatusIndicator type="error">Proven</StatusIndicator> : <StatusIndicator type="pending">Not yet</StatusIndicator>),
        },
      ]}
    />
  );
}
