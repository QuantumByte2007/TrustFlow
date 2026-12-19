import { useCollection } from "@cloudscape-design/collection-hooks";
import Alert from "@cloudscape-design/components/alert";
import Box from "@cloudscape-design/components/box";
import Button from "@cloudscape-design/components/button";
import Header from "@cloudscape-design/components/header";
import KeyValuePairs from "@cloudscape-design/components/key-value-pairs";
import Pagination from "@cloudscape-design/components/pagination";
import SegmentedControl from "@cloudscape-design/components/segmented-control";
import SpaceBetween from "@cloudscape-design/components/space-between";
import StatusIndicator from "@cloudscape-design/components/status-indicator";
import Table from "@cloudscape-design/components/table";
import TextFilter from "@cloudscape-design/components/text-filter";
import { useState } from "react";
import { api } from "../api/client";
import type { PermissionCheck, PermissionChecks, PermissionVerdict } from "../api/types";
import { useApi } from "../api/useApi";
import { errorText, useAuth, useFlash, usePanel } from "../app/context";
import { EdgeLink, NodeLink, Section } from "../components/details/common";
import { ago, Mono, when } from "../components/format";
import { Empty } from "../components/page";

/** What the cluster's authorizer said about one permission edge (validation/domain/permissions.py). */
export function PermissionVerdictStatus({ verdict }: { verdict: PermissionVerdict["verdict"] }) {
  if (verdict === "allowed") return <StatusIndicator type="error">Allowed</StatusIndicator>;
  if (verdict === "denied") return <StatusIndicator type="success">Denied</StatusIndicator>;
  return <StatusIndicator type="info">Unknown</StatusIndicator>;
}

const can = (kind: string) => ({
  CAN_LIST_SECRETS: "read secrets",
  TOKEN_LIST: "list service account tokens",
  TOKEN_BRUTEFORCE: "get service account tokens",
  POD_EXEC: "exec into pods",
  POD_ATTACH: "attach to pods",
  CONTAINER_ATTACH: "attach to containers",
  POD_PATCH: "patch pods",
  IDENTITY_IMPERSONATE: "impersonate",
}[kind] ?? kind);

function VerdictDetail({ v, check }: { v: PermissionVerdict; check: PermissionCheck }) {
  return (
    <SpaceBetween size="m">
      <PermissionVerdictStatus verdict={v.verdict} />
      <Box>{v.reason}</Box>
      <KeyValuePairs columns={2} items={[
        { label: "Identity", value: <NodeLink id={v.source} name={v.subject} /> },
        { label: "Target", value: <NodeLink id={v.target} /> },
        { label: "Edge", value: v.edge ? <EdgeLink id={v.edge}><Mono>{v.kind}</Mono></EdgeLink> : <Mono>{v.kind}</Mono> },
        { label: "Checked", value: `${when(check.at)} by ${check.by}` },
      ]} />
      <Section title="What the cluster was asked">
        <Box variant="small" color="text-body-secondary">
          A SubjectAccessReview for each question, sent with the project's kubectl context ({check.context}). The
          edge holds if any answer is yes. It is read-only: nothing is created and nobody is impersonated.
        </Box>
        <ul>{v.asked.map((q) => <li key={q}><Mono>{q}</Mono></li>)}</ul>
      </Section>
      {!v.edge && <Alert type="info">The current graph no longer has this edge: a newer scan dropped it.</Alert>}
    </SpaceBetween>
  );
}

export default function PermissionFindings() {
  const auth = useAuth();
  const flash = useFlash();
  const { show } = usePanel();
  const q = useApi<PermissionChecks>("/api/permission-checks", 15000);
  const [filter, setFilter] = useState("all");
  const [busy, setBusy] = useState(false);
  const check = q.data?.latest ?? null;
  const all = check?.verdicts ?? [];
  const chosen = filter === "all" ? all : all.filter((v) => v.verdict === filter);
  // a few hundred wrapped rows at once froze the page for seconds: show them a page at a time, as Paths does
  const { items, collectionProps, filterProps, paginationProps, filteredItemsCount } = useCollection(chosen, {
    filtering: {
      filteringFunction: (v, text) =>
        `${v.subject} ${can(v.kind)} ${v.kind} ${v.target} ${v.reason}`.toLowerCase().includes(text.toLowerCase()),
    },
    pagination: { pageSize: 25 },
  });

  const run = async () => {
    setBusy(true);
    try {
      const c = await api.post<PermissionCheck>("/api/permission-checks");
      flash.push({ type: "success", content: `Permission check: ${c.counts.allowed} allowed, ${c.counts.denied} denied, ${c.counts.unknown} unknown` });
      q.reload();
    } catch (e) {
      flash.push({ type: "error", header: "Could not ask the cluster", content: errorText(e) });
    } finally {
      setBusy(false);
    }
  };

  if (q.data && !q.data.available) {
    return (
      <Alert type="info" header="This project names no cluster">
        Permission checks ask a project's cluster through its kubectl context (project.yaml: cluster.context).
      </Alert>
    );
  }
  const open = (v: PermissionVerdict) =>
    check && show({ type: "custom", title: `${v.subject}: ${can(v.kind)}`, key: `${v.source}|${v.kind}|${v.target}`,
                    body: <VerdictDetail v={v} check={check} /> });
  const skipped = Object.entries(check?.skipped ?? {});
  return (
    <SpaceBetween size="m">
      {check && !check.applies && (
        <Alert type="warning" header="A newer scan replaced the graph this check describes">
          Its verdicts no longer change the graph. Run the check again to decide the new graph's edges.
        </Alert>
      )}
      <Table
        {...collectionProps}
        wrapLines
        loading={q.loading && !q.data}
        items={items}
        filter={<TextFilter {...filterProps} filteringPlaceholder="Find an identity, a permission or a binding"
                            countText={`${filteredItemsCount ?? 0} matches`} />}
        pagination={<Pagination {...paginationProps} />}
        trackBy={(v) => `${v.source}|${v.kind}|${v.target}`}
        onRowClick={(e) => open(e.detail.item)}
        header={
          <Header
            counter={`(${all.length})`}
            description={check
              ? `Checked ${ago(check.at)} by ${check.by}, with kubectl context ${check.context}. Allowed validates the edge; denied refutes it, and its paths drop out.`
              : "Ask the cluster whether each identity really holds the permission its edges stand for. Read-only; it also runs after every project scan."}
            actions={
              <SpaceBetween size="xs" direction="horizontal">
                <SegmentedControl
                  selectedId={filter}
                  onChange={(e) => setFilter(e.detail.selectedId)}
                  options={[
                    { id: "all", text: `All ${all.length}` },
                    { id: "denied", text: `Denied ${check?.counts.denied ?? 0}` },
                    { id: "allowed", text: `Allowed ${check?.counts.allowed ?? 0}` },
                    { id: "unknown", text: `Unknown ${check?.counts.unknown ?? 0}` },
                  ]}
                />
                <Button iconName="refresh" loading={busy} disabled={!auth.me}
                        disabledReason="Sign in to run a check" onClick={run}>
                  Check now
                </Button>
              </SpaceBetween>
            }
          >
            Permission checks
          </Header>
        }
        empty={<Empty title="No permission check yet">Run one with Check now, or `trustflow project check`.</Empty>}
        columnDefinitions={[
          { id: "verdict", header: "Verdict", minWidth: 110, cell: (v) => <PermissionVerdictStatus verdict={v.verdict} /> },
          { id: "subject", header: "Identity", cell: (v) => v.subject },
          { id: "can", header: "Can", cell: (v) => can(v.kind) },
          { id: "target", header: "Target", cell: (v) => (v.edge ? <EdgeLink id={v.edge}>{v.target}</EdgeLink> : <Mono>{v.target}</Mono>) },
          { id: "reason", header: "Cluster's answer", cell: (v) => <Box variant="small">{v.reason}</Box> },
        ]}
      />
      {skipped.length > 0 && (
        <Box variant="small" color="text-body-secondary">
          Identity edges no permission decides, left to live tests in a validation session:{" "}
          {skipped.map(([k, n]) => `${k} (${n})`).join(", ")}.
        </Box>
      )}
    </SpaceBetween>
  );
}
