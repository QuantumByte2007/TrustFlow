import Alert from "@cloudscape-design/components/alert";
import Badge from "@cloudscape-design/components/badge";
import Box from "@cloudscape-design/components/box";
import Button from "@cloudscape-design/components/button";
import Header from "@cloudscape-design/components/header";
import KeyValuePairs from "@cloudscape-design/components/key-value-pairs";
import Modal from "@cloudscape-design/components/modal";
import SpaceBetween from "@cloudscape-design/components/space-between";
import Table from "@cloudscape-design/components/table";
import Textarea from "@cloudscape-design/components/textarea";
import FormField from "@cloudscape-design/components/form-field";
import { useEffect, useState, type ReactNode } from "react";
import { useLocation, useNavigate } from "react-router-dom";
import { api } from "../api/client";
import type { AgentStatus, Campaign, Session } from "../api/types";
import { useApi } from "../api/useApi";
import { errorText, useAuth, useFlash, usePanel } from "../app/context";
import { Section } from "../components/details/common";
import StatusIndicator from "@cloudscape-design/components/status-indicator";
import { CampaignStatus, Mono, SessionStateStatus, VerdictStatus, when, ago } from "../components/format";
import { Empty, Info } from "../components/page";
import Terminal from "../components/Terminal";
import RecordFinding from "../components/RecordFinding";
import CastReplay from "../components/CastReplay";
import Grid from "@cloudscape-design/components/grid";
import Link from "@cloudscape-design/components/link";
import { scoped } from "../api/client";

const ACTIVE = new Set(["provisioning", "ready", "stopping", "cleaning_up"]);

/** Login gate for the validation pages. */
export function NeedsLogin({ children }: { children: ReactNode }) {
  const auth = useAuth();
  const nav = useNavigate();
  if (!auth.enabled) {
    return (
      <Alert type="info" header="Validation sessions are not switched on for this server">
        Start it with <code>trustflow serve … --team --users --state --key --sandbox</code> to request campaigns,
        approve them and run sandbox sessions. See lab/sandbox/README.md.
      </Alert>
    );
  }
  if (!auth.ready) return null;
  if (!auth.me) {
    return (
      <Alert type="info" header="Sign in to see campaigns and sessions"
             action={<Button onClick={() => nav("/login", { state: { from: location.pathname } })}>Sign in</Button>}>
        Campaigns and sessions are tied to who requests, approves and runs them.
      </Alert>
    );
  }
  return <>{children}</>;
}

// ---- campaigns ----------------------------------------------------------------------------------------------------

function CampaignDetail({ c, onChanged }: { c: Campaign; onChanged: () => void }) {
  const auth = useAuth();
  const flash = useFlash();
  const nav = useNavigate();
  const [busy, setBusy] = useState("");
  const [rejecting, setRejecting] = useState(false);
  const [reason, setReason] = useState("");
  const me = auth.me?.member;
  const expired = new Date(c.expiresAt).getTime() <= Date.now();

  const act = async (what: string, run: () => Promise<unknown>, ok: string) => {
    setBusy(what);
    try {
      await run();
      flash.push({ type: "success", content: ok });
      onChanged();
    } catch (e) {
      flash.push({ type: "error", header: `Could not ${what}`, content: errorText(e) });
    } finally {
      setBusy("");
    }
  };

  const canApprove = auth.can("approver") && c.requestedBy !== me && c.status === "requested" && !expired;
  // one session per campaign: if one runs, open it instead of starting another
  const sessions = useApi<Session[]>(auth.me ? "/api/sessions" : null);
  const running = (sessions.data ?? []).find((s) => s.campaignId === c.id && ACTIVE.has(s.state));
  const canStart = auth.can("validator") && c.status === "approved" && !c.approvalProblems.length && !expired && !running;

  return (
    <SpaceBetween size="m">
      {c.approvalProblems.length > 0 && (
        <Alert type="warning" header="The approval no longer holds">{c.approvalProblems.join("; ")}</Alert>
      )}
      {expired && <Alert type="info">This campaign expired {when(c.expiresAt)}.</Alert>}
      <SpaceBetween size="xs" direction="horizontal">
        {canStart && (
          <Button variant="primary" loading={busy === "start a session"} onClick={() => act("start a session", async () => {
            const s = await api.post<Session>("/api/sessions", { campaignId: c.id });
            nav("/validation/sessions", { state: { open: s.id } });
          }, "Session started")}>Start session</Button>
        )}
        {running && (
          <Button variant="primary" onClick={() => nav("/validation/sessions", { state: { open: running.id } })}>
            Open session
          </Button>
        )}
        {canApprove && (
          <Button variant={canStart ? "normal" : "primary"} loading={busy === "approve"}
                  onClick={() => act("approve", () => api.post(`/api/campaigns/${c.id}/approve`), `Campaign ${c.id} approved`)}>
            Approve
          </Button>
        )}
        {canApprove && <Button onClick={() => setRejecting(true)}>Reject</Button>}
      </SpaceBetween>
      {c.status === "requested" && c.requestedBy === me && (
        <Box variant="small" color="text-body-secondary">You requested this campaign: another approver has to approve it.</Box>
      )}
      <KeyValuePairs columns={2} items={[
        { label: "Status", value: <CampaignStatus status={c.status} problems={c.approvalProblems} expiresAt={c.expiresAt} /> },
        { label: "Mode", value: c.mode === "agentic" ? <Badge color="blue">agentic</Badge> : <Badge>manual</Badge> },
        { label: "Live", value: c.live ? <Badge color="severity-high">live</Badge> : "read-only" },
        { label: "Connection", value: <Mono>{c.connectionId}</Mono> },
        { label: "Requested by", value: `${c.requestedBy}, ${when(c.requestedAt)}` },
        { label: "Expires", value: when(c.expiresAt) },
        ...(c.approval ? [{ label: "Approved by", value: `${c.approval.approver}, ${when(c.approval.at)}` },
          { label: "Signature key", value: <Mono>{c.approval.keyId}</Mono> }] : []),
        ...(c.rejection ? [{ label: "Rejected by", value: `${c.rejection.by}: ${c.rejection.reason || "no reason given"}` }] : []),
      ]} />
      <Section title={`Techniques (${c.techniques.length})`}>
        {c.techniques.length ? <ul className="tf-evidence">{c.techniques.map((t) => <li key={t}><Mono>{t}</Mono></li>)}</ul>
          : <Box color="text-status-inactive">None: read-only checks only</Box>}
      </Section>
      {c.paths.length > 0 && <Section title="Paths it sets out to prove"><Box>{c.paths.join(", ")}</Box></Section>}

      <Modal
        visible={rejecting}
        onDismiss={() => setRejecting(false)}
        header={`Reject ${c.title}`}
        footer={<Box float="right"><SpaceBetween size="xs" direction="horizontal">
          <Button variant="link" onClick={() => setRejecting(false)}>Cancel</Button>
          <Button variant="primary" loading={busy === "reject"} onClick={async () => {
            await act("reject", () => api.post(`/api/campaigns/${c.id}/reject`, { reason }), `Campaign ${c.id} rejected`);
            setRejecting(false);
          }}>Reject</Button>
        </SpaceBetween></Box>}
      >
        <FormField label="Reason" description="The requester sees it.">
          <Textarea value={reason} onChange={(e) => setReason(e.detail.value)} />
        </FormField>
      </Modal>
    </SpaceBetween>
  );
}

export function Campaigns() {
  const auth = useAuth();
  const q = useApi<Campaign[]>(auth.me ? "/api/campaigns" : null, 5000);
  const { show } = usePanel();
  const nav = useNavigate();
  const [selected, setSelected] = useState<Campaign[]>([]);
  const items = [...(q.data ?? [])].sort((a, b) => b.requestedAt.localeCompare(a.requestedAt));
  const open = (c: Campaign) => {
    setSelected([c]);
    show({ type: "custom", title: c.title, key: `${c.id}-${c.status}-${c.approvalProblems.length}`, body: <CampaignDetail c={c} onChanged={q.reload} /> });
  };
  return (
    <NeedsLogin>
      <Table
        variant="full-page"
        loading={q.loading && !q.data}
        items={items}
        trackBy="id"
        selectionType="single"
        selectedItems={selected}
        onSelectionChange={(e) => e.detail.selectedItems[0] && open(e.detail.selectedItems[0])}
        onRowClick={(e) => open(e.detail.item)}
        empty={<Empty title="No campaigns">Request one to test attack paths in a sandbox.</Empty>}
        header={<Header
          variant="awsui-h1-sticky"
          counter={q.data ? `(${q.data.length})` : undefined}
          info={<Info title="Campaigns">
            <p>A campaign says what may be tested, where and how: the connection, the techniques, manual or agentic,
              live or read-only, and until when.</p>
            <p>A validator requests it; a <b>different</b> human approver approves it. The approval is signed: changing
              the campaign afterwards voids it. Each session started from it runs in its own disposable sandbox.</p>
          </Info>}
          actions={auth.can("validator") && <Button variant="primary" onClick={() => nav("/validation/campaigns/new")}>Request campaign</Button>}
        >Campaigns</Header>}
        columnDefinitions={[
          { id: "title", header: "Campaign", cell: (c) => <b>{c.title}</b> },
          { id: "status", header: "Status", cell: (c) => <CampaignStatus status={c.status} problems={c.approvalProblems} expiresAt={c.expiresAt} /> },
          { id: "mode", header: "Mode", cell: (c) => (c.mode === "agentic" ? <Badge color="blue">agentic</Badge> : <Badge>manual</Badge>) },
          { id: "live", header: "Live", cell: (c) => (c.live ? "Yes" : "No") },
          { id: "techniques", header: "Techniques", cell: (c) => c.techniques.length },
          { id: "by", header: "Requested by", cell: (c) => c.requestedBy },
          { id: "expires", header: "Expires", cell: (c) => when(c.expiresAt) },
        ]}
      />
    </NeedsLogin>
  );
}

// ---- sessions -------------------------------------------------------------------------------------------------------

const AGENT_STATE: Record<AgentStatus["state"], ["in-progress" | "success" | "stopped" | "error" | "warning", string]> = {
  running: ["in-progress", "Agent running"], finished: ["success", "Agent finished"],
  cancelled: ["stopped", "Agent stopped"], failed: ["error", "Agent failed"], lost: ["warning", "Agent lost"],
};

function AgentProgress({ agent }: { agent: AgentStatus }) {
  const [type, label] = AGENT_STATE[agent.state] ?? ["info", agent.state];
  const verdicts = Object.entries(agent.verdicts);
  return (
    <SpaceBetween size="s" direction="horizontal" alignItems="center">
      <StatusIndicator type={type}>{label}</StatusIndicator>
      <Box variant="small">{agent.steps} step{agent.steps === 1 ? "" : "s"}{agent.detail ? ` · ${agent.detail}` : ""}</Box>
      {verdicts.map(([t, v]) => (
        <SpaceBetween key={t} size="xxs" direction="horizontal" alignItems="center">
          <Mono>{t.split(".").pop()}</Mono><VerdictStatus verdict={v} />
        </SpaceBetween>
      ))}
    </SpaceBetween>
  );
}

function SessionDetail({ s: first, onChanged }: { s: Session; onChanged: () => void }) {
  // the row the panel opened from is a snapshot: follow the session itself while it runs
  const [following, setFollowing] = useState(ACTIVE.has(first.state));
  const live = useApi<Session>(`/api/sessions/${first.id}`, following ? 3000 : 0);
  const s = live.data ?? first;
  useEffect(() => setFollowing(ACTIVE.has(s.state)), [s.state]);
  const flash = useFlash();
  const auth = useAuth();
  const [stopping, setStopping] = useState(false);
  const [confirm, setConfirm] = useState(false);
  const [recording, setRecording] = useState(false);
  const [selection, setSelection] = useState("");
  const [replay, setReplay] = useState<string | null>(null);
  const files = useApi<string[]>(`/api/sessions/${first.id}/files`, following ? 15000 : 0);
  const isOperator = auth.me?.member === s.operator;
  const stop = async () => {
    setStopping(true);
    try {
      await api.post(`/api/sessions/${s.id}/stop`);
      flash.push({ type: "success", content: `Session ${s.id} stopped and cleaned up` });
      onChanged();
    } catch (e) {
      flash.push({ type: "error", header: "Could not stop the session", content: errorText(e) });
    } finally {
      setStopping(false);
      setConfirm(false);
    }
  };
  return (
    <SpaceBetween size="m">
      <SpaceBetween size="m" direction="horizontal" alignItems="center">
        <SessionStateStatus state={s.state} />
        <Box variant="small">{s.mode} · operator <b>{s.operator}</b> · started by {s.startedBy}</Box>
        {s.mcpUrl && <Box variant="small">MCP <Mono>{s.mcpUrl}</Mono></Box>}
        {isOperator && !recording && <Button iconName="add-plus" onClick={() => setRecording(true)}>Record finding</Button>}
        {ACTIVE.has(s.state) && <Button iconName="close" loading={stopping} onClick={() => setConfirm(true)}>Stop</Button>}
      </SpaceBetween>
      {s.agent && <AgentProgress agent={s.agent} />}
      {s.error && <Alert type={s.state === "failed" ? "error" : "warning"}
        header={s.state === "failed" ? "The session failed" : "Needs your attention"}>{s.error}</Alert>}
      {s.leftovers.length > 0 && <Alert type="warning" header="Cleanup left something behind">{s.leftovers.join(", ")}</Alert>}
      <Grid gridDefinition={recording ? [{ colspan: { default: 12, l: 7 } }, { colspan: { default: 12, l: 5 } }] : [{ colspan: 12 }]}>
        {s.state !== "failed" && ACTIVE.has(s.state)
          ? <Terminal sessionId={s.id} height={recording ? 520 : 320} onSelection={setSelection} />
          : <Box color="text-body-secondary">The session is {s.state.replace("_", " ")}: replay its shell recordings below.</Box>}
        {recording && <RecordFinding sessionId={s.id} selection={selection}
          onDone={() => { setRecording(false); files.reload(); }} />}
      </Grid>
      {(files.data?.length ?? 0) > 0 && (
        <Section title="Recordings and evidence">
          <SpaceBetween size="xxs">
            {files.data!.map((f) => (
              <SpaceBetween key={f} direction="horizontal" size="s" alignItems="center">
                <Link external href={scoped(`/api/sessions/${s.id}/files/${f}`)}>{f}</Link>
                {f.endsWith(".cast") && <Button variant="inline-link" onClick={() => setReplay(f)}>Replay</Button>}
              </SpaceBetween>
            ))}
          </SpaceBetween>
        </Section>
      )}
      <Modal visible={replay !== null} size="max" onDismiss={() => setReplay(null)} header={`Recording ${replay ?? ""}`}>
        {replay && <CastReplay url={`/api/sessions/${s.id}/files/${replay}`} height={520} />}
      </Modal>
      <Modal
        visible={confirm}
        onDismiss={() => setConfirm(false)}
        header="Stop this session?"
        footer={<Box float="right"><SpaceBetween size="xs" direction="horizontal">
          <Button variant="link" onClick={() => setConfirm(false)}>Cancel</Button>
          <Button variant="primary" loading={stopping} onClick={stop}>Stop and clean up</Button>
        </SpaceBetween></Box>}
      >
        Everything the session created in the cluster is removed, then the sandbox is deleted. A running technique is
        interrupted.
      </Modal>
    </SpaceBetween>
  );
}

function ResetBox({ disabled }: { disabled: boolean }) {
  const flash = useFlash();
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const reset = async () => {
    setBusy(true);
    try {
      await api.post("/api/box/reset");
      flash.push({ type: "success", content: "The attack box's home was wiped: the next session starts clean." });
      setOpen(false);
    } catch (e) {
      flash.push({ type: "error", header: "Could not reset the box", content: errorText(e) });
    } finally {
      setBusy(false);
    }
  };
  return (
    <>
      <Button disabled={disabled} onClick={() => setOpen(true)}>Reset box</Button>
      <Modal visible={open} onDismiss={() => setOpen(false)} header="Reset the attack box?"
        footer={<Box float="right"><SpaceBetween size="xs" direction="horizontal">
          <Button variant="link" onClick={() => setOpen(false)}>Cancel</Button>
          <Button variant="primary" loading={busy} onClick={reset}>Wipe the home</Button>
        </SpaceBetween></Box>}>
        Your home folder in this project's box (notes, scripts, tools in ~/bin, shell history) is deleted. Session
        recordings, evidence and findings are kept. This cannot be undone.
      </Modal>
    </>
  );
}

export function Sessions() {
  const auth = useAuth();
  const q = useApi<Session[]>(auth.me ? "/api/sessions" : null, 3000);
  const { show } = usePanel();
  const [selected, setSelected] = useState<Session[]>([]);
  const [opened, setOpened] = useState<string | null>(null);
  const items = [...(q.data ?? [])].sort((a, b) => b.id.localeCompare(a.id));
  const open = (s: Session) => {
    setSelected([s]);
    show({ type: "custom", title: `Session ${s.id}`, key: `${s.id}-${s.state}`, position: "bottom", body: <SessionDetail s={s} onChanged={q.reload} /> });
  };
  // a session just started from a campaign opens straight away
  const want = (useLocation().state as { open?: string } | null)?.open;
  useEffect(() => {
    if (!want || want === opened || !q.data) return;
    const s = q.data.find((x) => x.id === want);
    if (s) { setOpened(want); open(s); }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [want, opened, q.data]);
  return (
    <NeedsLogin>
      <Table
        variant="full-page"
        loading={q.loading && !q.data}
        items={items}
        trackBy="id"
        selectionType="single"
        selectedItems={selected}
        onSelectionChange={(e) => e.detail.selectedItems[0] && open(e.detail.selectedItems[0])}
        onRowClick={(e) => open(e.detail.item)}
        empty={<Empty title="No sessions">Start one from an approved campaign.</Empty>}
        header={<Header
          variant="awsui-h1-sticky"
          counter={q.data ? `(${q.data.filter((s) => ACTIVE.has(s.state)).length} active)` : undefined}
          actions={auth.me?.roles.includes("validator") &&
            <ResetBox disabled={(q.data ?? []).some((s) => ACTIVE.has(s.state))} />}
          info={<Info title="Sessions">
            <p>Each session runs in its own disposable sandbox with a signed policy: only the campaign's techniques,
              only its connection, only until it expires.</p>
            <p><b>Manual</b>: the operator gets a real shell in the attack box (kubectl, stratus, peirates, trivy,
              nmap…); <code>tf launch T1611 --live</code> runs a technique through TrustFlow, and the whole shell is
              recorded. The home folder persists between the project's sessions.
              <b> Agentic</b>: the agent works; everyone watches the live log and anyone may press Stop.</p>
          </Info>}
        >Sessions</Header>}
        columnDefinitions={[
          { id: "id", header: "Session", cell: (s) => <Mono>{s.id}</Mono> },
          { id: "state", header: "State", cell: (s) => <SessionStateStatus state={s.state} /> },
          { id: "campaign", header: "Campaign", cell: (s) => <Mono>{s.campaignId}</Mono> },
          { id: "mode", header: "Mode", cell: (s) => s.mode },
          { id: "operator", header: "Operator", cell: (s) => s.operator },
          { id: "started", header: "Started", cell: (s) => ago(s.history[0]?.at) },
        ]}
      />
    </NeedsLogin>
  );
}
