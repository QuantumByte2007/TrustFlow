import Badge from "@cloudscape-design/components/badge";
import StatusIndicator, { type StatusIndicatorProps } from "@cloudscape-design/components/status-indicator";
import type { EdgeStatus, SessionState, Tier } from "../api/types";

export const pct = (p: number, digits = 0) => `${(p * 100).toFixed(digits)}%`;
export const num = (n: number, digits = 2) => n.toFixed(digits);

export function when(iso: string | null | undefined): string {
  if (!iso) return "-";
  const d = new Date(iso);
  return isNaN(d.getTime()) ? iso : d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

export function ago(iso: string | null | undefined): string {
  if (!iso) return "-";
  const s = (Date.now() - new Date(iso).getTime()) / 1000;
  if (s < 90) return "just now";
  if (s < 5400) return `${Math.round(s / 60)} min ago`;
  if (s < 129600) return `${Math.round(s / 3600)} h ago`;
  return `${Math.round(s / 86400)} days ago`;
}

// ---- SLA tiers: Act (fix this week), Attend (this month), Track (this quarter) -----------------------------

const TIER: Record<Tier, { type: StatusIndicatorProps.Type; text: string }> = {
  Act: { type: "error", text: "Act" },
  Attend: { type: "warning", text: "Attend" },
  Track: { type: "info", text: "Track" },
};
export const TierStatus = ({ tier }: { tier: Tier }) => (
  <StatusIndicator type={TIER[tier]?.type ?? "info"}>{TIER[tier]?.text ?? tier}</StatusIndicator>
);

// ---- edge status: what we know about one step of an attack -------------------------------------------------

const EDGE: Record<EdgeStatus, { type: StatusIndicatorProps.Type; text: string }> = {
  validated: { type: "error", text: "Validated (works)" },
  static: { type: "warning", text: "From configuration" },
  conditional: { type: "pending", text: "Conditional" },
  refuted: { type: "success", text: "Refuted (blocked)" },
};
export const EdgeStatusIndicator = ({ status }: { status: EdgeStatus }) => (
  <StatusIndicator type={EDGE[status]?.type ?? "info"}>{EDGE[status]?.text ?? status}</StatusIndicator>
);

export function VerdictStatus({ verdict }: { verdict: string }) {
  const v = verdict.toLowerCase();
  if (v === "holds") return <StatusIndicator type="error">Holds</StatusIndicator>;
  if (v === "blocked" || v === "refuted") return <StatusIndicator type="success">Blocked</StatusIndicator>;
  if (v === "error") return <StatusIndicator type="warning">Error</StatusIndicator>;
  return <StatusIndicator type="info">{verdict}</StatusIndicator>;
}

export function SessionStateStatus({ state }: { state: SessionState }) {
  const map: Record<SessionState, [StatusIndicatorProps.Type, string]> = {
    provisioning: ["in-progress", "Provisioning"],
    ready: ["success", "Ready"],
    stopping: ["in-progress", "Stopping"],
    cleaning_up: ["in-progress", "Cleaning up"],
    closed: ["stopped", "Closed"],
    needs_attention: ["warning", "Needs attention"],
    failed: ["error", "Failed"],
  };
  const [type, text] = map[state] ?? ["info", state];
  return <StatusIndicator type={type}>{text}</StatusIndicator>;
}

export function CampaignStatus({ status, problems, expiresAt }: { status: string; problems?: string[]; expiresAt?: string }) {
  if (status !== "rejected" && expiresAt && new Date(expiresAt).getTime() <= Date.now()) return <StatusIndicator type="stopped">Expired</StatusIndicator>;
  if (status === "approved" && problems && problems.length) return <StatusIndicator type="warning">Approval void</StatusIndicator>;
  if (status === "approved") return <StatusIndicator type="success">Approved</StatusIndicator>;
  if (status === "rejected") return <StatusIndicator type="stopped">Rejected</StatusIndicator>;
  return <StatusIndicator type="pending">Awaiting approval</StatusIndicator>;
}

export const RoleBadge = ({ role }: { role: string }) =>
  role === "entry" ? <Badge color="severity-high">Entry point</Badge>
    : role === "jewel" ? <Badge color="severity-critical">Crown jewel</Badge>
      : <Badge color="grey">Pivot</Badge>;

export const Effort = ({ effort }: { effort: string | null | undefined }) => {
  if (!effort) return <>-</>;
  const days: Record<string, string> = { S: "1 person-day", M: "3 person-days", L: "8 person-days" };
  return <span title={days[effort]}>{effort} <small style={{ color: "#5f6b7a" }}>({days[effort] ?? "?"})</small></span>;
};

export const Mono = ({ children }: { children: React.ReactNode }) => (
  <span style={{ fontFamily: "Monaco, Menlo, Consolas, 'Courier Prime', monospace", fontSize: 13 }}>{children}</span>
);

export const attackUrl = (id: string) => `https://attack.mitre.org/techniques/${id.replace(".", "/")}/`;
