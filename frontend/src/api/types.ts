// The JSON the API returns. Shapes are pinned by tests/golden/api/*.json on the Python side.

export type Tier = "Act" | "Attend" | "Track";
export type EdgeStatus = "static" | "conditional" | "validated" | "refuted";
export type Role = "entry" | "jewel" | "pivot";

export interface WorkspaceInfo { name: string; logins: boolean }

export interface ProjectSummary {
  id: string; name: string; description: string; context: string | null; scanned: boolean;
  snapshot: string | null; takenAt: string | null; nodes: number; edges: number; paths: number;
  exposure: number | null; tiers: Record<string, number>; validated: number; sessions: boolean;
  connections: number; error: string | null;
}

export interface ProjectInfo {
  name: string;
  snapshot: string;
  takenAt: string;
  validation: boolean;
  sessions: boolean;
}

export interface CutFix { node: string; fix: string | null; effort: string | null }
export interface CutPlan {
  cost: number | null;
  nodes: string[];
  fixes: CutFix[];
  fixToDesign: string[];
  uncuttable: [string, string][];
  note?: string | null;
}
export interface ChokePoint {
  node: string; name: string; pathsThrough: number; pairsCut: number; fix: string | null; effort: string | null;
}
export interface FixRank {
  node: string; name: string; fix: string | null; effort: string;
  deltaExposure: number; deltaPerDay: number; share: number;
}
export interface Sensitivity { delta: number; top: number; stable: boolean; rankings: Record<string, string[]> }
export interface Fixes { ranking: FixRank[]; chokePoints: ChokePoint[]; minCut: CutPlan; sensitivity: Sensitivity }

export interface SlaSummary {
  asOf: string;
  counts: { VIOLATED: number; DUE_SOON: number; ON_TRACK: number };
  daysAhead: number;
  meanAgeDays: number;
  slaDays: Record<Tier, number>;
}
export interface SlaPoint {
  path: string; labels: string[]; tier: Tier; likelihood: number; risk: number; owner: string | null;
  ageDays: number; slaDays: number; status: "VIOLATED" | "DUE_SOON" | "ON_TRACK"; firstSeen: string;
}
export interface Sla extends SlaSummary { points: SlaPoint[] }

export interface Overview {
  snapshot: string;
  takenAt: string;
  exposure: number;
  exposureCeiling: number;
  paths: number;
  tiers: Record<Tier, number>;
  entries: number;
  jewels: number;
  edges: number;
  edgeStatus: Partial<Record<EdgeStatus, number>>;
  detection: { yes: number; no: number; untested: number };
  minCut: CutPlan;
  topChoke: ChokePoint | null;
  sensitivityStable: boolean;
  projection: { step: string; exposure: number }[];
  sla: SlaSummary;
  previous?: {
    file: string; takenAt: string; newPaths: number; removedPaths: number; escalated: number; exposureBefore: number;
  } | null;
}

export interface HistoryPoint {
  file: string; takenAt: string; exposure: number; paths: number; Act: number; Attend: number; Track: number;
}

export interface Charts {
  owners: Record<string, Record<Tier, number>>;
  flows: { from: string; to: string; flow: number; tier: Tier | null }[];
  names: Record<string, string>;
}

export interface Hop {
  edge: string; from: string; to: string; kind: string; status: EdgeStatus; p: number;
  attack: string[]; evidence: string[]; precondition: string | null;
}
export interface AttackPath {
  key: string; label: string; nodes: string[]; names: string[]; likelihood: number; tier: Tier;
  labels: string[]; validated: boolean; hops: Hop[];
}

export interface GraphNode { id: string; label: string; kind: string; role: Role; choke: boolean; cut: boolean }
export interface GraphEdge { id: string; source: string; target: string; kind: string; status: EdgeStatus; paths: string[] }
export interface Graph { nodes: GraphNode[]; edges: GraphEdge[] }

export interface PathRef { key: string; label: string; tier: Tier; likelihood: number; entry: string; jewel: string }
export interface End { id: string; name: string; kind: string }
export interface NodeFix {
  node: string; name: string; fix: string | null; effort: string | null; inCut: boolean; pairsCut: number;
  deltaExposure: number | null;
}
export interface Verdict {
  runId: string; checkId: string; label: string; verdict: string; strength: string | null; at: string | null;
}
export interface EdgeDetail {
  id: string; kind: string; producer: string; source: End; target: End; status: EdgeStatus; detected: string;
  likelihood: number; difficulty: number; precondition: string | null; preconditionLikelihood: number | null;
  attack: string[]; controls: string[]; evidence: string[]; firstSeen: string; intended: boolean;
  parallel: string[]; paths: PathRef[]; fixes: NodeFix[]; verdicts: Verdict[];
  checks: { id: string; title: string; mode: string }[];
}
export interface EdgeRef { id: string; kind: string; status: EdgeStatus; likelihood: number; node: End }
export interface NodeDetail {
  id: string; kind: string; name: string; role: Role;
  entry: Record<string, unknown> | null; crownJewel: Record<string, unknown> | null;
  evidence: string[]; fix: NodeFix | null; choke: ChokePoint | null;
  incoming: EdgeRef[]; outgoing: EdgeRef[]; paths: PathRef[];
}

export interface Scope {
  clusters: string[]; namespaces: string[]; excludeNamespaces: string[]; techniques: string[];
  accounts: string[]; regions: string[]; cidrs: string[]; repos: string[];
}
export interface Connection {
  id: string; name: string; type: string; mode: string; owner: string; sandbox: boolean;
  approvedBy: string | null; expiresAt: string | null; authMethod: string; authDescription: string; scope: Scope;
}

export interface Member {
  id: string; name: string; kind: "human" | "agent"; roles: string[]; owns: string[]; contact: string | null;
}

export interface PlaybookCheck {
  id: string; title: string; mode: string; technique: string; edges: string[]; paths: string[];
  results: { edges: string[]; label: string; strength: string }[];
}
export interface Playbook { name?: string; checks: PlaybookCheck[] }

export interface RunStep {
  checkId: string; label: string; verdict: string; strength: string; kitResult: string | null;
  edges: string[]; detail: string | null; log: string | null;
}
export interface Finding {
  id: string; title: string; path_id: string; status: string; tier: Tier; likelihood: number;
  jewel: string; jewel_value: string; owner: string | null; recommended_fix: string | null;
  validated_edges: string[]; refuted_edges: string[]; run_id: string;
  hops: { edge: string; from: string; to: string; status: string; proven: boolean }[];
}
export interface RunFile {
  id: string;
  run: {
    id: string; graph: string; playbook: string; operator: string; operatorKind: string; connectionId: string;
    live: boolean; approvedBy: string | null; startedAt: string; finishedAt: string; selection: string;
    checks: string[]; steps: RunStep[]; denied: Record<string, string[]>;
  };
  findings: Finding[];
}
export interface Findings { runs: string[]; latest: RunFile | null }

export interface Me { member: string; name: string; kind: string; roles: string[] }

export interface Approval { approver: string; at: string; digest: string; keyId: string; signature: string }
export interface Campaign {
  id: string; title: string; connectionId: string; mode: "manual" | "agentic"; live: boolean;
  techniques: string[]; paths: string[]; requestedBy: string; requestedAt: string; expiresAt: string;
  status: "requested" | "approved" | "rejected"; approval: Approval | null;
  rejection: { by: string; at: string; reason: string } | null; approvalProblems: string[];
}

export type SessionState =
  | "provisioning" | "ready" | "stopping" | "cleaning_up" | "closed" | "needs_attention" | "failed";
export interface Session {
  id: string; campaignId: string; mode: "manual" | "agentic"; operator: string; startedBy: string;
  state: SessionState; container: string | null; mcpUrl: string | null; expiresAt: string | null;
  leftovers: string[]; error: string | null; agent: AgentStatus | null;
  history: { from: string; to: string; at: string; by: string; note: string }[];
}

export interface AgentStatus {
  sessionId: string; state: "running" | "finished" | "cancelled" | "failed" | "lost"; steps: number;
  verdicts: Record<string, string>; detail: string;
}

export interface SessionEdgeMatch {
  edge: string; source: string; target: string; kind: string; status: string; attack: string[];
  onCampaignPath: boolean; validated: boolean;
}

export interface SessionResult {
  sessionId: string; seq: number; technique: string; attack: string[]; verdict: string; summary: string;
  output: string[]; at: string; campaignId: string; campaignTitle: string; mode: "manual" | "agentic";
  operator: string; startedBy: string; approvedBy: string | null; sessionState: SessionState;
  edges: SessionEdgeMatch[];
  source: "tool" | "manual"; note: string; evidence: string[]; recordedBy: string | null;
}

export interface PermissionVerdict {
  edge: string | null; source: string; target: string; kind: string;
  verdict: "allowed" | "denied" | "unknown"; subject: string; asked: string[]; reason: string;
}

export interface PermissionCheck {
  id: string; at: string; by: string; context: string; applies: boolean;
  counts: Record<"allowed" | "denied" | "unknown", number>; skipped: Record<string, number>;
  verdicts: PermissionVerdict[];
}

export interface PermissionChecks { available: boolean; latest: PermissionCheck | null }
