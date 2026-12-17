"""Turn a run into evidence, an updated graph snapshot, and findings for the team.

- Evidence: one Evidence record per step that produced a verdict.
- Graph update: an exercised check that holds sets its edges to `validated` and `detected`; one that is blocked sets
  them to `refuted`. A supporting check only adds evidence ids. Status is never downgraded by a supporting check.
- Findings: one per validated path to a crown jewel, with the owner, the SLA tier, the hops, and the run that proved it.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

from trustflow.graph.analysis import Analysis, analyze
from trustflow.graph.model import Assumptions
from trustflow.schemas.evidence import Evidence
from trustflow.schemas.graph import GraphSnapshot
from trustflow.schemas.validation import RunRecord

STATUS_RANK = {"refuted": -1, "conditional": 0, "static": 1, "validated": 2}


def evidence_of(rec: RunRecord, connection_id: str) -> list[Evidence]:
    out: list[Evidence] = []
    for i, s in enumerate(rec.steps, 1):
        if s.verdict is None:
            continue
        for edge in s.edges:
            out.append(Evidence(
                id=f"{rec.id}-{s.check_id}-{edge}-{i}",
                edgeId=edge, connectionId=connection_id,
                action=f"{s.check_id}:{s.label}", target=rec.graph, dryRun=not rec.live,
                passCondition=s.detail or s.label, verdict=s.verdict,
                outputExcerpt=s.detail[:4000], approvedBy=rec.approved_by, at=rec.finished_at or datetime.now(timezone.utc),
            ))
    return out


def apply_to_graph(graph: GraphSnapshot, rec: RunRecord) -> tuple[GraphSnapshot, list[str]]:
    """Return a new snapshot with statuses updated from the run, and the list of changes made."""
    g = graph.model_copy(deep=True)
    by_id = {e.id: e for e in g.edges}
    changes: list[str] = []
    now = rec.finished_at or datetime.now(timezone.utc)
    # strongest signal per edge wins within one run: a holds exercised check beats a supporting one
    for s in rec.steps:
        if s.verdict is None or s.strength != "exercised":
            continue
        new = "validated" if s.verdict == "holds" else "refuted" if s.verdict == "blocked" else None
        if new is None:
            continue
        for eid in s.edges:
            e = by_id.get(eid)
            if e is None:
                continue
            # refuted only overrides when the check truly blocked; validated always records the proof
            if new == "validated":
                e.status = "validated"
                # the check ran; whether a detection fired is not known from the kit result alone
                e.detected = "untested"
                e.evidence = list(dict.fromkeys([*e.evidence, f"run:{rec.id}:{s.check_id}"]))
                changes.append(f"{eid} -> validated ({s.check_id})")
            elif e.status != "validated":
                e.status = "refuted"
                e.evidence = list(dict.fromkeys([*e.evidence, f"run:{rec.id}:{s.check_id} refuted"]))
                changes.append(f"{eid} -> refuted ({s.check_id})")
    g.taken_at = now
    return g, changes


@dataclass
class Finding:
    id: str
    title: str
    path_id: str
    jewel: str
    jewel_value: str
    owner: str
    tier: str
    likelihood: float
    status: str          # proven | partially-proven | refuted | unproven
    hops: list[dict]
    run_id: str
    validated_edges: list[str] = field(default_factory=list)
    refuted_edges: list[str] = field(default_factory=list)
    recommended_fix: str = ""


def _edge_status_after(graph: GraphSnapshot) -> dict[str, str]:
    return {e.id: e.status for e in graph.edges}


def findings_from(graph_before: GraphSnapshot, graph_after: GraphSnapshot, rec: RunRecord,
                  a: Assumptions | None = None) -> list[Finding]:
    """One finding per path a validated edge touches. Status reflects how much of the path is now proven."""
    a = a or Assumptions()
    res: Analysis = analyze(graph_after, a)
    status = _edge_status_after(graph_after)
    pair_to_id = {(e.from_.id, e.to.id): e.id for e in graph_after.edges}
    touched = {eid for s in rec.steps for eid in s.edges if s.verdict is not None}
    chokes = {c["node"]: c for c in res.choke_points}

    out: list[Finding] = []
    for p in res.paths:
        pids = {pair_to_id[(u, v)] for u, v in zip(p.nodes, p.nodes[1:]) if (u, v) in pair_to_id}
        if not pids & touched:
            continue  # this run said nothing about this path
        val = [eid for eid in pids if status.get(eid) == "validated"]
        ref = [eid for eid in pids if status.get(eid) == "refuted"]
        if ref:
            st = "refuted"
        elif set(pids) <= set(val):
            st = "proven"
        elif val:
            st = "partially-proven"
        else:
            st = "unproven"
        jewel = graph_after_node(graph_after, p.jewel)
        owner = (jewel.get("crownJewel") or {}).get("owner", "unassigned")
        value = (jewel.get("crownJewel") or {}).get("value", "medium")
        # cheapest choke on this path as the recommended fix
        best = max((n for n in p.nodes[1:-1] if n in chokes), key=lambda n: chokes[n]["pairsCut"], default=None)
        fix = ""
        if best:
            bn = graph_after_node(graph_after, best)
            fix = f"{bn.get('name', best)}: {bn.get('fix') or 'no fix recorded'} [{bn.get('fixEffort') or '?'}]"
        label = ",".join(sorted(p.labels)) or "path"
        out.append(Finding(
            id=f"{rec.id}-{label}-{p.jewel}", title=f"{label}: {node_name(graph_after, p.entry)} -> {node_name(graph_after, p.jewel)}",
            path_id=label, jewel=p.jewel, jewel_value=value, owner=owner, tier=p.tier, likelihood=round(p.likelihood, 4),
            status=st, run_id=rec.id, validated_edges=sorted(val), refuted_edges=sorted(ref), recommended_fix=fix,
            hops=[{"from": u, "to": v, "edge": pair_to_id.get((u, v)), "status": status.get(pair_to_id.get((u, v), ""), "?"),
                   "proven": pair_to_id.get((u, v)) in touched} for u, v in zip(p.nodes, p.nodes[1:])],
        ))
    # most serious first
    order = {"proven": 0, "partially-proven": 1, "unproven": 2, "refuted": 3}
    tier = {"Act": 0, "Attend": 1, "Track": 2}
    out.sort(key=lambda f: (order[f.status], tier.get(f.tier, 9), -f.likelihood))
    return out


def graph_after_node(graph: GraphSnapshot, node_id: str) -> dict:
    for n in graph.nodes:
        if n.id == node_id:
            return n.model_dump(by_alias=True)
    return {}


def node_name(graph: GraphSnapshot, node_id: str) -> str:
    return graph_after_node(graph, node_id).get("name", node_id)
