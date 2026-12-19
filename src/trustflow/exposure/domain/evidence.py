"""Apply a validation run to a snapshot: the edge-status rule of graph/rules.py, edge by edge."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

from trustflow.contracts.graph import GraphSnapshot
from trustflow.contracts.validation import RunRecord
from trustflow.exposure.domain.rules import run_outcome


def apply_to_graph(graph: GraphSnapshot, rec: RunRecord) -> tuple[GraphSnapshot, list[str]]:
    """Return a new snapshot with statuses updated from the run, and the list of changes made."""
    g = graph.model_copy(deep=True)
    by_id = {e.id: e for e in g.edges}
    changes: list[str] = []
    now = rec.finished_at or datetime.now(timezone.utc)
    # one outcome per edge for this run (graph/rules.py); it replaces whatever an earlier run concluded
    steps_by_edge: dict[str, list] = {}
    for s in rec.steps:
        for eid in s.edges:
            steps_by_edge.setdefault(eid, []).append(s)
    for eid, steps in steps_by_edge.items():
        e = by_id.get(eid)
        outcome = run_outcome([(s.verdict, s.strength) for s in steps])
        if e is None or outcome is None:
            continue
        deciding = [s.check_id for s in steps if s.strength == "exercised"
                    and s.verdict == ("holds" if outcome == "validated" else "blocked")]
        e.status = outcome
        if outcome == "validated":
            # the check ran; whether a detection fired is not known from the kit result alone
            e.detected = "untested"
            e.evidence = list(dict.fromkeys([*e.evidence, *(f"run:{rec.id}:{c}" for c in deciding)]))
        else:
            e.evidence = list(dict.fromkeys([*e.evidence, *(f"run:{rec.id}:{c} refuted" for c in deciding)]))
        changes.append(f"{eid} -> {outcome} ({', '.join(deciding)})")
    g.taken_at = now
    return g, changes


# ---- validation sessions (docs/design/03-validation-sandbox.md, "What a session proves") ------------------------

@dataclass(frozen=True)
class EdgeProof:
    """A test of one edge, made after the graph was collected: a validation session whose technique held on a
    path its campaign set out to prove (validated), or the cluster's authorizer answering for the edge's own
    identity (validated or refuted, validation/domain/permissions.py)."""

    edge: str
    at: datetime
    status: str = "validated"           # validated | refuted
    evidence: str = ""


def apply_proofs(graph: GraphSnapshot, proofs: list[EdgeProof]) -> tuple[GraphSnapshot, list[str]]:
    """Return a new snapshot with each proof's status on its edge and the proof as evidence. When proofs of one
    edge disagree, the latest wins, as with runs (rules.py). A blocked session technique is no proof at all: it
    ran as the sandbox's account, not as the edge's identity."""
    if not proofs:
        return graph, []
    g = graph.model_copy(deep=True)
    by_id = {e.id: e for e in g.edges}
    before = {e.id: e.status for e in g.edges}
    for p in sorted(proofs, key=lambda p: p.at):
        e = by_id.get(p.edge)
        if e is None:
            continue
        e.status = p.status
        if p.evidence:
            e.evidence = list(dict.fromkeys([*e.evidence, p.evidence]))
    changes = [f"{eid} -> {e.status}" for eid, e in by_id.items() if e.status != before[eid]]
    return g, changes
