"""Apply a validation run to a snapshot: the edge-status rule of graph/rules.py, edge by edge."""
from __future__ import annotations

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
