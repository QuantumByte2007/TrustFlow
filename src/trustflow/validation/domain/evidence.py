"""Turn a run's steps into Evidence records (contracts/evidence.py), one per step and edge with a verdict."""
from __future__ import annotations

from datetime import datetime, timezone

from trustflow.contracts.evidence import Evidence
from trustflow.contracts.validation import RunRecord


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
