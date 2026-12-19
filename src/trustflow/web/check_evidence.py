"""Permission checks as evidence on the graph (validation/domain/permissions.py).

The project's latest check is laid over the collected graph, like the session verdicts: allowed validates an edge,
denied (where the edge says it applies) refutes it. A check describes the cluster when it ran, so it applies only to
a graph collected before it: after a new scan the edges are as the collectors found them until the next check.
"""
from __future__ import annotations

import networkx as nx

from trustflow.contracts.graph import GraphSnapshot
from trustflow.exposure.api import Analysis, EdgeProof


class PermissionEvidence:
    def __init__(self, repo):
        self.repo = repo                    # validation PermissionCheckRepository

    def stamp(self) -> tuple:
        return self.repo.stamp()

    def proofs(self, snap: GraphSnapshot, g: nx.DiGraph, res: Analysis) -> list[EdgeProof]:
        check = self.repo.latest()
        if check is None or check.at < snap.taken_at:
            return []
        ids = {(e.from_.id, e.to.id, e.kind): e.id for e in snap.edges}
        out = []
        for v in check.verdicts:
            eid = ids.get((v.source, v.target, v.kind))
            if eid and v.status:
                out.append(EdgeProof(edge=eid, at=check.at, status=v.status,
                                     evidence=f"check:{check.id}: {v.subject}: {v.reason}"))
        return out


class Overlays:
    """Several overlays as one: their stamps together, their proofs together."""

    def __init__(self, parts: list):
        self.parts = [p for p in parts if p is not None]

    def __bool__(self) -> bool:
        return bool(self.parts)

    def stamp(self) -> tuple:
        return tuple(p.stamp() for p in self.parts)

    def proofs(self, snap, g, res) -> list[EdgeProof]:
        return [x for p in self.parts for x in p.proofs(snap, g, res)]
