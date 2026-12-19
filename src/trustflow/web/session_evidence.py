"""Session verdicts as evidence on the graph (docs/design/03-validation-sandbox.md, "What a session proves").

A holds verdict validates an edge when the edge has the technique's ATT&CK family and lies on one of the paths the
campaign set out to prove. Blocked and error verdicts stay findings: the technique ran as the sandbox's account, not
as the edge's own workload, so they refute nothing. A campaign that names no path proves no edge.

This joins three modules (validation for the verdicts, governance for the campaign's paths, exposure for the
edges), so it lives in the web layer, like the detail panels.
"""
from __future__ import annotations

import networkx as nx

from trustflow.contracts.graph import GraphSnapshot
from trustflow.exposure.api import Analysis, EdgeProof, views


def proven_edges(result, campaign_paths: list[str], snap: GraphSnapshot, g: nx.DiGraph, res: Analysis) -> list[str]:
    if result.verdict != "holds" or not campaign_paths:
        return []
    return [m.edge for m in views.edges_for_attack(snap, g, res, result.attack, campaign_paths) if m.on_campaign_path]


class SessionEvidence:
    """The workspace's overlay: what the saved session logs prove, and a stamp that changes when they do."""

    def __init__(self, validation):
        self.sessions, self.governance = validation.sessions, validation.governance

    def stamp(self) -> tuple:
        return self.sessions.log_stamp()

    def _paths(self, campaign_id: str) -> list[str]:
        try:
            return list(self.governance.campaign(campaign_id).paths)
        except Exception:
            return []

    def proofs(self, snap: GraphSnapshot, g: nx.DiGraph, res: Analysis) -> list[EdgeProof]:
        out = []
        for s in self.sessions.sessions():
            paths = self._paths(s.campaign_id)
            if not paths:
                continue
            for r in self.sessions.results(s.id):
                out += [EdgeProof(edge=e, at=r.at, evidence=f"session:{s.id}:{r.technique}")
                        for e in proven_edges(r, paths, snap, g, res)]
        return out
