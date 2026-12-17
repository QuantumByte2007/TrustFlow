"""Export a GraphSnapshot as BloodHound OpenGraph JSON (graph.nodes / graph.edges).

Kinds are prefixed with `TF` so they never collide with BloodHound's AD / Entra kinds. Properties are
flattened to primitives and lists of primitives. Not yet validated against a running BloodHound CE:
the first integration test should upload the SafeOps export (fixtures/safeops) and check pathfinding.
"""
from __future__ import annotations

import re

from trustflow.exposure.domain.model import Assumptions, edge_likelihood
from trustflow.contracts.graph import GraphSnapshot

PREFIX = "TF"


def _kind(name: str) -> str:
    return PREFIX + re.sub(r"[^A-Za-z0-9]", "", name.title() if "_" in name or " " in name else name)


def _edge_kind(name: str) -> str:
    return PREFIX + "_" + re.sub(r"[^A-Z0-9_]", "_", name.upper()).strip("_")


def to_opengraph(snap: GraphSnapshot, a: Assumptions | None = None) -> dict:
    a = a or Assumptions()
    nodes = []
    for n in snap.nodes:
        kinds = [_kind(n.kind), PREFIX + "Base"]
        props: dict = {"name": n.name, "objectid": n.id}
        if n.entry:
            kinds.append(PREFIX + "EntryPoint")
            props.update(entry_profile=n.entry.profile, entry_weight=n.entry.weight)
        if n.crown_jewel:
            kinds.append(PREFIX + "CrownJewel")
            props.update(jewel_value=n.crown_jewel.value, owner=n.crown_jewel.owner or "")
        if n.fix:
            props.update(fix=n.fix, fix_effort=n.fix_effort or "")
        nodes.append({"id": n.id, "kinds": kinds, "properties": props})
    edges = []
    for e in snap.edges:
        attrs = e.model_dump()
        props = {"status": e.status, "detected": e.detected, "source": e.source, "intended": e.intended,
                 "likelihood": round(edge_likelihood(attrs, a), 4), "attack": e.attack, "controls": e.controls,
                 "evidence": e.evidence, "first_seen": e.first_seen.isoformat()}
        if e.precondition:
            props["precondition"] = e.precondition
        edges.append({"kind": _edge_kind(e.kind),
                      "start": {"value": e.from_.id, "match_by": "id"},
                      "end": {"value": e.to.id, "match_by": "id"},
                      "properties": props})
    return {"metadata": {"source_kind": PREFIX + "Base"}, "graph": {"nodes": nodes, "edges": edges}}
