"""Load a GraphSnapshot into NetworkX and attach the likelihood model.

Likelihood of one edge (design document, "Measuring exposure"):

    p = confidence(status) x difficulty x precondition_likelihood (conditional edges only)

with confidence: validated 1.0, static 0.9, conditional 0.9, refuted 0. Every constant below is an
explicit, editable assumption; `Assumptions` is passed around so a sensitivity run can change them.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from pathlib import Path

import networkx as nx
import yaml

from trustflow.contracts.graph import GraphSnapshot


@dataclass(frozen=True)
class Assumptions:
    confidence: dict[str, float] = field(default_factory=lambda: {
        "validated": 1.0, "static": 0.9, "conditional": 0.9, "refuted": 0.0})
    # An edge nobody would see being used is worth more to an attacker.
    detection_factor: dict[str, float] = field(default_factory=lambda: {"yes": 0.8, "no": 1.15, "untested": 1.0})
    jewel_value: dict[str, float] = field(default_factory=lambda: {"high": 10.0, "medium": 5.0, "low": 1.0})
    effort_days: dict[str, float] = field(default_factory=lambda: {"S": 1.0, "M": 3.0, "L": 8.0})
    shift: float = 0.0  # added to every edge likelihood (sensitivity analysis), then clamped to [0, 1]

    def shifted(self, delta: float) -> "Assumptions":
        return replace(self, shift=delta)


def load_snapshot(path: str | Path) -> GraphSnapshot:
    text = Path(path).read_text(encoding="utf-8")
    data = yaml.safe_load(text)
    return GraphSnapshot.model_validate(data)


def edge_likelihood(attrs: dict, a: Assumptions) -> float:
    p = a.confidence[attrs["status"]] * attrs["difficulty"]
    if attrs["status"] == "conditional":
        p *= attrs["precondition_likelihood"]
    p *= a.detection_factor[attrs["detected"]]
    if attrs["status"] == "refuted":
        return 0.0
    return max(0.0, min(1.0, p + a.shift))


def to_networkx(snap: GraphSnapshot, a: Assumptions | None = None) -> nx.DiGraph:
    a = a or Assumptions()
    g = nx.DiGraph(name=snap.name)
    for n in snap.nodes:
        g.add_node(n.id, kind=n.kind, name=n.name,
                   entry=n.entry.model_dump() if n.entry else None,
                   jewel=n.crown_jewel.model_dump() if n.crown_jewel else None,
                   fix_effort=n.fix_effort, fix=n.fix)
    for e in snap.edges:
        attrs = e.model_dump(by_alias=False)
        attrs.pop("from_"), attrs.pop("to")
        attrs["p"] = edge_likelihood(attrs, a)
        attrs["parallel"] = []
        u, v = e.from_.id, e.to.id
        if g.has_edge(u, v):
            # Two edges between the same nodes (e.g. privileged AND writable hostPath to the node). The graph is
            # OR-only, so the attacker takes the most likely one; the other is kept by id for reports.
            cur = g[u][v]
            if attrs["p"] > cur["p"]:
                attrs["parallel"] = cur["parallel"] + [cur["id"]]
                g.add_edge(u, v, **attrs)
            else:
                cur["parallel"].append(e.id)
            continue
        g.add_edge(u, v, **attrs)
    return g


def entries(g: nx.DiGraph) -> list[str]:
    return [n for n, d in g.nodes(data=True) if d["entry"]]


def jewels(g: nx.DiGraph) -> list[str]:
    return [n for n, d in g.nodes(data=True) if d["jewel"]]


def pivots(g: nx.DiGraph) -> list[str]:
    return [n for n, d in g.nodes(data=True) if not d["entry"] and not d["jewel"]]
