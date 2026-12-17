"""Data for the dashboard widgets (modelled on the RBVM dashboard: hero, strip, chips, SLA scatter, sankey).

Every number is computed from snapshots (loaded by a SnapshotRepository). Nothing here is sampled or simulated.

SLA clock: a path exists from the moment its newest edge was first seen, so its age is
(snapshot time - max(edge.firstSeen)). The clock is the snapshot's takenAt, not the wall clock, so the
same snapshot always gives the same dashboard. `days_ahead` answers "which paths will be late in N days
if nothing is fixed".
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta

import networkx as nx

from trustflow.exposure.domain.analysis import Analysis, analyze, exposure_score
from trustflow.exposure.domain.model import Assumptions, to_networkx
from trustflow.exposure.domain.results import AttackPath, FixRank
from trustflow.exposure.domain.rules import Tier, tier_rank
from trustflow.contracts.graph import GraphSnapshot

SLA_DAYS = {t.value: t.sla_days for t in Tier.most_urgent_first()}
DUE_SOON = 0.75  # share of the SLA used up before a path counts as "due soon"


def path_first_seen(g: nx.DiGraph, nodes: list[str]):
    return max(g[u][v]["first_seen"] for u, v in zip(nodes, nodes[1:]))


def sla_points(snap: GraphSnapshot, res: Analysis, g: nx.DiGraph, a: Assumptions, days_ahead: int = 0) -> dict:
    now = snap.taken_at + timedelta(days=days_ahead)
    points = []
    for p in res.paths:
        age = (now - path_first_seen(g, p.nodes)).total_seconds() / 86400
        limit = SLA_DAYS[p.tier]
        status = "VIOLATED" if age > limit else "DUE_SOON" if age > DUE_SOON * limit else "ON_TRACK"
        jewel, entry = g.nodes[p.jewel]["jewel"], g.nodes[p.entry]["entry"]
        points.append({
            "path": " > ".join(p.nodes), "labels": p.labels, "tier": p.tier, "likelihood": round(p.likelihood, 4),
            "risk": round(a.jewel_value[jewel["value"]] * entry["weight"] * p.likelihood, 3),
            "firstSeen": path_first_seen(g, p.nodes), "ageDays": round(age, 3), "slaDays": limit, "status": status,
            "owner": jewel["owner"],
        })
    counts = {s: sum(1 for x in points if x["status"] == s) for s in ("ON_TRACK", "DUE_SOON", "VIOLATED")}
    mean_age = sum(x["ageDays"] for x in points) / len(points) if points else 0.0
    return {"asOf": now, "daysAhead": days_ahead, "slaDays": SLA_DAYS, "points": points, "counts": counts,
            "meanAgeDays": round(mean_age, 3)}


def exposure_ceiling(res: Analysis, g: nx.DiGraph, a: Assumptions) -> float:
    """Exposure if every reachable entry-to-jewel pair were certain (p = 1): the hero bar's 100%."""
    pairs = {(p.entry, p.jewel) for p in res.paths}
    return sum(a.jewel_value[g.nodes[j]["jewel"]["value"]] * g.nodes[e]["entry"]["weight"] for e, j in pairs)


def owners(res: Analysis, g: nx.DiGraph) -> dict:
    out: dict[str, dict[str, int]] = {}
    for p in res.paths:
        owner = g.nodes[p.jewel]["jewel"]["owner"]
        out.setdefault(owner, {t.value: 0 for t in Tier.most_urgent_first()})[p.tier] += 1
    return dict(sorted(out.items(), key=lambda kv: (-kv[1][Tier.act.value], -kv[1][Tier.attend.value], -sum(kv[1].values()), kv[0])))


def flows(res: Analysis, g: nx.DiGraph) -> list[dict]:
    """Entry -> choke point -> crown jewel, one unit per path. The middle node is the path's busiest
    pivot (the one on most paths), which is where one fix closes the most."""
    through = {c.node: c.paths_through for c in res.choke_points}
    links: dict[tuple, int] = {}
    for p in res.paths:
        pivots = p.nodes[1:-1]
        mid = max(pivots, key=lambda n: (through.get(n, 0), -pivots.index(n))) if pivots else None
        hops = [p.entry, mid, p.jewel] if mid else [p.entry, p.jewel]
        for u, v in zip(hops, hops[1:]):
            key = (u, v, p.tier) if v == p.jewel else (u, v, None)
            links[key] = links.get(key, 0) + 1
    merged: dict[tuple, dict] = {}
    for (u, v, tier), n in links.items():
        m = merged.setdefault((u, v), {"from": u, "to": v, "flow": 0, "tier": tier})
        m["flow"] += n
        if tier and (m["tier"] is None or tier_rank(tier) > tier_rank(m["tier"])):
            m["tier"] = tier
    return list(merged.values())


def history(snapshots: list[tuple[str, GraphSnapshot]], a: Assumptions) -> list[dict]:
    """One row per earlier snapshot, given as (file name, snapshot) by a SnapshotRepository."""
    out = []
    for name, s in snapshots:
        r = analyze(s, a)
        out.append({"file": name, "takenAt": s.taken_at, "exposure": round(r.exposure, 4), "paths": len(r.paths),
                    **{t: sum(1 for p in r.paths if p.tier == t) for t in (x.value for x in Tier.most_urgent_first())}})
    return sorted(out, key=lambda h: h["takenAt"])


# ---- what the Attack Paths, graph and overview screens need, so no caller reads the graph's internals ----------

@dataclass(frozen=True)
class Hop:
    source: str
    target: str
    kind: str
    status: str
    p: float
    attack: list[str]
    evidence: list[str]
    precondition: str | None


@dataclass(frozen=True)
class GraphNodeView:
    id: str
    label: str
    kind: str
    role: str        # entry | jewel | pivot
    choke: bool      # cuts at least two entry-to-jewel pairs on its own
    cut: bool        # in the cheapest cut


@dataclass(frozen=True)
class GraphEdgeView:
    id: str
    source: str
    target: str
    kind: str
    status: str
    paths: list[str]


def node_names(g: nx.DiGraph) -> dict[str, str]:
    return {n: d["name"] for n, d in g.nodes(data=True)}


def path_hops(g: nx.DiGraph, p: AttackPath) -> list[Hop]:
    return [Hop(source=u, target=v, kind=g[u][v]["kind"], status=g[u][v]["status"], p=g[u][v]["p"],
                attack=g[u][v]["attack"], evidence=g[u][v]["evidence"], precondition=g[u][v]["precondition"])
            for u, v in zip(p.nodes, p.nodes[1:])]


def graph_view(g: nx.DiGraph, res: Analysis) -> tuple[list[GraphNodeView], list[GraphEdgeView]]:
    chokes = {c.node for c in res.choke_points if c.pairs_cut >= 2}
    nodes = [GraphNodeView(id=n, label=d["name"], kind=d["kind"],
                           role="entry" if d["entry"] else "jewel" if d["jewel"] else "pivot",
                           choke=n in chokes, cut=n in res.min_cut.nodes) for n, d in g.nodes(data=True)]
    edges = [GraphEdgeView(id=d["id"], source=u, target=v, kind=d["kind"], status=d["status"], paths=d["paths"])
             for u, v, d in g.edges(data=True)]
    return nodes, edges


def tier_counts(res: Analysis) -> dict[str, int]:
    return {t.value: sum(1 for p in res.paths if p.tier == t.value) for t in Tier.most_urgent_first()}


def detection_counts(snap: GraphSnapshot) -> dict[str, int]:
    return {k: sum(1 for e in snap.edges if e.detected == k) for k in ("yes", "no", "untested")}


def projection(snap: GraphSnapshot, ranking: list[FixRank], a: Assumptions) -> list[dict]:
    """Exposure if the ranked fixes land one after another (what the trend chart shows)."""
    g = to_networkx(snap, a)
    points = [{"step": "today", "exposure": exposure_score(g, a)}]
    for r in ranking:
        if points[-1]["exposure"] == 0:
            break
        if r.node in g:
            g.remove_node(r.node)
            points.append({"step": r.node, "exposure": exposure_score(g, a), "effort": r.effort})
    return points
