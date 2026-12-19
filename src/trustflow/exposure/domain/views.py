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
from trustflow.exposure.domain.model import Assumptions, edge_likelihood, to_networkx
from trustflow.exposure.domain.results import AttackPath, ChokePoint, FixRank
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
    edge: str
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
    return [Hop(edge=g[u][v]["id"], source=u, target=v, kind=g[u][v]["kind"], status=g[u][v]["status"], p=g[u][v]["p"],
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


# ---- what the detail panels need: one path, one node, one edge ---------------------------------------------

def path_key(p: AttackPath) -> str:
    """A path's stable id within a snapshot: its node ids in order."""
    return ">".join(p.nodes)


def path_labels(res: Analysis) -> dict[str, str]:
    """A unique short name per path: the review's label when it has one, else P1, P2, ... in the analysis order.
    A review label shared by several paths (one finding, several routes) gets a suffix: B.1, B.2, ..."""
    base = {path_key(p): (p.labels[0] if p.labels else f"P{i}") for i, p in enumerate(res.paths, start=1)}
    total = {b: list(base.values()).count(b) for b in set(base.values())}
    seen: dict[str, int] = {}
    out = {}
    for key, b in base.items():
        if total[b] == 1:
            out[key] = b
        else:
            seen[b] = seen.get(b, 0) + 1
            out[key] = f"{b}.{seen[b]}"
    return out


@dataclass(frozen=True)
class PathRef:
    key: str
    label: str
    tier: str
    likelihood: float
    entry: str
    jewel: str


@dataclass(frozen=True)
class End:
    id: str
    name: str
    kind: str


@dataclass(frozen=True)
class NodeFix:
    """A fix that removes this node as a pivot, with what the analysis says it is worth."""
    node: str
    name: str
    fix: str | None
    effort: str | None
    in_cut: bool
    pairs_cut: int
    delta_exposure: float | None


@dataclass(frozen=True)
class EdgeDetail:
    id: str
    kind: str
    producer: str
    source: End
    target: End
    status: str
    detected: str
    likelihood: float
    difficulty: float
    precondition: str | None
    precondition_likelihood: float | None
    attack: list[str]
    controls: list[str]
    evidence: list[str]
    first_seen: object
    intended: bool
    parallel: list[str]          # other edges between the same two nodes
    paths: list[PathRef]
    fixes: list[NodeFix]


@dataclass(frozen=True)
class EdgeRef:
    id: str
    kind: str
    status: str
    likelihood: float
    node: End                    # the other end


@dataclass(frozen=True)
class NodeDetail:
    id: str
    kind: str
    name: str
    role: str
    entry: dict | None
    crown_jewel: dict | None
    evidence: list[str]
    fix: NodeFix | None
    choke: ChokePoint | None
    incoming: list[EdgeRef]
    outgoing: list[EdgeRef]
    paths: list[PathRef]


def _refs(res: Analysis, keep) -> list[PathRef]:
    labels = path_labels(res)
    return [PathRef(key=path_key(p), label=labels[path_key(p)], tier=p.tier, likelihood=p.likelihood,
                    entry=p.entry, jewel=p.jewel) for p in res.paths if keep(p)]


def _end(g: nx.DiGraph, n: str) -> End:
    return End(id=n, name=g.nodes[n]["name"], kind=g.nodes[n]["kind"])


def _fix(g: nx.DiGraph, res: Analysis, n: str) -> NodeFix | None:
    d = g.nodes[n]
    if d["entry"] or d["jewel"]:
        return None                      # entries and jewels are not removed; the pivots between them are
    choke = next((c for c in res.choke_points if c.node == n), None)
    rank = next((r for r in res.fix_ranking if r.node == n), None)
    if not (d["fix"] or choke or rank or n in res.min_cut.nodes):
        return None
    return NodeFix(node=n, name=d["name"], fix=d["fix"], effort=d["fix_effort"], in_cut=n in res.min_cut.nodes,
                   pairs_cut=choke.pairs_cut if choke else 0,
                   delta_exposure=rank.delta_exposure if rank else None)


def edge_detail(snap: GraphSnapshot, g: nx.DiGraph, res: Analysis, a: Assumptions, edge_id: str) -> EdgeDetail | None:
    e = next((e for e in snap.edges if e.id == edge_id), None)
    if e is None:
        return None
    u, v = e.from_.id, e.to.id
    attrs = e.model_dump(by_alias=False)
    on_edge = lambda p: any(x == u and y == v for x, y in zip(p.nodes, p.nodes[1:]))
    others = [x.id for x in snap.edges if x.from_.id == u and x.to.id == v and x.id != e.id]
    return EdgeDetail(
        id=e.id, kind=e.kind, producer=e.source, source=_end(g, u), target=_end(g, v), status=e.status,
        detected=e.detected, likelihood=edge_likelihood(attrs, a), difficulty=e.difficulty,
        precondition=e.precondition, precondition_likelihood=e.precondition_likelihood, attack=e.attack,
        controls=e.controls, evidence=e.evidence, first_seen=e.first_seen, intended=e.intended, parallel=others,
        paths=_refs(res, on_edge), fixes=[f for f in (_fix(g, res, u), _fix(g, res, v)) if f])


def node_detail(snap: GraphSnapshot, g: nx.DiGraph, res: Analysis, node_id: str) -> NodeDetail | None:
    if node_id not in g:
        return None
    n = next(x for x in snap.nodes if x.id == node_id)
    d = g.nodes[node_id]
    ref = lambda other, ed: EdgeRef(id=ed["id"], kind=ed["kind"], status=ed["status"], likelihood=ed["p"],
                                    node=_end(g, other))
    return NodeDetail(
        id=node_id, kind=d["kind"], name=d["name"],
        role="entry" if d["entry"] else "jewel" if d["jewel"] else "pivot", entry=d["entry"], crown_jewel=d["jewel"],
        evidence=n.evidence, fix=_fix(g, res, node_id),
        choke=next((c for c in res.choke_points if c.node == node_id), None),
        incoming=[ref(u, ed) for u, _, ed in g.in_edges(node_id, data=True)],
        outgoing=[ref(v, ed) for _, v, ed in g.out_edges(node_id, data=True)],
        paths=_refs(res, lambda p: node_id in p.nodes))


# ---- validation sessions: which edges a technique's verdict is about -------------------------------------------

@dataclass
class EdgeMatch:
    edge: str
    source: str
    target: str
    kind: str
    status: str
    attack: list[str]
    on_campaign_path: bool


def attack_matches(edge_ids: list[str], technique_ids: list[str]) -> bool:
    """T1552 on an edge matches a technique tested as T1552.007, and the reverse: same technique family."""
    return any(a == t or t.startswith(a + ".") or a.startswith(t + ".") for a in edge_ids for t in technique_ids)


def campaign_path_edges(g: nx.DiGraph, res: Analysis, campaign_paths: list[str]) -> set[str]:
    """The ids of every edge on the paths a campaign names (by path label)."""
    labels, wanted = path_labels(res), set(campaign_paths)
    return {h.edge for p in res.paths if labels.get(path_key(p)) in wanted for h in path_hops(g, p)}


def edges_by_id(snap: GraphSnapshot, g: nx.DiGraph, res: Analysis, edge_ids: list[str],
                campaign_paths: list[str]) -> list[EdgeMatch]:
    """The named edges (a manual finding's), in the order given; unknown ids are left out."""
    on_paths, names = campaign_path_edges(g, res, campaign_paths), node_names(g)
    by_id = {e.id: e for e in snap.edges}
    return [EdgeMatch(edge=e.id, source=names.get(e.from_.id, e.from_.id), target=names.get(e.to.id, e.to.id),
                      kind=e.kind, status=e.status, attack=list(e.attack), on_campaign_path=e.id in on_paths)
            for e in (by_id.get(i) for i in edge_ids) if e is not None]


def edges_for_attack(snap: GraphSnapshot, g: nx.DiGraph, res: Analysis, attack: list[str],
                     campaign_paths: list[str]) -> list[EdgeMatch]:
    """The edges a technique with these ATT&CK ids is evidence about, the ones on the campaign's paths first.
    Informational: matching does not change an edge's status."""
    if not attack:
        return []
    on_paths, names = campaign_path_edges(g, res, campaign_paths), node_names(g)
    out = [EdgeMatch(edge=e.id, source=names.get(e.from_.id, e.from_.id), target=names.get(e.to.id, e.to.id),
                     kind=e.kind, status=e.status, attack=list(e.attack), on_campaign_path=e.id in on_paths)
           for e in snap.edges if attack_matches(list(e.attack), attack)]
    return sorted(out, key=lambda m: (not m.on_campaign_path, m.edge))
