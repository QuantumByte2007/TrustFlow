"""Exposure analysis: paths, exposure score, SLA tiers, choke points, minimum cut, fix ranking, sensitivity.

Known limit: the graph is OR-only. An edge that needs two things at once (network reach AND a
credential) is modelled as a conditional edge with a precondition likelihood, not as an AND node.
"""
from __future__ import annotations

import itertools
import math

import networkx as nx

from trustflow.exposure.domain.model import Assumptions, entries, jewels, pivots, to_networkx
from trustflow.exposure.domain.results import (Analysis, AttackPath, ChokePoint, CutFix, CutPlan, FixRank,
                                               Sensitivity)
from trustflow.exposure.domain.rules import Tier
from trustflow.contracts.graph import GraphSnapshot

MAX_PATH_LEN = 12  # hops; attack paths longer than this are not enumerated
UNKNOWN_FIX_COST = 100.0  # person-days placeholder for a pivot whose fix is not designed yet


Path = AttackPath  # earlier name, kept for callers


def path_likelihood(g: nx.DiGraph, nodes: list[str]) -> float:
    return math.prod(g[u][v]["p"] for u, v in zip(nodes, nodes[1:]))


def sla_tier(g: nx.DiGraph, p: AttackPath) -> str:
    """Design document, SLA table. Thresholds are proposals for the team to validate."""
    value = g.nodes[p.jewel]["jewel"]["value"]
    profile = g.nodes[p.entry]["entry"]["profile"]
    if (value == "high" and p.validated) or (profile == "internet" and p.likelihood >= 0.5):
        return Tier.act.value
    if value in ("high", "medium") and p.likelihood >= 0.2:
        return Tier.attend.value
    return Tier.track.value


def enumerate_paths(g: nx.DiGraph) -> list[AttackPath]:
    out: list[AttackPath] = []
    for s in entries(g):
        for t in jewels(g):
            for nodes in nx.all_simple_paths(g, s, t, cutoff=MAX_PATH_LEN):
                hops = list(zip(nodes, nodes[1:]))
                if any(g[u][v]["status"] == "refuted" for u, v in hops):
                    continue            # a step the cluster refused: no attack path goes through it
                validated = all(g[u][v]["status"] == "validated" for u, v in hops)
                labels = sorted(set.intersection(*(set(g[u][v]["paths"]) for u, v in hops))) if hops else []
                p = AttackPath(nodes=nodes, likelihood=path_likelihood(g, nodes), entry=s, jewel=t, tier="",
                         validated=validated, labels=labels)
                p.tier = sla_tier(g, p)
                out.append(p)
    out.sort(key=lambda p: -p.likelihood)
    return out


def best_path_likelihood(g: nx.DiGraph, s: str, t: str) -> float:
    """Most likely path = shortest path on -log p. Edges with p == 0 are unusable."""
    h = nx.DiGraph()
    for u, v, d in g.edges(data=True):
        if d["p"] > 0:
            h.add_edge(u, v, w=-math.log(d["p"]))
    if s not in h or t not in h or not nx.has_path(h, s, t):
        return 0.0
    return math.exp(-nx.shortest_path_length(h, s, t, weight="w"))


def exposure_score(g: nx.DiGraph, a: Assumptions) -> float:
    """E = sum over (entry, jewel) of value(jewel) x weight(entry) x best path likelihood."""
    total = 0.0
    for s in entries(g):
        w = g.nodes[s]["entry"]["weight"]
        for t in jewels(g):
            v = a.jewel_value[g.nodes[t]["jewel"]["value"]]
            total += v * w * best_path_likelihood(g, s, t)
    return round(total, 4)


def _connected_pairs(g: nx.DiGraph) -> list[tuple[str, str]]:
    return [(s, t) for s in entries(g) for t in jewels(g) if nx.has_path(g, s, t)]


def choke_points(g: nx.DiGraph, paths: list[AttackPath], pairs: list[tuple[str, str]]) -> list[ChokePoint]:
    rows = []
    for n in pivots(g):
        through = sum(1 for p in paths if n in p.nodes[1:-1])
        if not through:                 # most nodes lie on no path: nothing to cut, no need to look
            continue
        h = nx.restricted_view(g, [n], [])          # g without n, without copying it
        cut = sum(1 for s, t in pairs if not nx.has_path(h, s, t))
        if through:
            rows.append(ChokePoint(node=n, name=g.nodes[n]["name"], paths_through=through, pairs_cut=cut,
                                   fix=g.nodes[n]["fix"], effort=g.nodes[n]["fix_effort"]))
    rows.sort(key=lambda r: (-r.pairs_cut, -r.paths_through, r.node))
    return rows


def weighted_min_cut(g: nx.DiGraph, a: Assumptions, unit_cost: bool = False) -> CutPlan:
    """Cheapest set of pivots whose removal disconnects every entry from every crown jewel.

    Node cut via node splitting: each pivot n becomes n_in -> n_out with capacity = its fix effort
    (or 1 when unit_cost); every other arc has infinite capacity. A pivot without a known fix
    cannot be cut (infinite capacity).
    """
    INF = float("inf")
    if not entries(g) or not jewels(g):  # e.g. a raw scan before declarations are merged in
        return CutPlan(cost=0.0, nodes=[], fixes=[], fix_to_design=[], uncuttable=[],
                       note="no entry point or no crown jewel declared: nothing to cut")
    f = nx.DiGraph()
    piv = set(pivots(g))
    for n in g.nodes:
        if n in piv:
            effort = g.nodes[n]["fix_effort"]
            if effort:
                cap = 1.0 if unit_cost else a.effort_days[effort]
            else:
                cap = UNKNOWN_FIX_COST  # no fix designed yet: cuttable, but flagged and expensive
            f.add_edge((n, "in"), (n, "out"), capacity=cap)
    node_out = lambda n: (n, "out") if n in piv else n
    node_in = lambda n: (n, "in") if n in piv else n
    for u, v in g.edges:
        f.add_edge(node_out(u), node_in(v), capacity=INF)
    for s in entries(g):
        f.add_edge("__source__", s, capacity=INF)
    for t in jewels(g):
        f.add_edge(t, "__sink__", capacity=INF)
    direct = sorted((u, v) for u, v in g.edges if g.nodes[u]["entry"] and g.nodes[v]["jewel"])
    if direct:  # an entry touching a jewel directly cannot be cut by removing pivots
        for u, v in direct:
            f.remove_edge(u, v)
    try:
        cost, (reach, _) = nx.minimum_cut(f, "__source__", "__sink__")
    except nx.NetworkXUnbounded:
        return CutPlan(cost=None, nodes=[], fixes=[], fix_to_design=[], uncuttable=direct,
                       note="some entry reaches a crown jewel without any pivot")
    cut = sorted(n for n in piv if (n, "in") in reach and (n, "out") not in reach)
    return CutPlan(cost=cost, nodes=cut,
                   fixes=[CutFix(node=n, fix=g.nodes[n]["fix"] or "no fix designed yet",
                                 effort=g.nodes[n]["fix_effort"] or "?") for n in cut],
                   fix_to_design=[n for n in cut if not g.nodes[n]["fix_effort"]],
                   uncuttable=direct)


def exhaustive_min_cuts(g: nx.DiGraph, max_size: int = 6) -> tuple[int, list[tuple[str, ...]]]:
    """All smallest pivot sets that disconnect every connected (entry, jewel) pair. For small graphs and tests."""
    pairs = _connected_pairs(g)
    piv = pivots(g)
    for k in range(1, max_size + 1):
        sols = []
        for combo in itertools.combinations(piv, k):
            h = g.copy()
            h.remove_nodes_from(combo)
            if all(not nx.has_path(h, s, t) for s, t in pairs):
                sols.append(combo)
        if sols:
            return k, sols
    return 0, []


def fix_ranking(g: nx.DiGraph, a: Assumptions, base: float | None = None) -> list[FixRank]:
    """Exposure removed per person-day, for each pivot that has a known fix."""
    base = exposure_score(g, a) if base is None else base
    rows = []
    for n in pivots(g):
        effort = g.nodes[n]["fix_effort"]
        if not effort:
            continue
        h = g.copy()
        h.remove_node(n)
        delta = base - exposure_score(h, a)
        if delta <= 0:
            continue
        days = a.effort_days[effort]
        rows.append(FixRank(node=n, name=g.nodes[n]["name"], fix=g.nodes[n]["fix"], effort=effort,
                            delta_exposure=round(delta, 4), delta_per_day=round(delta / days, 4),
                            share=round(delta / base, 4) if base else 0.0))
    rows.sort(key=lambda r: (-r.delta_per_day, r.node))
    return rows


def sensitivity(snap: GraphSnapshot, a: Assumptions, top: int = 5, delta: float = 0.2) -> Sensitivity:
    """Recompute the top fixes with every edge likelihood shifted by +/- delta. Reports if the ranking moves."""
    ranks = {}
    for shift in (-delta, 0.0, delta):
        g = to_networkx(snap, a.shifted(shift))
        ranks[shift] = [r.node for r in fix_ranking(g, a.shifted(shift))[:top]]
    stable = ranks[-delta] == ranks[0.0] == ranks[delta]
    return Sensitivity(delta=delta, top=top, stable=stable, rankings={f"{k:+.1f}": v for k, v in ranks.items()})


def analyze(snap: GraphSnapshot, a: Assumptions | None = None) -> Analysis:
    a = a or Assumptions()
    g = to_networkx(snap, a)
    paths = enumerate_paths(g)
    pairs = _connected_pairs(g)
    base = exposure_score(g, a)
    statuses: dict[str, int] = {}
    for e in snap.edges:  # every edge, including parallel ones the graph folds into one arc
        statuses[e.status] = statuses.get(e.status, 0) + 1
    return Analysis(
        exposure=base,
        paths=paths,
        pairs=pairs,
        choke_points=choke_points(g, paths, pairs),
        min_cut=weighted_min_cut(g, a),
        fix_ranking=fix_ranking(g, a, base),
        sensitivity=sensitivity(snap, a),
        edge_counts=statuses,
    )
