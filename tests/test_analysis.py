"""The SafeOps review is the labelled ground truth: the engine must reproduce the hand analysis."""
from pathlib import Path

import networkx as nx
import pytest

from trustflow.bootstrap import load_snapshot
from trustflow.exposure.api import (Assumptions, analyze, exhaustive_min_cuts, exposure_score, to_networkx,
                                    weighted_min_cut)

FIXTURE = Path(__file__).parent.parent / "fixtures" / "safeops" / "graph.yaml"
BEFORE_G = Path(__file__).parent.parent / "fixtures" / "safeops" / "snapshots" / "2026-12-14T23-00Z.yaml"


@pytest.fixture(scope="module")
def snap():
    return load_snapshot(FIXTURE)


@pytest.fixture(scope="module")
def result(snap):
    return analyze(snap)


def test_fixture_shape(snap):
    assert len(snap.nodes) == 28 and len(snap.edges) == 29


def test_snapshot_before_path_g_matches_the_report():
    before = load_snapshot(BEFORE_G)
    res = analyze(before)
    assert len(before.nodes) == 25 and len(before.edges) == 26
    assert len(res.paths) == 9 and len(res.pairs) == 8
    size, sols = exhaustive_min_cuts(to_networkx(before))
    assert size == 5 and len(sols) == 13


def test_ten_paths_nine_pairs(result):
    assert len(result.paths) == 10
    assert len(result.pairs) == 9
    labels = {l for p in result.paths for l in p.labels}
    assert labels == {"A", "B", "C", "D", "E", "F1", "G"}


def test_free_org_admin_is_the_only_act_path(result):
    act = [p for p in result.paths if p.tier == "Act"]
    assert [p.labels for p in act] == [["F1"]]


def test_argo_is_top_choke_point(result):
    top = result.choke_points[0]
    assert (top["node"], top["pathsThrough"], top["pairsCut"]) == ("ARGO", 4, 3)


def test_no_cut_of_five_twenty_six_of_six(snap):
    g = to_networkx(snap)
    size, sols = exhaustive_min_cuts(g, max_size=7)
    assert size == 6 and len(sols) == 26
    for s in sols:
        assert {"KC_MASTER", "SIGNUP", "RDS"} <= set(s)
        assert {"LOKI", "CAP_IDS"} & set(s)  # path G is independent: one of its two pivots must go


def test_weighted_cut_disconnects_everything(snap):
    g = to_networkx(snap)
    cut = weighted_min_cut(g, Assumptions())
    h = g.copy()
    h.remove_nodes_from(cut["nodes"])
    entries = [n for n, d in g.nodes(data=True) if d["entry"]]
    jewels = [n for n, d in g.nodes(data=True) if d["jewel"]]
    assert all(not nx.has_path(h, s, t) for s in entries for t in jewels)
    assert len(cut["nodes"]) == 6


def test_refuting_an_edge_lowers_exposure(snap):
    a = Assumptions()
    base = exposure_score(to_networkx(snap, a), a)
    refuted = snap.model_copy(deep=True)
    for e in refuted.edges:
        if e.from_.id == "SIGNUP":
            e.status = "refuted"
    assert exposure_score(to_networkx(refuted, a), a) < base


def test_validating_path_d_promotes_it_to_act(snap):
    v = snap.model_copy(deep=True)
    d_edges = {("GIT", "ARGO"), ("ARGO", "DBSETUP_SA"), ("DBSETUP_SA", "IAM_DBSETUP"),
               ("IAM_DBSETUP", "RDS_MASTER"), ("RDS_MASTER", "RDS"), ("RDS", "TENANT_DATA")}
    for e in v.edges:
        if (e.from_.id, e.to.id) in d_edges:
            e.status = "validated"
            e.precondition, e.precondition_likelihood = None, None
    res = analyze(v)
    d = [p for p in res.paths if p.nodes[0] == "GIT" and "DBSETUP_SA" in p.nodes]
    assert d and d[0].validated and d[0].tier == "Act"


def test_sensitivity_reports_instability(result):
    s = result.sensitivity
    assert set(s["rankings"]) == {"-0.2", "+0.0", "+0.2"}
    assert s["stable"] is False  # true for this fixture: the report must say so, not hide it


def test_raw_scan_without_crown_jewels_analyses_without_error():
    """A collector's snapshot has entry points but no declared jewels until declarations are merged in."""
    from trustflow.contracts import GraphSnapshot

    snap = GraphSnapshot.model_validate({
        "name": "raw-scan",
        "nodes": [
            {"id": "INTERNET", "kind": "External", "name": "Internet", "entry": {"profile": "internet", "weight": 1.0}},
            {"id": "POD", "kind": "Pod", "name": "web pod"},
        ],
        "edges": [{"id": "e1", "from": {"kind": "External", "id": "INTERNET"}, "to": {"kind": "Pod", "id": "POD"},
                   "kind": "EXPOSED_TO_INTERNET", "source": "collector/test"}],
    })
    res = analyze(snap)
    assert res.paths == []
    assert res.min_cut["nodes"] == [] and "nothing to cut" in res.min_cut["note"]


def test_parallel_edges_keep_the_most_likely_and_count_all():
    """Two findings between the same nodes (privileged AND hostPath) must not overwrite each other."""
    from trustflow.contracts import GraphSnapshot

    def edge(i, status, extra=None):
        return {"id": i, "from": {"kind": "Pod", "id": "POD"}, "to": {"kind": "Node", "id": "NODE"},
                "kind": f"K{i}", "source": "collector/test", "status": status, **(extra or {})}

    snap = GraphSnapshot.model_validate({
        "name": "parallel",
        "nodes": [
            {"id": "POD", "kind": "Pod", "name": "pod", "entry": {"profile": "any-pod", "weight": 1.0}},
            {"id": "NODE", "kind": "Node", "name": "node", "crownJewel": {"value": "high"}},
        ],
        # the strong edge comes first: before the fix, the weaker one overwrote it
        "edges": [edge("strong", "static"),
                  edge("weak", "conditional", {"precondition": "x", "preconditionLikelihood": 0.1})],
    })
    g = to_networkx(snap)
    assert g["POD"]["NODE"]["id"] == "strong" and g["POD"]["NODE"]["parallel"] == ["weak"]
    res = analyze(snap)
    assert res.paths[0].likelihood == pytest.approx(0.9)
    assert res.edge_counts == {"static": 1, "conditional": 1}
