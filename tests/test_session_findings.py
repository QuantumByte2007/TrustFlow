"""What sessions found (Findings page, Sessions tab): verdicts read from the event log, kept while the session
runs, joined with the campaign and with the graph edges of the same ATT&CK technique."""
import json

from fastapi.testclient import TestClient

from trustflow.contracts import SessionMode
from trustflow.validation.api import technique_results

from test_sessions import FIX, H, PRIV, _approved, _client, web, world  # noqa: F401 (fixtures)

HOST = "k8s.privilege-escalation.hostpath-volume"


def ev(seq, type, **kw):
    return json.dumps({"sessionId": "s-x", "seq": seq, "at": "2026-12-18T13:43:36+00:00", "type": type, **kw})


LOG = "\n".join([
    ev(0, "agent.note", tool="agent_note", text="validator agent started"),
    ev(1, "tool.started", tool="stratus_detonate", args={"technique": PRIV}, attack=["T1610", "T1611"]),
    ev(2, "tool.output", tool="stratus_detonate", text="Privileged pod created"),
    ev(3, "tool.finished", tool="stratus_detonate", args={"technique": PRIV}, attack=["T1610", "T1611"],
       text=f"{PRIV}: holds", verdict="holds"),
    ev(4, "tool.started", tool="stratus_show", args={"technique": HOST}),
    ev(5, "tool.finished", tool="stratus_show", args={"technique": HOST}, text="shown"),
    ev(6, "tool.started", tool="stratus_detonate", args={"technique": HOST}, attack=["T1611"]),
    ev(7, "tool.output", tool="stratus_detonate", text="forbidden"),
    ev(8, "tool.finished", tool="stratus_detonate", args={"technique": HOST}, attack=["T1611"],
       text=f"{HOST}: blocked", verdict="blocked"),
]) + '\n{"seq": 9, "type": "tool.sta'        # the last line is still being written


def test_results_are_the_detonations_with_their_verdict_and_output():
    r = technique_results("s-x", LOG)
    assert [(x.technique, x.verdict, x.attack) for x in r] == [(PRIV, "holds", ["T1610", "T1611"]),
                                                               (HOST, "blocked", ["T1611"])]
    assert r[0].output == ["Privileged pod created"] and r[1].output == ["forbidden"]


def test_the_log_is_kept_while_the_session_runs_and_never_shortened(world):
    s = world["sessions"].start(_approved(world["gov"]).id, "technician")
    world["prov"].collect_events = lambda container: LOG
    assert world["sessions"].record_events() == 1
    assert [x.verdict for x in world["sessions"].results(s.id)] == ["holds", "blocked"]
    world["prov"].collect_events = lambda container: ""          # the container died
    world["sessions"].record_events()
    world["sessions"].stop(s.id, "technician")
    assert len(world["sessions"].results(s.id)) == 2              # the copy taken while it ran survives


def test_findings_endpoint_joins_campaign_and_matching_edges(web, world):
    c = _client(web, "technician")
    camp = _approved(world["gov"], SessionMode.agentic)
    s = world["sessions"].start(camp.id, "technician")
    world["prov"].collect_events = lambda container: LOG
    world["sessions"].record_events()
    rows = c.get("/api/findings/sessions").json()
    assert [r["technique"] for r in rows] == [HOST, PRIV]          # newest first
    top = rows[1]
    assert top["campaignTitle"] == camp.title and top["approvedBy"] == "lab-owner"
    assert top["operator"] == "validator-agent" and top["sessionId"] == s.id
    assert top["edges"] and all(any(a.startswith("T1611") or a.startswith("T1610") for a in e["attack"])
                                for e in top["edges"])
    assert TestClient(web).get("/api/findings/sessions").status_code == 401


def test_logs_without_attack_ids_get_them_from_the_attack_map():
    old = ev(1, "tool.finished", tool="stratus_detonate", args={"technique": PRIV}, text="holds", verdict="holds")
    assert technique_results("s-x", old)[0].attack == []
    assert technique_results("s-x", old, {PRIV: ["T1610", "T1611"]})[0].attack == ["T1610", "T1611"]


# ---- Part B: a holds verdict on a campaign path validates the edge ----------------------------------------------

def _safeops_path_with_attack():
    """A path of the SafeOps fixture, its label, and one of its edges that carries an ATT&CK id."""
    from trustflow import bootstrap as b
    from trustflow.exposure.api import Assumptions, analyze, to_networkx, views
    snap = b.snapshots.load(FIX / "graph.yaml")
    res = analyze(snap, Assumptions())
    g = to_networkx(snap, Assumptions())
    labels = views.path_labels(res)
    for p in res.paths:
        for h in views.path_hops(g, p):
            if h.attack and h.status != "validated":
                return labels[views.path_key(p)], h.edge, list(h.attack), views.path_key(p)
    raise AssertionError("no path edge with an ATT&CK id in the fixture")


def _holds_log(attack):
    return "\n".join([
        ev(0, "tool.started", tool="stratus_detonate", args={"technique": PRIV}, attack=attack),
        ev(1, "tool.finished", tool="stratus_detonate", args={"technique": PRIV}, attack=attack,
           text=f"{PRIV}: holds", verdict="holds")])


def test_apply_proofs_validates_with_the_session_as_evidence_and_only_holds_counts():
    from datetime import datetime, timezone
    from trustflow import bootstrap as b
    from trustflow.exposure.api import EdgeProof, apply_proofs
    snap = b.snapshots.load(FIX / "graph.yaml")
    edge = next(e for e in snap.edges if e.status != "validated")
    after, changes = apply_proofs(snap, [EdgeProof(edge.id, datetime.now(timezone.utc), evidence=f"session:s-1:{PRIV}")])
    proven = next(e for e in after.edges if e.id == edge.id)
    assert proven.status == "validated" and f"session:s-1:{PRIV}" in proven.evidence and changes
    assert next(e for e in snap.edges if e.id == edge.id).status == edge.status        # the input is untouched


def test_a_holds_on_a_campaign_path_validates_the_edge_on_the_dashboard(web, world):
    label, edge, attack, key = _safeops_path_with_attack()
    c = _client(web, "technician")
    before = c.get(f"/api/graph/edges/{edge}").json()
    assert before["status"] != "validated"
    camp = world["gov"].request_campaign(title="Prove one path", connection_id="kind-lab", mode=SessionMode.manual,
                                         live=True, techniques=[PRIV], paths=[label], requester="technician")
    camp = world["gov"].approve(camp.id, "lab-owner")
    s = world["sessions"].start(camp.id, "technician")
    world["prov"].collect_events = lambda container: _holds_log(attack)
    world["sessions"].record_events()

    after = c.get(f"/api/graph/edges/{edge}").json()
    assert after["status"] == "validated" and f"session:{s.id}:{PRIV}" in after["evidence"]
    row = next(r for r in c.get("/api/findings/sessions").json() if r["sessionId"] == s.id)
    assert any(e["edge"] == edge and e["validated"] for e in row["edges"])
    assert all(not e["validated"] for e in row["edges"] if not e["onCampaignPath"])


def test_blocked_and_campaigns_without_paths_change_no_edge(web, world):
    label, edge, attack, key = _safeops_path_with_attack()
    c = _client(web, "technician")
    camp = world["gov"].approve(world["gov"].request_campaign(
        title="No path named", connection_id="kind-lab", mode=SessionMode.manual, live=True, techniques=[PRIV],
        paths=[], requester="technician").id, "lab-owner")
    world["sessions"].start(camp.id, "technician")
    world["prov"].collect_events = lambda container: _holds_log(attack)
    world["sessions"].record_events()
    assert c.get(f"/api/graph/edges/{edge}").json()["status"] != "validated"
