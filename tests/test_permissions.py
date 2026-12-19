"""Permission checks: the cluster's authorizer decides permission edges (validation/domain/permissions.py)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi.testclient import TestClient

from trustflow import bootstrap
from trustflow.cli import main
from trustflow.contracts.graph import GraphSnapshot
from trustflow.discovery.adapters import kubescape
from trustflow.exposure.api import Assumptions, analyze
from trustflow.validation.adapters.json_permission_checks import JsonPermissionChecks
from trustflow.validation.adapters.kubectl_access_review import KubectlAccessReview, _objects, _review
from trustflow.validation.domain.permissions import (ALL, Answer, Question, Subject, decide, plan, questions_for,
                                                     run_check, subject_of)
from trustflow.web.app import create_workspace_app
from trustflow.web.check_evidence import PermissionEvidence
from trustflow.workspace.adapters import files

from test_workspace import GOAT_REPORT, H, ROOT, _fake_context, ws  # noqa: F401  (ws is a fixture)

KUBEHOUND = ROOT / "fixtures" / "kubehound" / "goat-lab-kubehound-v1.6.7.json"
SA = "k8s/ServiceAccount/big-monolith/big-monolith-sa"
NOW = datetime(2026, 12, 19, 12, 0, tzinfo=timezone.utc)


def edge(eid, src, dst, kind, evidence=()):
    return {"id": eid, "from": {"kind": src.split("/")[1], "id": src}, "to": {"kind": dst.split("/")[1], "id": dst},
            "kind": kind, "source": "test", "status": "static", "evidence": list(evidence)}


def graph(*edges, taken_at=NOW):
    ids = {x for e in edges for x in (e["from"]["id"], e["to"]["id"])}
    nodes = [{"id": i, "kind": i.split("/")[1], "name": i} for i in sorted(ids)]
    for n in nodes:
        if n["id"].startswith("k8s/Deployment"):
            n["entry"] = {"profile": "any-pod", "weight": 0.6}
        if n["id"].startswith("k8s/Secret"):
            n["crownJewel"] = {"owner": "platform", "value": "high"}
    return GraphSnapshot.model_validate({"name": "t", "takenAt": taken_at.isoformat(), "nodes": nodes,
                                         "edges": list(edges)})


class FakeCluster:
    """Allows what is in `allow`; counts what it was asked."""

    def __init__(self, allow=(), error=None):
        self.allow, self.error, self.asked = set(allow), error, []

    def review(self, qs):
        self.asked += qs
        if self.error:
            return [Answer(False, error=self.error) for _ in qs]
        return [Answer(q in self.allow, reason="RBAC: allowed by RoleBinding \"x\"" if q in self.allow else "")
                for q in qs]


def test_subjects_and_the_questions_an_edge_asks():
    assert subject_of(SA) == Subject("ServiceAccount", "big-monolith-sa", "big-monolith")
    assert subject_of("k8s/Group/system:masters").user == "trustflow:permission-check"
    assert subject_of("k8s/ServiceAccount/_cluster/x") is None          # no namespace: no review can name it
    assert subject_of("k8s/Deployment/default/web") is None

    sa = subject_of(SA)
    assert sa.user == "system:serviceaccount:big-monolith:big-monolith-sa"
    assert "system:serviceaccounts:big-monolith" in sa.groups

    scoped = questions_for(graph(edge("e1", SA, "k8s/Secret/*/*", "CAN_LIST_SECRETS",
                                      ["reads secrets in big-monolith"])).edges[0])
    assert scoped.scope_known and {q.namespace for q in scoped.questions} == {"big-monolith"}
    assert {q.verb for q in scoped.questions} == {"list", "get"}

    every = questions_for(graph(edge("e1", SA, "k8s/Secret/*/*", "CAN_LIST_SECRETS",
                                     ["reads secrets in every namespace"])).edges[0])
    assert every.scope_known and {q.namespace for q in every.questions} == {ALL}

    unsaid = questions_for(graph(edge("e1", SA, "k8s/Secret/*/*", "CAN_LIST_SECRETS")).edges[0])
    assert not unsaid.scope_known                       # asked cluster-wide, so a denial proves nothing

    exe = questions_for(graph(edge("e1", SA, "k8s/Deployment/default/web", "POD_EXEC")).edges[0])
    assert exe.questions == (Question(sa, "create", "pods", "default", "exec"),)

    g = graph(edge("e1", "k8s/Deployment/default/web", SA, "IDENTITY_ASSUME"),
              edge("e2", SA, "k8s/Secret/*/*", "CAN_LIST_SECRETS", ["reads secrets in big-monolith"]),
              edge("e3", SA, "k8s/Deployment/default/web", "ROLE_BIND"))
    asks, skipped = plan(g)
    assert [a.kind for a in asks] == ["CAN_LIST_SECRETS"] and skipped == {"ROLE_BIND": 1}


def test_allowed_validates_denied_refutes_only_where_the_edge_applies():
    e = questions_for(graph(edge("e1", SA, "k8s/Secret/*/*", "CAN_LIST_SECRETS",
                                 ["reads secrets in big-monolith"])).edges[0])
    get = Question(subject_of(SA), "get", "secrets", "big-monolith")
    assert decide(e, {q: Answer(q == get, "RBAC: allowed") for q in e.questions}).status == "validated"
    no = decide(e, {q: Answer(False) for q in e.questions})
    assert no.verdict == "denied" and no.status == "refuted"
    assert decide(e, {q: Answer(False, error="webhook down") for q in e.questions}).status is None

    unsaid = questions_for(graph(edge("e1", SA, "k8s/Secret/*/*", "CAN_LIST_SECRETS")).edges[0])
    v = decide(unsaid, {q: Answer(False) for q in unsaid.questions})
    assert v.verdict == "unknown" and v.status is None


def test_one_question_goes_to_the_cluster_once():
    a, b = "k8s/ServiceAccount/kube-system/a", "k8s/ServiceAccount/kube-system/b"
    g = graph(*(edge(f"e{i}", a, f"k8s/ServiceAccount/kube-system/t{i}", "TOKEN_LIST") for i in range(50)),
              edge("x", b, "k8s/ServiceAccount/kube-system/t0", "TOKEN_LIST"))
    cluster = FakeCluster(allow={Question(subject_of(a), "list", "secrets", "kube-system")})
    check = run_check(g, cluster, check_id="pc-1", by="analyst", context="lab", now=NOW)
    assert len(cluster.asked) == 2
    assert check.counts() == {"allowed": 50, "denied": 1, "unknown": 0}


def test_a_refuted_permission_edge_takes_its_paths_away_until_the_next_scan(tmp_path):
    dep = "k8s/Deployment/big-monolith/hunger-check"
    g = graph(edge("e1", dep, SA, "IDENTITY_ASSUME"),
              edge("e2", SA, "k8s/Secret/*/*", "CAN_LIST_SECRETS", ["reads secrets in big-monolith"]))
    a = Assumptions()
    assert analyze(g, a).paths

    repo = JsonPermissionChecks(tmp_path / "checks")
    repo.save(run_check(g, FakeCluster(), check_id="pc-20261219T120500Z", by="analyst", context="lab",
                        now=NOW + timedelta(minutes=5)))
    proofs = PermissionEvidence(repo).proofs(g, None, None)
    assert [(p.edge, p.status) for p in proofs] == [("e2", "refuted")]
    assert proofs[0].evidence.startswith("check:pc-20261219T120500Z: ServiceAccount big-monolith/big-monolith-sa")

    from trustflow.exposure.api import apply_proofs
    after, changes = apply_proofs(g, proofs)
    assert changes == ["e2 -> refuted"] and not analyze(after, a).paths

    rescanned = graph(*[e.model_dump(by_alias=True) for e in g.edges], taken_at=NOW + timedelta(hours=1))
    assert PermissionEvidence(repo).proofs(rescanned, None, None) == []      # the check predates this graph
    assert repo.latest().verdicts == run_check(g, FakeCluster(), check_id="x", by="a", context="c",
                                               now=NOW).verdicts


def test_kubectl_reviews_are_one_call_and_read_back_in_order(monkeypatch):
    q = Question(subject_of(SA), "create", "pods", "default", "exec")
    body = _review(q)
    assert body["kind"] == "SubjectAccessReview"
    assert body["spec"]["user"] == "system:serviceaccount:big-monolith:big-monolith-sa"
    assert body["spec"]["resourceAttributes"] == {"verb": "create", "resource": "pods", "namespace": "default",
                                                  "subresource": "exec"}
    assert [o["n"] for o in _objects('{"n": 1}\n{"n": 2}\n')] == [1, 2]

    calls = []

    class Done:
        returncode, stderr = 0, ""
        stdout = ('{"status": {"allowed": true, "reason": "RBAC: allowed by RoleBinding \\"r\\""}}\n'
                  '{"status": {"allowed": false}}')

    monkeypatch.setattr("subprocess.run", lambda cmd, **kw: calls.append((cmd, kw)) or Done())
    got = KubectlAccessReview("kind-lab").review([q, Question(subject_of(SA), "get", "secrets", "")])
    assert [a.allowed for a in got] == [True, False] and "RoleBinding" in got[0].reason
    assert len(calls) == 1 and calls[0][0][:3] == ["kubectl", "--context", "kind-lab"]
    assert '"SubjectAccessReview"' in calls[0][1]["input"]


def test_kubescape_names_identities_as_kubehound_does_and_says_where_secrets_are_read():
    snap, _ = kubescape.load(GOAT_REPORT, "goat")
    ids = {n.id for n in snap.nodes}
    assert "k8s/ServiceAccount/kube-system/storage-version-migrator-controller" in ids
    assert "k8s/Group/kubeadm:cluster-admins" in ids
    assert not any(i.startswith("k8s/ServiceAccount/_cluster/") or i.startswith("k8s/Group/_cluster/") for i in ids)
    e = next(e for e in snap.edges if e.from_.id == "k8s/ServiceAccount/kube-system/storage-version-migrator-controller"
             and e.kind == "CAN_LIST_SECRETS")
    assert e.to.id == "k8s/Secret/*/*" and "reads secrets in every namespace" in e.evidence


def test_scan_checks_permissions_and_the_web_shows_and_runs_checks(ws, monkeypatch, capsys):  # noqa: F811
    _fake_context(monkeypatch)
    monkeypatch.setattr(KubectlAccessReview, "review",
                        lambda self, qs: [Answer(True, "RBAC: allowed by RoleBinding \"secret-reader-binding\"")
                                          for _ in qs])
    assert main(["project", "add", str(ws), "--context", "prod-ro", "--id", "goat", "--read-only"]) == 0
    assert main(["project", "scan", str(ws), "goat", "--collectors", "kubescape", "kubehound",
                 "--report", str(GOAT_REPORT), "--kubehound-report", str(KUBEHOUND)]) == 0
    assert "permission check pc-" in capsys.readouterr().out

    c = TestClient(create_workspace_app(str(ws)))
    got = c.get("/api/projects/goat/permission-checks").json()
    assert got["available"] and got["latest"]["applies"] and got["latest"]["counts"]["allowed"] > 0
    secret = next(v for v in got["latest"]["verdicts"] if v["source"] == SA and v["kind"] == "CAN_LIST_SECRETS")
    assert secret["verdict"] == "allowed" and secret["edge"]

    edges = {e["id"]: e for e in c.get("/api/projects/goat/graph").json()["edges"]}
    assert edges[secret["edge"]]["status"] == "validated"

    assert c.post("/api/projects/goat/permission-checks", headers=H).status_code == 404   # no logins here
    assert c.get("/api/projects/safeops/permission-checks").json() == {"available": False, "latest": None}

    monkeypatch.setattr(KubectlAccessReview, "review", lambda self, qs: [Answer(False) for _ in qs])
    assert main(["project", "check", str(ws), "goat"]) == 0
    assert "refuted  k8s/ServiceAccount/big-monolith/big-monolith-sa -CAN_LIST_SECRETS->" in capsys.readouterr().out
    edges = {e["id"]: e for e in c.get("/api/projects/goat/graph").json()["edges"]}
    assert edges[secret["edge"]]["status"] == "refuted"
    assert not any(SA in str(p) for p in c.get("/api/projects/goat/paths").json())
    assert files.load_workspace(ws).project("goat").state.joinpath("permission-checks").is_dir()
