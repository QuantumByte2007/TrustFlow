"""Workspaces and projects (ADR 0007): several labs side by side, nothing tied to one cluster flavour."""
from __future__ import annotations

import shutil
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from trustflow import bootstrap
from trustflow.cli import main
from trustflow.contracts import SessionMode
from trustflow.governance.adapters.accounts import LocalAccounts
from trustflow.governance.adapters.json_campaigns import JsonCampaignRepository
from trustflow.governance.adapters.signing import Ed25519FileSigner, generate_keypair
from trustflow.governance.api import Governance
from trustflow.validation.adapters.json_sessions import JsonSessionRepository
from trustflow.validation.api import SessionService
from trustflow.web.app import build_app, create_workspace_app, runtime
from trustflow.web.projects import Projects
from trustflow.workspace.adapters import files
from trustflow.workspace.adapters.kubeconfig import ContextInfo, Reach
from trustflow.workspace.api import project_id

from test_sessions import LAB, PASSWORD, PRIV, FakeCredentials, FakeProvisioner

ROOT = Path(__file__).parent.parent
SAFEOPS = ROOT / "fixtures" / "safeops"
GOAT_REPORT = ROOT / "fixtures" / "kubescape" / "goat-lab-kubescape-v3.0.46.json"
H = {"X-TrustFlow": "1"}


@pytest.fixture
def ws(tmp_path):
    """A workspace with SafeOps copied in as `safeops`, and linked from outside as well under another id."""
    root = files.init_workspace(tmp_path / "ws", "Purple team")
    shutil.copytree(SAFEOPS, root / "projects" / "safeops")
    other = tmp_path / "elsewhere" / "second-lab"
    shutil.copytree(SAFEOPS, other)
    (other / "project.yaml").write_text("id: second\nname: Second lab\ndescription: a copy, renamed\n",
                                        encoding="utf-8")
    g = other / "graph.yaml"
    g.write_text(g.read_text(encoding="utf-8").replace("name: ", "name: second-", 1), encoding="utf-8")
    files.add_external_project(files.load_workspace(root), other)
    return root


def test_project_ids():
    assert project_id("kind-trustflow-lab") == "kind-trustflow-lab"
    assert project_id("arn:aws:eks:eu-west-1:123:cluster/Prod") == "arn-aws-eks-eu-west-1-123-cluster-prod"
    with pytest.raises(ValueError):
        project_id("---")


def test_a_workspace_finds_its_projects_and_the_linked_ones(ws):
    w = files.load_workspace(ws)
    assert w.ids == ["safeops", "second"]
    assert w.project("second").name == "Second lab" and w.project("safeops").scanned
    assert w.team.is_file() and not w.users.exists()
    (ws / "projects" / "dup").mkdir()
    (ws / "projects" / "dup" / "project.yaml").write_text("id: second\n", encoding="utf-8")
    with pytest.raises(ValueError, match="two projects have the id 'second'"):
        files.load_workspace(ws)


def test_the_web_ui_shows_every_project_separately(ws):
    c = TestClient(create_workspace_app(str(ws)))
    listed = c.get("/api/projects").json()
    assert [p["id"] for p in listed] == ["safeops", "second"]
    assert all(p["scanned"] and p["paths"] > 0 and not p["sessions"] for p in listed)
    a, b = (c.get(f"/api/projects/{pid}/overview").json() for pid in ("safeops", "second"))
    assert b["snapshot"] == "second-" + a["snapshot"]
    assert c.get("/api/overview").json()["snapshot"] == a["snapshot"]          # /api/... is the first project
    assert c.get("/api/projects/nope/overview").status_code == 404
    assert c.get("/api/projects/second/campaigns").status_code == 404          # no sandbox, no sessions
    assert c.get("/api/me").status_code == 404                                  # no logins yet


def test_a_project_added_later_shows_up_and_says_it_is_not_scanned(ws):
    c = TestClient(create_workspace_app(str(ws)))
    files.write_project(ws / "projects" / "fresh", pid="fresh", name="Fresh cluster", description="",
                        context="ctx", kubeconfig=None, connections=[], sandbox=None)
    fresh = next(p for p in c.get("/api/projects").json() if p["id"] == "fresh")
    assert fresh["scanned"] is False and fresh["context"] == "ctx" and fresh["paths"] == 0
    r = c.get("/api/projects/fresh/overview")
    assert r.status_code == 409 and "trustflow project scan" in r.json()["detail"]


def _sessions(tmp, team, signer):
    conns = bootstrap.load_connections(LAB / "connections.yaml")
    gov = Governance(conns, team, JsonCampaignRepository(tmp / "campaigns"), signer)
    svc = SessionService(team, gov, FakeCredentials(), FakeProvisioner(), JsonSessionRepository(tmp / "sessions"))
    return conns, gov, svc


def test_campaigns_and_sessions_belong_to_their_project_and_one_login_serves_all(tmp_path):
    generate_keypair(tmp_path / "k", tmp_path / "k.pub")
    signer, team = Ed25519FileSigner(tmp_path / "k"), bootstrap.load_team(LAB / "team.yaml")
    accounts = LocalAccounts(tmp_path / "users.yaml")
    for m in ("technician", "lab-owner"):
        accounts.set_password(m, PASSWORD)
    auth = bootstrap.WorkspaceAuth(team=team, accounts=accounts, cookie_secret=b"s" * 32)
    specs = [files.load_project(SAFEOPS)]
    second = tmp_path / "second"
    shutil.copytree(SAFEOPS, second)
    (second / "project.yaml").write_text("id: second\n", encoding="utf-8")
    specs.append(files.load_project(second))
    rts = {}
    for spec in specs:
        conns, gov, svc = _sessions(tmp_path / spec.id, team, signer)
        rts[spec.id] = runtime(spec, bootstrap.ValidationServices(team=team, connections=conns, governance=gov,
                                                                  sessions=svc, accounts=accounts,
                                                                  cookie_secret=b"s" * 32))
    app = build_app(Projects(lambda: specs, lambda s: rts[s.id]), auth)
    c = TestClient(app)
    assert c.post("/api/login", json={"member": "technician", "password": PASSWORD}).status_code == 200
    body = {"title": "Escape to host from any pod", "connectionId": "kind-lab", "mode": "manual", "live": True,
            "techniques": [PRIV], "paths": []}
    made = c.post("/api/projects/second/campaigns", json=body, headers=H)
    assert made.status_code == 200, made.text
    assert [x["id"] for x in c.get("/api/projects/second/campaigns").json()] == [made.json()["id"]]
    assert c.get("/api/projects/safeops/campaigns").json() == []
    assert rts["second"].validation.governance.campaigns()[0].mode == SessionMode.manual


def _fake_context(monkeypatch):
    info = ContextInfo(context="prod-ro", cluster="prod", server="https://10.0.0.1:6443", ca_data="Q0E=")
    monkeypatch.setattr(bootstrap.kube, "context_info", lambda context, kubeconfig=None: info)
    monkeypatch.setattr(bootstrap.kube, "reach", lambda i: Reach(network="bridge", api_server=i.server))
    from trustflow.validation.adapters.kubectl_access_review import KubectlAccessReview
    from trustflow.validation.domain.permissions import Answer
    monkeypatch.setattr(KubectlAccessReview, "review", lambda self, qs: [Answer(True) for _ in qs])  # no cluster here


def test_project_add_turns_any_kubectl_context_into_a_project(ws, monkeypatch, capsys):
    _fake_context(monkeypatch)
    assert main(["project", "add", str(ws), "--context", "prod-ro", "--name", "Production (read-only)",
                 "--techniques", PRIV]) == 0
    p = files.load_workspace(ws).project("prod-ro")
    assert p.cluster.context == "prod-ro" and not p.scanned
    conn = bootstrap.load_connections(p.connections)["prod-ro"]
    assert conn.scope.clusters == ["prod"] and conn.scope.techniques == [PRIV] and conn.approved_by == "lab-owner"
    assert conn.auth.exec_command[:3] == ["kubectl", "--context", "prod-ro"] and "{ttl}" in conn.auth.exec_command
    target = bootstrap.sandbox_config(p.sandbox).targets["prod-ro"]
    assert target.ca_from_context == "prod-ro" and target.network == "bridge" and target.ca_from_kind is None
    assert "kubectl --context prod-ro apply -f" in capsys.readouterr().out
    assert main(["project", "add", str(ws), "--context", "prod-ro"]) == 1                 # once only


def test_project_scan_builds_the_graph_and_keeps_the_previous_one(ws, monkeypatch):
    _fake_context(monkeypatch)
    assert main(["project", "add", str(ws), "--context", "prod-ro", "--id", "goat", "--read-only"]) == 0
    p = files.load_workspace(ws).project("goat")
    assert not p.sandbox.exists()
    assert main(["project", "scan", str(ws), "goat", "--report", str(GOAT_REPORT)]) == 0
    first = bootstrap.load_snapshot(p.graph)
    assert any(n.crown_jewel for n in first.nodes)               # declarations.yaml merged in
    assert any(e.kind for e in first.edges) and not list(p.snapshots.glob("*.yaml"))
    assert main(["project", "scan", str(ws), "goat", "--report", str(GOAT_REPORT)]) == 0
    assert len(list(p.snapshots.glob("*.yaml"))) == 1
    c = TestClient(create_workspace_app(str(ws)))
    goat = next(x for x in c.get("/api/projects").json() if x["id"] == "goat")
    assert goat["scanned"] and goat["paths"] > 0


def test_user_set_takes_the_workspace(ws, monkeypatch):
    import io
    monkeypatch.setattr("sys.stdin", io.StringIO(PASSWORD + "\n"))
    assert main(["user-set", "technician", "--workspace", str(ws)]) == 0
    assert LocalAccounts(ws / "users.yaml").verify("technician", PASSWORD)
    assert yaml.safe_load((ws / "workspace.yaml").read_text(encoding="utf-8"))["name"] == "Purple team"


def test_project_scan_merges_kubescape_and_kubehound(ws, monkeypatch):
    _fake_context(monkeypatch)
    assert main(["project", "add", str(ws), "--context", "prod-ro", "--id", "goat", "--read-only"]) == 0
    kubehound_report = ROOT / "fixtures" / "kubehound" / "goat-lab-kubehound-v1.6.7.json"
    assert main(["project", "scan", str(ws), "goat", "--collectors", "kubescape", "kubehound",
                 "--report", str(GOAT_REPORT), "--kubehound-report", str(kubehound_report)]) == 0
    c = TestClient(create_workspace_app(str(ws)))
    paths = c.get("/api/projects/goat/paths").json()
    assert any("k8s/ServiceAccount/big-monolith/big-monolith-sa" in str(p) for p in paths)
    assert main(["project", "scan", str(ws), "goat", "--collectors", "kubehound"]) == 1   # no binary given
