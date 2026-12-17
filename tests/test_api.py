from pathlib import Path

from fastapi.testclient import TestClient

from trustflow.web.app import create_app

FIX = Path(__file__).parent.parent / "fixtures" / "safeops"
client = TestClient(create_app(str(FIX / "graph.yaml"), str(FIX / "connections.yaml")))


def test_overview_matches_engine():
    o = client.get("/api/overview").json()
    assert o["paths"] == 10 and o["tiers"]["Act"] == 1 and len(o["minCut"]["nodes"]) == 6
    assert o["projection"][0]["step"] == "today" and o["projection"][-1]["exposure"] == 0


def test_paths_carry_evidence():
    ps = client.get("/api/paths").json()
    assert all(h["evidence"] for p in ps for h in p["hops"])


def test_connections_never_expose_auth_secrets():
    cs = client.get("/api/connections").json()
    assert {c["id"] for c in cs} == {"sandbox-eks", "sandbox-aws", "safeops-repo"}
    assert all("auth" not in c for c in cs)


def test_scope_check_endpoint():
    d = client.post("/api/scope/check", json={"connectionId": "sandbox-eks", "operation": "validate",
                                              "namespace": "kube-system", "technique": "k8s.privilege-escalation.privileged-pod"}).json()
    assert d["allow"] is False


def test_ui_served():
    assert client.get("/").status_code == 200
    assert client.get("/static/app.js").status_code == 200
