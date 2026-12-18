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


def _ui_client(monkeypatch, ui_dir):
    import trustflow.web.app as webapp
    monkeypatch.setattr(webapp, "UI", ui_dir)
    return TestClient(webapp.create_app(str(FIX / "graph.yaml"), str(FIX / "connections.yaml")))


def test_ui_routes_get_the_app_and_assets_are_served(monkeypatch, tmp_path):
    ui = tmp_path / "ui"
    (ui / "assets").mkdir(parents=True)
    (ui / "index.html").write_text("<!doctype html><title>app</title>", encoding="utf-8")
    (ui / "assets" / "app.js").write_text("console.log(1)", encoding="utf-8")
    (tmp_path / "secret.txt").write_text("not for the web", encoding="utf-8")
    c = _ui_client(monkeypatch, ui)
    for url in ("/", "/paths", "/paths/INTERNET%3EALB", "/validation/campaigns/new"):   # the app's own routes
        r = c.get(url)
        assert r.status_code == 200 and "<title>app</title>" in r.text, url
    assert c.get("/assets/app.js").text == "console.log(1)"
    for url in ("/../secret.txt", "/%2e%2e/secret.txt", "/..%2fsecret.txt"):       # never a file outside ui/
        assert "not for the web" not in c.get(url).text, url
    assert c.get("/api/nope").status_code == 404                                     # unknown API is a 404, not the app
    assert c.get("/api/overview").status_code == 200


def test_ui_not_built_says_how_to_build(monkeypatch, tmp_path):
    r = _ui_client(monkeypatch, tmp_path / "missing").get("/")
    assert r.status_code == 200 and "npm --prefix frontend run build" in r.text


def test_node_and_edge_ids_with_slashes(tmp_path):
    """Collector ids are Kubernetes object paths (k8s/Pod/ns/name): the detail panels must reach them."""
    import yaml
    snap = {
        "schemaVersion": "trustflow.io/v1alpha1", "name": "slashes", "takenAt": "2026-12-18T00:00:00Z",
        "nodes": [
            {"id": "ANY_POD", "kind": "Pod", "name": "Any pod", "entry": {"profile": "any-pod", "weight": 1.0}},
            {"id": "k8s/Deployment/default/system-monitor", "kind": "Deployment", "name": "system-monitor"},
            {"id": "k8s/Node/*", "kind": "Node", "name": "Any node", "crownJewel": {"value": "high"}},
        ],
        "edges": [
            {"id": "m/1", "from": {"kind": "Pod", "id": "ANY_POD"},
             "to": {"kind": "Deployment", "id": "k8s/Deployment/default/system-monitor"},
             "kind": "NO_NETWORK_POLICY", "source": "test"},
            {"id": "m/2", "from": {"kind": "Deployment", "id": "k8s/Deployment/default/system-monitor"},
             "to": {"kind": "Node", "id": "k8s/Node/*"},
             "kind": "CE_PRIVILEGED", "source": "test"},
        ],
    }
    (tmp_path / "graph.yaml").write_text(yaml.safe_dump(snap), encoding="utf-8")
    (tmp_path / "connections.yaml").write_text("[]\n", encoding="utf-8")
    c = TestClient(create_app(str(tmp_path / "graph.yaml"), str(tmp_path / "connections.yaml")))
    from urllib.parse import quote
    r = c.get("/api/graph/nodes/" + quote("k8s/Deployment/default/system-monitor", safe=""))
    assert r.status_code == 200, r.text
    assert r.json()["name"] == "system-monitor" and len(r.json()["paths"]) == 1
    assert c.get("/api/graph/nodes/" + quote("k8s/Node/*", safe="")).json()["role"] == "jewel"
    assert c.get("/api/graph/edges/" + quote("m/2", safe="")).json()["kind"] == "CE_PRIVILEGED"
    assert c.get("/api/graph/nodes/nope").status_code == 404
