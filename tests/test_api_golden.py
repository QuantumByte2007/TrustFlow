"""Golden tests: the JSON of every API endpoint on the SafeOps fixture, as the dashboard receives it.

They protect the refactor (docs/design/90-current-code-audit.md, step 0): moving code between modules must not
change what app.js gets. When a change of the API is intended, regenerate and review the diff:

    UPDATE_GOLDEN=1 pytest tests/test_api_golden.py
"""
import json
import os
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from trustflow.web.app import create_app

ROOT = Path(__file__).parent.parent
FIX = ROOT / "fixtures" / "safeops"
GOLDEN = Path(__file__).parent / "golden" / "api"

CASES = {
    "overview": ("GET", "/api/overview", None),
    "sla": ("GET", "/api/sla", None),
    "sla-30d": ("GET", "/api/sla?daysAhead=30", None),
    "history": ("GET", "/api/history", None),
    "charts": ("GET", "/api/charts", None),
    "paths": ("GET", "/api/paths", None),
    "graph": ("GET", "/api/graph", None),
    "fixes": ("GET", "/api/fixes", None),
    "connections": ("GET", "/api/connections", None),
    "export-opengraph": ("GET", "/api/export/opengraph", None),
    "validation": ("GET", "/api/validation", None),
    "actors": ("GET", "/api/actors", None),
    "playbook": ("GET", "/api/playbook", None),
    "validation-plan-G-live": ("GET", "/api/validation/plan?operator=faik&connection=sandbox-eks&path=G&live=true", None),
    "findings": ("GET", "/api/findings", None),
    "project": ("GET", "/api/project", None),
    "node-ARGO": ("GET", "/api/graph/nodes/ARGO", None),
    "node-BOOKINGS": ("GET", "/api/graph/nodes/BOOKINGS", None),
    "edge-e27": ("GET", "/api/graph/edges/e27", None),
    "edge-e01": ("GET", "/api/graph/edges/e01", None),
    "scope-check-denied": ("POST", "/api/scope/check", {
        "connectionId": "sandbox-eks", "operation": "validate", "namespace": "kube-system",
        "technique": "k8s.privilege-escalation.privileged-pod"}),
}


@pytest.fixture(scope="module")
def client():
    return TestClient(create_app(str(FIX / "graph.yaml"), str(FIX / "connections.yaml")))


def _normalise(value):
    """Round floats (platform noise) and replace this checkout's absolute path."""
    if isinstance(value, float):
        return round(value, 6)
    if isinstance(value, str):
        return value.replace(str(FIX), "<fixtures/safeops>")
    if isinstance(value, list):
        return [_normalise(v) for v in value]
    if isinstance(value, dict):
        return {k: _normalise(v) for k, v in value.items()}
    return value


@pytest.mark.parametrize("name", sorted(CASES))
def test_endpoint_matches_golden(client, name):
    method, url, body = CASES[name]
    resp = client.request(method, url, json=body)
    assert resp.status_code == 200, resp.text
    got = _normalise(resp.json())
    path = GOLDEN / f"{name}.json"
    if os.environ.get("UPDATE_GOLDEN") == "1" or not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(got, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    assert got == json.loads(path.read_text(encoding="utf-8")), f"{url} changed: see {path}"
