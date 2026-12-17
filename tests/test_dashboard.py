from pathlib import Path

from fastapi.testclient import TestClient

from trustflow.api.app import create_app

ROOT = Path(__file__).parent.parent / "fixtures" / "safeops"
c = TestClient(create_app(str(ROOT / "graph.yaml"), str(ROOT / "connections.yaml")))


def test_sla_today_all_on_track_and_ages_come_from_first_seen():
    s = c.get("/api/sla").json()
    assert s["counts"] == {"ON_TRACK": 10, "DUE_SOON": 0, "VIOLATED": 0}
    g = [p for p in s["points"] if "LOKI" in p["path"]][0]
    # path G's newest edge was first seen at 21:32, the snapshot was taken at 00:50: 3.3 hours
    assert abs(g["ageDays"] - 3.3 / 24) < 1e-3 and g["tier"] == "Attend" and g["owner"] == "platform-queue"


def test_sla_projection():
    counts = {d: c.get(f"/api/sla?daysAhead={d}").json()["counts"]["VIOLATED"] for d in (7, 30, 90)}
    assert counts == {7: 1, 30: 8, 90: 10}  # Act after 7 days, Attend after 30, Track after 90
    assert c.get("/api/sla?daysAhead=400").status_code == 422


def test_history_and_previous_snapshot():
    h = c.get("/api/history").json()
    assert [x["paths"] for x in h] == [9, 10]
    o = c.get("/api/overview").json()
    assert o["previous"]["newPaths"] == 1 and o["previous"]["removedPaths"] == 0
    assert o["exposureCeiling"] == 34.5  # sum of value x weight over the 9 reachable pairs


def test_charts():
    ch = c.get("/api/charts").json()
    assert sum(sum(t.values()) for t in ch["owners"].values()) == 10
    assert list(ch["owners"])[0] == "billing"  # owners with Act paths first
    into_jewels = sum(f["flow"] for f in ch["flows"] if f["to"] in {"KC_TIKO", "TENANT_DATA", "SES", "ORG_ADMIN", "BOOKINGS"})
    assert into_jewels == 10
    assert {"from": "GIT", "to": "ARGO", "flow": 4, "tier": None} in ch["flows"]
