"""Campaigns, approvals, sessions and the web terminal (ADR 0006, migration steps 6 and 7).

Real repositories, keys and rules in a temp folder; a fake provisioner stands in for Docker and the sandbox.
"""
import json
import queue
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from trustflow import bootstrap
from trustflow.contracts import SessionMode
from trustflow.governance.adapters.accounts import LocalAccounts
from trustflow.governance.adapters.json_campaigns import JsonCampaignRepository
from trustflow.governance.adapters.signing import Ed25519FileSigner, generate_keypair
from trustflow.governance.api import Governance, PolicyRefused
from trustflow.validation.adapters.json_sessions import JsonSessionRepository
from trustflow.validation.api import CleanupReport, NotAllowed, Sandbox, SessionService
from trustflow.web.app import create_app
from trustflow.web.terminal import EventRenderer

LAB = Path(__file__).parent.parent / "lab" / "goat"
FIX = Path(__file__).parent.parent / "fixtures" / "safeops"
PRIV = "k8s.privilege-escalation.privileged-pod"
PASSWORD = "correct horse battery"


class FakeStream:
    def __init__(self, echo: bool):
        self.q: queue.Queue = queue.Queue()
        self.echo, self.written, self.closed = echo, [], False

    def read(self) -> str:
        return self.q.get(timeout=10)

    def write(self, text: str) -> None:
        self.written.append(text)
        if self.echo:
            self.q.put(f"ran: {text}")

    def close(self) -> None:
        self.closed = True
        self.q.put("")


class FakeProvisioner:
    def __init__(self, cleanup_ok=True):
        self.cleanup_ok, self.calls, self.consoles, self.policies = cleanup_ok, [], [], []

    def create(self, session_id, policy, kubeconfig, *, agentic, mcp_token):
        self.calls.append(("create", session_id, agentic))
        self.policies.append(policy)
        return Sandbox(container=f"c-{session_id}", mcp_url="http://127.0.0.1:9/mcp" if agentic else None)

    def stop(self, container):
        self.calls.append(("stop", container))

    def cleanup(self, container):
        self.calls.append(("cleanup", container))
        return CleanupReport(ok=self.cleanup_ok, cleaned=[PRIV] if self.cleanup_ok else [],
                             failed=[] if self.cleanup_ok else [PRIV])

    def collect_events(self, container):
        return '{"seq": 0, "type": "tool.finished", "verdict": "holds"}\n'

    def remove(self, container):
        self.calls.append(("remove", container))

    def open_console(self, container):
        s = FakeStream(echo=True)
        s.q.put("TrustFlow sandbox console\ntrustflow> ")
        self.consoles.append(s)
        return s

    def follow_events(self, container):
        s = FakeStream(echo=False)
        s.q.put(json.dumps({"type": "tool.started", "tool": "stratus_detonate", "args": {"technique": PRIV},
                            "live": True}) + "\n")
        s.q.put(json.dumps({"type": "tool.finished", "tool": "stratus_detonate", "text": f"{PRIV}: holds",
                            "verdict": "holds"}) + "\n")
        s.q.put("")
        return s


class FakeCredentials:
    def kubeconfig(self, connection_id, ttl_seconds):
        return f"kubeconfig for {connection_id} ({ttl_seconds}s)"


@pytest.fixture
def world(tmp_path):
    generate_keypair(tmp_path / "k", tmp_path / "k.pub")
    signer = Ed25519FileSigner(tmp_path / "k")
    conns, team = bootstrap.load_connections(LAB / "connections.yaml"), bootstrap.load_team(LAB / "team.yaml")
    gov = Governance(conns, team, JsonCampaignRepository(tmp_path / "campaigns"), signer)
    prov = FakeProvisioner()
    sessions = SessionService(team, gov, FakeCredentials(), prov, JsonSessionRepository(tmp_path / "sessions"))
    return {"gov": gov, "prov": prov, "sessions": sessions, "tmp": tmp_path, "team": team, "conns": conns}


def _approved(gov, mode=SessionMode.manual, live=True):
    c = gov.request_campaign(title="Escape to host from any pod", connection_id="kind-lab", mode=mode, live=live,
                             techniques=[PRIV], paths=["node-escape"], requester="technician")
    return gov.approve(c.id, "lab-owner")


# ---- governance: campaigns and approvals -------------------------------------------------------------------------

def test_campaign_needs_a_validator_and_allowlisted_techniques(world):
    gov = world["gov"]
    with pytest.raises(PolicyRefused, match="validator role"):
        gov.request_campaign(title="x" * 5, connection_id="kind-lab", mode=SessionMode.manual, live=True,
                             techniques=[PRIV], paths=[], requester="lab-owner")
    with pytest.raises(PolicyRefused, match="not in the allowlist"):
        gov.request_campaign(title="x" * 5, connection_id="kind-lab", mode=SessionMode.manual, live=True,
                             techniques=["k8s.persistence.create-client-certificate"], paths=[],
                             requester="technician")


@pytest.mark.parametrize("approver, reason", [
    ("technician", "cannot approve their own run"),
    ("validator-agent", "not human"),
])
def test_approval_follows_four_eyes(world, approver, reason):
    gov = world["gov"]
    c = gov.request_campaign(title="Escape", connection_id="kind-lab", mode=SessionMode.manual, live=True,
                             techniques=[PRIV], paths=[], requester="technician")
    with pytest.raises(PolicyRefused) as exc:
        gov.approve(c.id, approver)
    assert any(reason in r for r in exc.value.reasons)


def test_editing_an_approved_campaign_voids_the_approval(world):
    gov = world["gov"]
    c = _approved(gov)
    assert gov.approval_problems(c.id) == []
    path = world["tmp"] / "campaigns" / f"{c.id}.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data["techniques"].append("k8s.credential-access.dump-secrets")      # widen it after approval
    path.write_text(json.dumps(data), encoding="utf-8")
    assert "the campaign changed after it was approved" in gov.approval_problems(c.id)
    with pytest.raises(PolicyRefused):
        gov.session_policy(c.id, session_id="s-x-000001", operator="technician")


def test_session_policy_is_signed_and_bounded_by_the_campaign(world):
    gov = world["gov"]
    c = _approved(gov)
    signed = gov.session_policy(c.id, session_id="s-x-000001", operator="technician")
    assert signed.policy.approved_by == "lab-owner" and signed.policy.techniques == [PRIV]
    assert signed.policy.expires_at <= c.expires_at
    from trustflow_sandbox.policy import verify            # the sandbox accepts what core signed
    assert verify(signed, (world["tmp"] / "k.pub").read_bytes()).session_id == "s-x-000001"


def test_rejected_campaign_cannot_start(world):
    gov = world["gov"]
    c = gov.request_campaign(title="Escape", connection_id="kind-lab", mode=SessionMode.manual, live=True,
                             techniques=[PRIV], paths=[], requester="technician")
    gov.reject(c.id, "lab-owner", "not this week")
    with pytest.raises(PolicyRefused, match="not approved"):
        world["sessions"].start(c.id, "technician")


# ---- sessions ----------------------------------------------------------------------------------------------------

def test_manual_session_lifecycle(world):
    c = _approved(world["gov"])
    s = world["sessions"].start(c.id, "technician")
    assert s.state == "ready" and s.operator == "technician" and s.container == f"c-{s.id}"
    with pytest.raises(PolicyRefused, match="already has a session"):
        world["sessions"].start(c.id, "technician")
    s = world["sessions"].stop(s.id, "technician")
    assert s.state == "closed"
    assert [x[0] for x in world["prov"].calls] == ["create", "stop", "cleanup", "remove"]
    assert [h.to for h in s.history] == ["provisioning", "ready", "stopping", "cleaning_up", "closed"]
    assert (world["tmp"] / "sessions" / s.id / "events.jsonl").read_text(encoding="utf-8")


def test_failed_cleanup_needs_attention(world):
    world["prov"].cleanup_ok = False
    s = world["sessions"].start(_approved(world["gov"]).id, "technician")
    s = world["sessions"].stop(s.id, "lab-owner")
    assert s.state == "needs_attention" and s.leftovers == [PRIV]


def test_agentic_session_runs_as_the_agent_and_keeps_its_token_out_of_the_record(world):
    s = world["sessions"].start(_approved(world["gov"], SessionMode.agentic).id, "technician")
    assert s.operator == "validator-agent" and s.started_by == "technician" and s.mcp_url
    record = (world["tmp"] / "sessions" / s.id / "session.json").read_text(encoding="utf-8")
    token = (world["tmp"] / "sessions" / s.id / "mcp-token").read_text(encoding="utf-8")
    assert len(token) > 30 and token not in record
    assert world["prov"].policies[-1].policy.operator == "validator-agent"


def test_only_involved_people_stop_a_session(world):
    s = world["sessions"].start(_approved(world["gov"]).id, "technician")
    world["team"].members.append(world["team"].members[1].model_copy(update={"id": "other", "roles": ["analyst"]}))
    with pytest.raises(NotAllowed):
        world["sessions"].stop(s.id, "other")


def test_expired_sessions_are_stopped(world):
    sessions = world["sessions"]
    s = sessions.start(_approved(world["gov"]).id, "technician")
    sessions.now = lambda: datetime.now(timezone.utc) + timedelta(days=2)
    assert [x.id for x in sessions.expire()] == [s.id]
    assert sessions.session(s.id).state == "closed"


def test_event_renderer_marks_verdicts():
    r = EventRenderer()
    out = r('{"type":"tool.started","tool":"stratus_detonate","args":{"technique":"t"},"live":true}\n{"type":"tool.fin')
    assert "$ stratus_detonate technique=t" in out and "changes the cluster" in out
    out = r('ished","text":"t: blocked","verdict":"blocked"}\n')
    assert "t: blocked" in out and "\x1b[32m" in out


# ---- web: login, campaigns, sessions, terminal -------------------------------------------------------------------

@pytest.fixture
def web(world):
    accounts = LocalAccounts(world["tmp"] / "users.yaml")
    for member in ("technician", "lab-owner"):
        accounts.set_password(member, PASSWORD)
    svc = bootstrap.ValidationServices(team=world["team"], connections=world["conns"], governance=world["gov"],
                                       sessions=world["sessions"], accounts=accounts, cookie_secret=b"s" * 32)
    app = create_app(str(FIX / "graph.yaml"), str(FIX / "connections.yaml"), validation_services=svc)
    return app


H = {"X-TrustFlow": "1"}


def _client(app, member):
    c = TestClient(app)
    assert c.post("/api/login", json={"member": member, "password": PASSWORD}).status_code == 200
    return c


def test_login(web):
    c = TestClient(web)
    assert c.get("/api/me").status_code == 401
    assert c.post("/api/login", json={"member": "technician", "password": "wrong password!"}).status_code == 401
    assert c.post("/api/login", json={"member": "validator-agent", "password": PASSWORD}).status_code == 401
    c = _client(web, "technician")
    assert c.get("/api/me").json()["roles"] == ["validator", "analyst"]
    forged = TestClient(web)
    forged.cookies.set("tf_session", c.cookies.get("tf_session")[:-2] + "xx")     # tampered signature
    assert forged.get("/api/me").status_code == 401


def test_state_changes_need_the_csrf_header(web):
    c = _client(web, "technician")
    body = {"title": "Escape", "connectionId": "kind-lab", "mode": "manual", "live": True, "techniques": [PRIV]}
    assert c.post("/api/campaigns", json=body).status_code == 403
    assert c.post("/api/campaigns", json=body, headers=H).status_code == 200


def test_request_approve_start_type_stop(web, world):
    tech, owner = _client(web, "technician"), _client(web, "lab-owner")
    c = tech.post("/api/campaigns", headers=H, json={"title": "Escape to host", "connectionId": "kind-lab",
                                                       "mode": "manual", "live": True, "techniques": [PRIV]}).json()
    assert tech.post(f"/api/campaigns/{c['id']}/approve", headers=H).status_code == 422      # own campaign
    assert owner.post(f"/api/campaigns/{c['id']}/approve", headers=H).json()["status"] == "approved"
    s = tech.post("/api/sessions", headers=H, json={"campaignId": c["id"]}).json()
    assert s["state"] == "ready"

    origin = {"origin": "http://testserver"}
    with owner.websocket_connect(f"/ws/sessions/{s['id']}/terminal", headers=origin) as ws:   # the approver watches
        hello = ws.receive_json()
        assert hello["canType"] is False
        assert "operator" in ws.receive_json()["data"]                  # only the operator opens the console
    with tech.websocket_connect(f"/ws/sessions/{s['id']}/terminal", headers=origin) as ws:
        assert ws.receive_json()["canType"] is True
        assert "TrustFlow sandbox console" in ws.receive_json()["data"]
        ws.send_json({"type": "input", "data": "status\n"})
        assert ws.receive_json()["data"] == "ran: status\n"
    with pytest.raises(Exception):                                     # no cookie, or another site's page
        with TestClient(web).websocket_connect(f"/ws/sessions/{s['id']}/terminal", headers=origin) as ws:
            ws.receive_json()
    with pytest.raises(Exception):
        with tech.websocket_connect(f"/ws/sessions/{s['id']}/terminal", headers={"origin": "http://evil"}) as ws:
            ws.receive_json()

    assert tech.post(f"/api/sessions/{s['id']}/stop", headers=H).json()["state"] == "closed"
    assert world["prov"].consoles[0].closed


def test_agentic_terminal_is_read_only_and_renders_events(web, world):
    tech, owner = _client(web, "technician"), _client(web, "lab-owner")
    c = tech.post("/api/campaigns", headers=H, json={"title": "Agent escape", "connectionId": "kind-lab",
                                                       "mode": "agentic", "live": True, "techniques": [PRIV]}).json()
    owner.post(f"/api/campaigns/{c['id']}/approve", headers=H)
    s = tech.post("/api/sessions", headers=H, json={"campaignId": c["id"]}).json()
    with tech.websocket_connect(f"/ws/sessions/{s['id']}/terminal", headers={"origin": "http://testserver"}) as ws:
        assert ws.receive_json()["canType"] is False
        text = ""
        while (msg := ws.receive_json())["type"] == "output":
            text += msg["data"]
    assert "$ stratus_detonate technique=" in text and "holds" in text


def test_validation_endpoints_are_off_unless_configured():
    c = TestClient(create_app(str(FIX / "graph.yaml"), str(FIX / "connections.yaml")))
    assert c.get("/api/me").status_code == 404
    assert c.get("/api/overview").status_code == 200
