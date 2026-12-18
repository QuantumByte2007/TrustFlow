"""The validation sandbox (ADR 0006): signed policy, scope guard, verdicts, redaction, MCP door and console.

A fake command runner stands in for stratus, kubectl and kubescape, so these tests need no cluster.
"""
import asyncio
import json
from datetime import datetime, timedelta, timezone

import pytest
from pathlib import Path

from trustflow.contracts import SessionMode
from trustflow.contracts.session import SignedPolicy
from trustflow.governance.api import generate_keypair, issue_policy, sign_policy
from trustflow import bootstrap
from trustflow_sandbox import app, policy as policy_file
from trustflow_sandbox.console.repl import run_console
from trustflow_sandbox.events import MemorySink
from trustflow_sandbox.redact import redact
from trustflow_sandbox.runner import CommandResult
from trustflow_sandbox.server import BearerToken, build_server
from trustflow_sandbox.settings import Settings

LAB = Path(__file__).parent.parent / "lab" / "goat"
PRIV = "k8s.privilege-escalation.privileged-pod"
HOST = "k8s.privilege-escalation.hostpath-volume"
JWT = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJzeXN0ZW06c2EifQ.c2lnbmF0dXJlLXBhcnQtaGVyZQ"


class FakeRunner:
    """Answers each command from a table of (argv prefix -> exit code, output); records what ran."""

    def __init__(self, answers=None):
        self.answers = answers or {}
        self.ran: list[list[str]] = []

    async def run(self, argv, *, timeout, on_line=None):
        self.ran.append(argv)
        code, out = next((v for k, v in self.answers.items() if " ".join(argv).startswith(k)), (0, "ok"))
        for line in out.splitlines():
            if on_line:
                on_line(line)
        return CommandResult(argv=argv, exit_code=code, output=out, seconds=0.1)


def _project(tmp_path, *, live=True, techniques=(PRIV, HOST), ttl=timedelta(minutes=30), now=None):
    keys = tmp_path / "keys"
    generate_keypair(keys / "k", keys / "k.pub")
    policy = issue_policy(bootstrap.load_connections(LAB / "connections.yaml"), bootstrap.load_team(LAB / "team.yaml"),
                          connection_id="kind-lab", session_id="s-test-1", campaign_id="c1",
                          mode=SessionMode.manual, operator="technician", live=live,
                          approved_by="lab-owner" if live else None, techniques=list(techniques), ttl=ttl, now=now)
    (tmp_path / "policy.json").write_text(sign_policy(policy, keys / "k").model_dump_json(by_alias=True),
                                          encoding="utf-8")
    return Settings(policy_file=tmp_path / "policy.json", public_key_file=keys / "k.pub",
                    work_dir=tmp_path / "work", image="test")


def _pipeline(tmp_path, runner=None, **kw):
    sink = MemorySink()
    p = app.build(_project(tmp_path, **kw), runner=runner or FakeRunner(), sinks=[sink])
    return p, sink


# ---- policy ------------------------------------------------------------------------------------------------------

def test_signed_policy_loads(tmp_path):
    s = _project(tmp_path)
    assert policy_file.load(s.policy_file, s.public_key_file).session_id == "s-test-1"


def test_tampered_policy_is_refused(tmp_path):
    s = _project(tmp_path, live=False)
    signed = json.loads(s.policy_file.read_text(encoding="utf-8"))
    signed["policy"]["live"] = True                     # widen the scope after signing
    s.policy_file.write_text(json.dumps(signed), encoding="utf-8")
    with pytest.raises(policy_file.PolicyError, match="does not verify"):
        policy_file.load(s.policy_file, s.public_key_file)


def test_policy_from_another_key_is_refused(tmp_path):
    s = _project(tmp_path)
    generate_keypair(tmp_path / "other", tmp_path / "other.pub")
    with pytest.raises(policy_file.PolicyError, match="trusts"):
        policy_file.load(s.policy_file, tmp_path / "other.pub")


# ---- scope guard -------------------------------------------------------------------------------------------------

def test_read_only_session_does_not_list_live_tools(tmp_path):
    p, _ = _pipeline(tmp_path, live=False)
    names = {t.name for t in p.visible()}
    assert "stratus_detonate" not in names and "stratus_warmup" not in names
    assert {"stratus_show", "attack_resolve", "kubectl_get", "session_status"} <= names


def test_technique_outside_the_policy_is_refused_and_recorded(tmp_path):
    runner = FakeRunner()
    p, sink = _pipeline(tmp_path, runner, techniques=[PRIV])
    r = asyncio.run(p.call("stratus_detonate", {"technique": HOST}))
    assert not r.ok and "not allowed in this session" in r.summary
    assert runner.ran == []                                       # nothing reached the cluster
    assert sink.events[-1].type == "tool.denied"


def test_unknown_arguments_are_refused(tmp_path):
    p, _ = _pipeline(tmp_path)
    r = asyncio.run(p.call("stratus_detonate", {"technique": PRIV, "namespace": "kube-system"}))
    assert not r.ok and "invalid arguments" in r.summary


def test_excluded_namespace_is_refused(tmp_path):
    p, _ = _pipeline(tmp_path)
    r = asyncio.run(p.call("kubectl_get", {"kind": "pods", "namespace": "kube-system"}))
    assert not r.ok and "out of this session's scope" in r.summary


def test_stopped_session_only_cleans_up(tmp_path):
    p, _ = _pipeline(tmp_path)
    asyncio.run(p.call("stratus_detonate", {"technique": PRIV}))
    p.state.stop()
    assert "stopped" in asyncio.run(p.call("stratus_detonate", {"technique": PRIV})).summary
    assert asyncio.run(p.call("stratus_cleanup", {"technique": "all"})).ok
    assert p.state.warm == set()


def test_expired_session_only_cleans_up(tmp_path):
    p, _ = _pipeline(tmp_path, now=datetime.now(timezone.utc) - timedelta(hours=1))
    assert "expired" in asyncio.run(p.call("stratus_detonate", {"technique": PRIV})).summary
    assert asyncio.run(p.call("session_status", {})).data["state"] == "expired"


# ---- verdicts, cleanup, redaction --------------------------------------------------------------------------------

@pytest.mark.parametrize("code, output, verdict", [
    (0, "Privileged pod created in namespace stratus-red-team-x", "holds"),
    (1, 'pods "x" is forbidden: violates PodSecurity "restricted:latest": privileged', "blocked"),
    (1, "dial tcp 10.0.0.1:6443: i/o timeout", "error"),
])
def test_detonation_verdict_comes_from_the_pass_condition(tmp_path, code, output, verdict):
    p, sink = _pipeline(tmp_path, FakeRunner({"stratus detonate": (code, output)}))
    r = asyncio.run(p.call("stratus_detonate", {"technique": PRIV}))
    assert r.verdict == verdict
    assert sink.events[-1].type == "tool.finished" and sink.events[-1].verdict == verdict


def test_cleanup_all_reverts_what_was_warmed_and_reports_failures(tmp_path):
    runner = FakeRunner({f"stratus cleanup {HOST}": (1, "terraform destroy failed")})
    p, _ = _pipeline(tmp_path, runner)
    for t in (PRIV, HOST):
        asyncio.run(p.call("stratus_detonate", {"technique": t}))
    r = asyncio.run(p.call("stratus_cleanup", {"technique": "all"}))
    assert not r.ok and r.data == {"cleaned": [PRIV], "failed": [HOST]}
    assert p.state.warm == {HOST}                                 # still listed: needs attention


def test_secrets_never_leave_the_pipeline(tmp_path):
    p, sink = _pipeline(tmp_path, FakeRunner({"stratus detonate": (0, f"token: {JWT}\nAuthorization: Bearer {JWT}")}))
    r = asyncio.run(p.call("stratus_detonate", {"technique": PRIV}))
    assert JWT not in r.output
    assert all(JWT not in e.text for e in sink.events)
    assert (tmp_path / "work" / "events.jsonl").exists()
    assert JWT not in (tmp_path / "work" / "events.jsonl").read_text(encoding="utf-8")


def test_redactor_keeps_digests_and_fingerprints_secrets():
    digest = "sha256:74412409f4c2b9c12ee4091846f8f56c25fd57a8e0d248e764bed7513d4cb231"
    pem = "-----BEGIN PRIVATE KEY-----\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8wggE7AgEAAkEA\n-----END PRIVATE KEY-----"
    out = redact(f"image {digest}\npassword=hunter2hunter2\n{pem}\nca.crt: "
                 "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCk1JSUM2akNDQWRLZ0F3SUJBZ0lCQURBTkJna3Fo")
    assert digest in out
    assert "hunter2" not in out and "BEGIN PRIVATE KEY" not in out and "LS0tLS1CRUdJTi" not in out
    assert out.count("[redacted:") == 3


# ---- ATT&CK resolution -------------------------------------------------------------------------------------------

@pytest.mark.parametrize("attack_id, allowed", [
    ("T1611", [HOST, PRIV]),              # Escape to Host: two techniques implement it
    ("t1610", [PRIV]),
    ("T1010", []),                        # Application Window Discovery: no Kubernetes technique at all
])
def test_attack_id_resolves_to_allowed_techniques(tmp_path, attack_id, allowed):
    p, _ = _pipeline(tmp_path)
    r = asyncio.run(p.call("attack_resolve", {"attack_id": attack_id}))
    assert sorted(r.data["allowed"]) == allowed


def test_parent_attack_id_matches_sub_techniques(tmp_path):
    p, _ = _pipeline(tmp_path, techniques=["k8s.persistence.create-admin-clusterrole"])
    r = asyncio.run(p.call("attack_resolve", {"attack_id": "T1098"}))
    assert r.data["allowed"] == ["k8s.persistence.create-admin-clusterrole"]
    assert "k8s.persistence.create-token" in r.data["notAllowed"]


# ---- the two doors: MCP and the console --------------------------------------------------------------------------

def test_mcp_lists_only_allowed_tools_and_calls_through_the_pipeline(tmp_path):
    from mcp import Client
    p, sink = _pipeline(tmp_path, live=False)

    async def go():
        async with Client(build_server(p)) as c:
            tools = {t.name for t in (await c.list_tools()).tools}
            result = await c.call_tool("attack_resolve", {"attack_id": "T1611"})
            refused = await c.call_tool("stratus_detonate", {"technique": PRIV})
            return tools, result, refused

    tools, result, refused = asyncio.run(go())
    assert "stratus_detonate" not in tools
    assert sorted(result.structured_content["data"]["allowed"]) == [HOST, PRIV]
    assert refused.is_error and "not available" in refused.structured_content["summary"]


def test_http_mcp_needs_the_session_token():
    from starlette.testclient import TestClient

    async def inner(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    client = TestClient(BearerToken(inner, "t" * 40))
    assert client.post("/mcp").status_code == 401
    assert client.post("/mcp", headers={"Authorization": "Bearer wrong"}).status_code == 401
    assert client.post("/mcp", headers={"Authorization": "Bearer " + "t" * 40}).status_code == 200


def _console(tmp_path, lines, runner=None, **kw):
    p, _ = _pipeline(tmp_path, runner, **kw)
    feed, out = iter(lines), []

    def read(prompt=""):
        try:
            return next(feed)
        except StopIteration:
            raise EOFError

    asyncio.run(run_console(p, read=read, out=out.append))
    return "\n".join(out), p, runner


def test_console_launch_by_attack_id_asks_which_technique_then_detonates(tmp_path):
    runner = FakeRunner({"stratus detonate": (0, "Privileged pod created")})
    text, p, _ = _console(tmp_path, ["launch T1611 --live", "2", "status"], runner)
    assert "matches 2 techniques" in text
    assert f"{PRIV}: HOLDS" in text
    assert "| Privileged pod created" in text                     # live output while it runs
    assert ["stratus", "cleanup", PRIV] in runner.ran             # EOF = exit, which cleans up


def test_console_without_live_only_explains(tmp_path):
    runner = FakeRunner()
    text, _, _ = _console(tmp_path, [f"launch {PRIV}"], runner)
    assert "dry run" in text
    assert not any(a[:2] == ["stratus", "detonate"] for a in runner.ran)


def test_console_refuses_an_attack_id_with_no_technique(tmp_path):
    text, _, _ = _console(tmp_path, ["launch T1010 --live"], FakeRunner())
    assert "T1010 has no Kubernetes technique" in text and "allowed in this session" in text


def test_console_has_no_shell(tmp_path):
    text, _, runner = _console(tmp_path, ["bash", "!sh", "kubectl delete ns default"], FakeRunner())
    assert text.count("is not a console command") == 3 and runner.ran == []


# ---- issuing the policy (governance) -----------------------------------------------------------------------------

def _issue(**kw):
    from trustflow.governance.api import issue_policy
    args = dict(connection_id="kind-lab", session_id="s-issue-1", campaign_id="c1", mode=SessionMode.manual,
                operator="technician", live=True, approved_by="lab-owner", techniques=[PRIV])
    args.update(kw)
    return issue_policy(bootstrap.load_connections(LAB / "connections.yaml"), bootstrap.load_team(LAB / "team.yaml"),
                        **args)


@pytest.mark.parametrize("change, reason", [
    ({"approved_by": None}, "needs --approved-by"),
    ({"approved_by": "technician"}, "cannot approve their own run"),
    ({"approved_by": "validator-agent"}, "not human"),
    ({"techniques": ["k8s.persistence.create-client-certificate"]}, "not in the allowlist"),
    ({"operator": "stranger"}, "not in team.yaml"),
    ({"ttl": timedelta(hours=12)}, "a session lasts between"),
])
def test_policy_is_refused_when_a_rule_fails(change, reason):
    from trustflow.governance.api import PolicyRefused
    with pytest.raises(PolicyRefused) as exc:
        _issue(**change)
    assert any(reason in r for r in exc.value.reasons)


def test_policy_never_outlives_the_connection():
    conn_expiry = bootstrap.load_connections(LAB / "connections.yaml")["kind-lab"].expires_at
    p = _issue(ttl=timedelta(hours=8), now=conn_expiry - timedelta(minutes=10))
    assert p.expires_at == conn_expiry


def test_read_only_session_needs_no_approver():
    p = _issue(live=False, approved_by=None, techniques=[])
    assert not p.live and p.techniques == []
