"""The agent runtime (docs/design/modules/agents.md): the validator loop, its budget, Stop and cleanup.

A scripted LLM stands in for Ollama. The tools are the real sandbox MCP server, connected in-process, with a fake
command runner in place of stratus: so these tests check the agent against the real policy, guard and verdicts.
"""
import asyncio
from contextlib import asynccontextmanager
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from trustflow import bootstrap
from trustflow.contracts import SessionMode
from trustflow.contracts.agent import AgentBudget, AgentRun, AgentStatus
from trustflow.governance.api import generate_keypair, issue_policy, sign_policy
from trustflow_agents.llm import LLMError, Reply, ToolCall, calls_in_text
from trustflow_agents.runtime import AgentRuntime
from trustflow_agents.service import create_app
from trustflow_agents.toolbox import McpToolbox
from trustflow_agents.validator import Budget, CancelToken, ValidatorAgent
from trustflow_sandbox import app as sandbox_app
from trustflow_sandbox.events import MemorySink
from trustflow_sandbox.server import build_server
from trustflow_sandbox.settings import Settings

from test_sandbox import FakeRunner
from test_sessions import _approved, world  # noqa: F401 (fixture)

LAB = Path(__file__).parent.parent / "lab" / "goat"
PRIV = "k8s.privilege-escalation.privileged-pod"
HOST = "k8s.privilege-escalation.hostpath-volume"
BLOCKED = 'pods "x" is forbidden: violates PodSecurity "baseline:latest": hostPath volumes'


class ScriptedLLM:
    """Answers from a list of replies, in order; records what it was shown."""

    name = "scripted"

    def __init__(self, replies):
        self.replies, self.seen = list(replies), []

    async def chat(self, messages, tools):
        self.seen.append(([dict(m) for m in messages], [t["function"]["name"] for t in tools]))
        if not self.replies:
            return Reply("DONE")
        r = self.replies.pop(0)
        if isinstance(r, Exception):
            raise r
        return r


def call(name, **arguments):
    return Reply(f"Next: {name}.", [ToolCall(name, arguments)])


def _settings(tmp_path, *, live=True, mode=SessionMode.agentic):
    keys = tmp_path / "keys"
    generate_keypair(keys / "k", keys / "k.pub")
    policy = issue_policy(bootstrap.load_connections(LAB / "connections.yaml"), bootstrap.load_team(LAB / "team.yaml"),
                          connection_id="kind-lab", session_id="s-agent-1", campaign_id="c1", mode=mode,
                          operator="validator-agent", live=live, approved_by="lab-owner" if live else None,
                          techniques=[PRIV, HOST], ttl=timedelta(minutes=30))
    (tmp_path / "policy.json").write_text(sign_policy(policy, keys / "k").model_dump_json(by_alias=True),
                                          encoding="utf-8")
    return Settings(policy_file=tmp_path / "policy.json", public_key_file=keys / "k.pub",
                    work_dir=tmp_path / "work", image="test")


def _run(live=True, techniques=(PRIV, HOST), budget=AgentBudget()):
    return AgentRun(session_id="s-agent-1", campaign_id="c1", title="Escape to host", live=live,
                    techniques=list(techniques), paths=["B.1"], mcp_url="http://unused", mcp_token="t" * 40,
                    budget=budget)


def _sandbox(tmp_path, runner=None, **kw):
    sink = MemorySink()
    pipeline = sandbox_app.build(_settings(tmp_path, **kw), runner=runner or FakeRunner(), sinks=[sink])
    return pipeline, sink


def _drive(pipeline, llm, run, *, max_steps=24, cancel=None, on_step=None):
    from mcp import Client

    async def go():
        async with Client(build_server(pipeline)) as client:
            agent = ValidatorAgent(llm, McpToolbox(client), on_step=on_step)
            return await agent.run(run, Budget(max_steps, 600), cancel or CancelToken())

    return asyncio.run(go())


def _runner():
    return FakeRunner({f"stratus detonate {PRIV}": (0, "Privileged pod created"),
                       f"stratus detonate {HOST}": (1, BLOCKED)})


def test_agent_tests_each_technique_and_takes_the_verdict_from_the_tool(tmp_path):
    runner = _runner()
    pipeline, sink = _sandbox(tmp_path, runner)
    llm = ScriptedLLM([call("stratus_detonate", technique=PRIV), call("stratus_detonate", technique=HOST)])
    result = _drive(pipeline, llm, _run())
    assert result.state == "finished" and result.verdicts == {PRIV: "holds", HOST: "blocked"}
    assert len(llm.seen) == 2                                    # it stopped once every technique had a verdict
    assert any(a[:2] == ["stratus", "cleanup"] for a in runner.ran)   # the runtime cleans up, not the model
    notes = [e.text for e in sink.events if e.type == "agent.note"]
    assert notes[0].startswith("validator agent started") and "Next: stratus_detonate." in notes
    assert "holds" in notes[-1] and "Stop the session" in notes[-1]


def test_a_call_without_a_reason_still_tells_the_technician_what_comes_next(tmp_path):
    pipeline, sink = _sandbox(tmp_path, _runner())
    llm = ScriptedLLM([Reply("", [ToolCall("stratus_detonate", {"technique": PRIV})]),
                       Reply("", [ToolCall("stratus_detonate", {"technique": HOST})])])
    _drive(pipeline, llm, _run())
    notes = [e.text for e in sink.events if e.type == "agent.note"]
    assert f"testing {PRIV} (2 technique(s) without a verdict)" in notes
    assert f"testing {HOST} (1 technique(s) without a verdict)" in notes


def test_agent_is_never_offered_the_note_tool_or_long_scans(tmp_path):
    pipeline, _ = _sandbox(tmp_path, _runner())
    llm = ScriptedLLM([Reply("DONE")])
    _drive(pipeline, llm, _run(live=False), max_steps=1)
    offered = llm.seen[0][1]
    assert "agent_note" not in offered and "kubescape_scan" not in offered and "stratus_detonate" in offered


def test_invented_tools_and_techniques_are_refused_and_the_budget_ends_the_run(tmp_path):
    runner = _runner()
    pipeline, sink = _sandbox(tmp_path, runner)
    llm = ScriptedLLM([call("shell", cmd="id"),
                       call("stratus_detonate", technique="k8s.persistence.create-admin-clusterrole"),
                       call("kubectl_get", kind="pods", namespace="kube-system")])
    result = _drive(pipeline, llm, _run(), max_steps=3)
    assert result.verdicts == {} and "step budget spent" in result.detail
    assert not any(a[:2] == ["stratus", "detonate"] for a in runner.ran)   # nothing reached the cluster
    assert "There is no tool 'shell'" in llm.seen[1][0][-1]["content"]
    assert [e.type for e in sink.events].count("tool.denied") >= 2


def test_the_same_call_three_times_is_not_repeated(tmp_path):
    runner = _runner()
    pipeline, _ = _sandbox(tmp_path, runner)
    show = call("stratus_show", technique=PRIV)
    llm = ScriptedLLM([show, show, show, Reply("DONE")])
    _drive(pipeline, llm, _run(live=False))
    assert sum(1 for a in runner.ran if a[:2] == ["stratus", "show"]) == 2


def test_stop_ends_the_run_without_more_calls_and_leaves_cleanup_to_the_core(tmp_path):
    runner = _runner()
    pipeline, _ = _sandbox(tmp_path, runner)
    cancel = CancelToken()
    llm = ScriptedLLM([call("stratus_detonate", technique=PRIV), call("stratus_detonate", technique=HOST)])
    result = _drive(pipeline, llm, _run(), cancel=cancel, on_step=lambda steps, v: cancel.cancel())
    assert result.state == "cancelled" and result.verdicts == {PRIV: "holds"}
    assert not any(a[:2] == ["stratus", "cleanup"] for a in runner.ran)
    assert len(llm.seen) == 1


def test_a_model_that_does_not_answer_fails_the_run_and_still_cleans_up(tmp_path):
    runner = _runner()
    pipeline, _ = _sandbox(tmp_path, runner)
    llm = ScriptedLLM([call("stratus_detonate", technique=PRIV), LLMError("ollama not reachable")])
    result = _drive(pipeline, llm, _run())
    assert result.state == "failed" and result.verdicts == {PRIV: "holds"}
    assert any(a[:2] == ["stratus", "cleanup"] for a in runner.ran)


def test_a_reply_without_a_call_is_nudged_with_the_progress(tmp_path):
    pipeline, _ = _sandbox(tmp_path, _runner())
    llm = ScriptedLLM([Reply("I think privileged pods are dangerous."), call("stratus_detonate", technique=PRIV),
                       call("stratus_detonate", technique=HOST)])
    result = _drive(pipeline, llm, _run())
    assert result.verdicts == {PRIV: "holds", HOST: "blocked"}
    assert "Still to test" in llm.seen[1][0][-1]["content"]


def test_only_a_reply_that_starts_with_done_ends_the_run(tmp_path):
    from trustflow_agents.validator import finished
    assert finished("DONE. privileged-pod holds") and finished("**DONE** all tested")
    assert not finished("I will test it; once done I report.") and not finished("Done is not shouted")
    pipeline, _ = _sandbox(tmp_path, _runner())
    llm = ScriptedLLM([Reply("I will run each technique, then I am done."), call("stratus_detonate", technique=PRIV),
                       call("stratus_detonate", technique=HOST)])
    assert _drive(pipeline, llm, _run()).verdicts == {PRIV: "holds", HOST: "blocked"}


def test_when_the_model_stops_calling_tools_the_runtime_takes_the_next_step(tmp_path):
    # seen on the lab: after a technique errored, qwen2.5:7b answered in prose for 22 turns and spent the budget
    runner = FakeRunner({f"stratus detonate {PRIV}": (1, "unable to initialize Terraform"),
                         f"stratus detonate {HOST}": (1, BLOCKED)})
    pipeline, sink = _sandbox(tmp_path, runner)
    talk = Reply("The previous technique failed. Should I try again?")
    llm = ScriptedLLM([call("stratus_detonate", technique=PRIV)] + [talk] * 30)
    result = _drive(pipeline, llm, _run(), max_steps=8)
    assert result.verdicts == {PRIV: "error", HOST: "blocked"} and result.detail == "every technique has a verdict"
    notes = [e.text for e in sink.events if e.type == "agent.note"]
    assert any(n.startswith("(no tool call) The previous technique failed") for n in notes)
    assert f"the model chose no step 2 times in a row: the runtime tests {HOST} next" in notes
    assert len(llm.seen) == 3                                   # 1 call + 2 idle turns, then the runtime


def test_calls_written_as_text_are_accepted_only_for_offered_tools():
    known = {"stratus_detonate"}
    assert calls_in_text('{"name": "stratus_detonate", "arguments": {"technique": "x"}}', known)[0].arguments == {
        "technique": "x"}
    assert calls_in_text('{"name": "shell", "arguments": {}}', known) == []
    assert calls_in_text("no json here", known) == []


def test_the_note_tool_exists_only_in_agentic_sessions(tmp_path):
    manual, _ = _sandbox(tmp_path / "m", mode=SessionMode.manual)
    agentic, _ = _sandbox(tmp_path / "a")
    assert "agent_note" not in {t.name for t in manual.visible()}
    assert "agent_note" in {t.name for t in agentic.visible()}


def test_notes_are_redacted(tmp_path):
    from test_sandbox import JWT
    pipeline, sink = _sandbox(tmp_path)
    asyncio.run(pipeline.call("agent_note", {"text": f"found token {JWT}"}))
    assert JWT not in sink.events[-1].text and sink.events[-1].type == "agent.note"


# ---- runtime and its HTTP interface ------------------------------------------------------------------------------

def test_runtime_runs_in_the_background_and_reports_progress(tmp_path):
    pipeline, _ = _sandbox(tmp_path, _runner())

    @asynccontextmanager
    async def connect(url, token):
        from mcp import Client
        async with Client(build_server(pipeline)) as client:
            yield McpToolbox(client)

    rt = AgentRuntime(ScriptedLLM([call("stratus_detonate", technique=PRIV), call("stratus_detonate", technique=HOST)]),
                      connect)
    assert rt.start(_run()).state == "running"
    rt.join("s-agent-1", 30)
    s = rt.status("s-agent-1")
    assert s.state == "finished" and s.verdicts == {PRIV: "holds", HOST: "blocked"} and s.steps == 2


def test_runtime_reports_a_failed_connection():
    @asynccontextmanager
    async def connect(url, token):
        raise ConnectionError("sandbox gone")
        yield

    rt = AgentRuntime(ScriptedLLM([]), connect)
    rt.start(_run())
    rt.join("s-agent-1", 10)
    assert rt.status("s-agent-1").state == "failed" and "sandbox gone" in rt.status("s-agent-1").detail


class StubRuntime:
    llm = ScriptedLLM([])

    def __init__(self):
        self.started, self.cancelled = [], []

    def start(self, run):
        self.started.append(run)
        return AgentStatus(session_id=run.session_id, state="running")

    def cancel(self, sid):
        self.cancelled.append(sid)
        return AgentStatus(session_id=sid, state="cancelled") if sid == "s-agent-1" else None

    def status(self, sid):
        return None


def test_runtime_http_needs_its_token():
    stub = StubRuntime()
    client = TestClient(create_app(stub, "r" * 40))
    body = _run().model_dump(mode="json", by_alias=True)
    assert client.post("/agents/run", json=body).status_code == 401
    assert client.post("/agents/run", json=body, headers={"Authorization": "Bearer wrong"}).status_code == 401
    ok = {"Authorization": "Bearer " + "r" * 40}
    assert client.post("/agents/run", json=body, headers=ok).json()["state"] == "running"
    assert stub.started[0].mcp_token == "t" * 40
    assert client.post("/agents/s-agent-1/cancel", headers=ok).json()["state"] == "cancelled"
    assert client.get("/agents/nope", headers=ok).status_code == 404


# ---- the core starts and cancels the agent -----------------------------------------------------------------------

class FakeLauncher:
    def __init__(self, fail=False):
        self.fail, self.runs, self.cancelled = fail, [], []

    def start(self, run):
        if self.fail:
            raise RuntimeError("agent runtime at http://127.0.0.1:5100 not reachable")
        self.runs.append(run)
        return AgentStatus(session_id=run.session_id, state="running")

    def cancel(self, sid):
        self.cancelled.append(sid)
        return AgentStatus(session_id=sid, state="cancelled", steps=3)

    def status(self, sid):
        return AgentStatus(session_id=sid, state="running", steps=2, verdicts={PRIV: "holds"})


@pytest.fixture
def agentic_world(world):
    launcher = FakeLauncher()
    world["sessions"].agents = launcher
    world["launcher"] = launcher
    world["campaign"] = _approved(world["gov"], SessionMode.agentic)
    return world


def test_agentic_session_hands_the_sandbox_to_the_agent(agentic_world):
    w = agentic_world
    s = w["sessions"].start(w["campaign"].id, "technician")
    run = w["launcher"].runs[0]
    token = (w["tmp"] / "sessions" / s.id / "mcp-token").read_text(encoding="utf-8")
    assert s.state == "ready" and s.agent.state == "running"
    assert run.mcp_url == s.mcp_url and run.mcp_token == token and run.techniques == [PRIV] and run.live
    assert token not in (w["tmp"] / "sessions" / s.id / "session.json").read_text(encoding="utf-8")
    assert w["sessions"].with_agent(w["sessions"].session(s.id)).agent.verdicts == {PRIV: "holds"}


def test_stop_cancels_the_agent_before_the_sandbox_cleans_up(agentic_world):
    w = agentic_world
    s = w["sessions"].start(w["campaign"].id, "technician")
    s = w["sessions"].stop(s.id, "technician")
    assert w["launcher"].cancelled == [s.id] and s.agent.state == "cancelled" and s.state == "closed"


def test_without_an_agent_runtime_the_session_says_why(agentic_world):
    w = agentic_world
    w["sessions"].agents = FakeLauncher(fail=True)
    s = w["sessions"].start(w["campaign"].id, "technician")
    assert s.state == "ready" and "not reachable" in s.error
    w["sessions"].agents = None
    w["sessions"].stop(s.id, "technician")
    s2 = w["sessions"].start(w["campaign"].id, "technician")
    assert "no agent runtime is configured" in s2.error


def test_an_agent_the_runtime_forgot_is_shown_lost_and_finished_ones_are_kept(agentic_world):
    w = agentic_world
    s = w["sessions"].start(w["campaign"].id, "technician")
    w["launcher"].status = lambda sid: AgentStatus(session_id=sid, state="finished", steps=3, verdicts={PRIV: "holds"})
    assert w["sessions"].with_agent(w["sessions"].session(s.id)).agent.state == "finished"
    assert w["sessions"].session(s.id).agent.state == "finished"           # saved: survives a runtime restart

    s2 = w["sessions"].start(_approved(w["gov"], SessionMode.agentic).id, "technician")
    w["launcher"].status = lambda sid: None                                 # the runtime restarted
    lost = w["sessions"].with_agent(w["sessions"].session(s2.id)).agent
    assert lost.state == "lost" and "stop the session" in lost.detail
