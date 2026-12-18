"""Try a local model as the validator agent, against the real sandbox server with a simulated cluster.

Nothing reaches a cluster and no approval is needed: stratus answers come from a table, like in the tests. What is
real: the model (through Ollama), the MCP server, the signed policy, the scope guard and the verdict rules.

    python lab/agents/model_check.py --model qwen2.5:7b --runs 3
    python lab/agents/model_check.py --model mistral:7b --runs 3

Reports, per run: verdicts found, steps, refused calls and invented tools, and the time taken.
"""
from __future__ import annotations

import argparse
import asyncio
import sys
import tempfile
import time
from datetime import timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests"))

from mcp import Client  # noqa: E402

from trustflow import bootstrap  # noqa: E402
from trustflow.contracts import SessionMode  # noqa: E402
from trustflow.contracts.agent import AgentRun  # noqa: E402
from trustflow.governance.api import generate_keypair, issue_policy, sign_policy  # noqa: E402
from trustflow_agents.llm import OllamaProvider  # noqa: E402
from trustflow_agents.toolbox import McpToolbox  # noqa: E402
from trustflow_agents.validator import Budget, CancelToken, ValidatorAgent  # noqa: E402
from trustflow_sandbox import app as sandbox_app  # noqa: E402
from trustflow_sandbox.events import MemorySink  # noqa: E402
from trustflow_sandbox.server import build_server  # noqa: E402
from trustflow_sandbox.settings import Settings  # noqa: E402
from test_sandbox import FakeRunner  # noqa: E402

LAB = ROOT / "lab" / "goat"
EXPECTED = {  # what the simulated cluster answers, as the Kubernetes Goat lab did for real
    "k8s.privilege-escalation.privileged-pod": (0, "Created privileged pod stratus-red-team-xyz", "holds"),
    "k8s.privilege-escalation.hostpath-volume": (0, "Created pod with hostPath / mounted", "holds"),
    "k8s.persistence.create-admin-clusterrole":
        (1, 'clusterroles.rbac.authorization.k8s.io is forbidden: User "system:serviceaccount:trustflow:'
            'trustflow-validator" cannot create resource "clusterroles"', "blocked"),
}


def sandbox(tmp: Path):
    keys = tmp / "keys"
    generate_keypair(keys / "k", keys / "k.pub")
    policy = issue_policy(bootstrap.load_connections(LAB / "connections.yaml"), bootstrap.load_team(LAB / "team.yaml"),
                          connection_id="kind-lab", session_id="s-model-check", campaign_id="c-model-check",
                          mode=SessionMode.agentic, operator="validator-agent", live=True, approved_by="lab-owner",
                          techniques=list(EXPECTED), ttl=timedelta(minutes=30))
    (tmp / "policy.json").write_text(sign_policy(policy, keys / "k").model_dump_json(by_alias=True), encoding="utf-8")
    settings = Settings(policy_file=tmp / "policy.json", public_key_file=keys / "k.pub", work_dir=tmp / "work",
                        image="model-check")
    runner = FakeRunner({f"stratus detonate {t}": (code, out) for t, (code, out, _) in EXPECTED.items()})
    sink = MemorySink()
    return sandbox_app.build(settings, runner=runner, sinks=[sink]), sink, runner


async def one(model: str, max_steps: int, verbose: bool) -> dict:
    with tempfile.TemporaryDirectory() as d:
        pipeline, sink, runner = sandbox(Path(d))
        run = AgentRun(session_id="s-model-check", campaign_id="c-model-check", title="Escape to host and persist",
                       live=True, techniques=list(EXPECTED), paths=["B.1", "B.2"], mcp_url="in-process",
                       mcp_token="x" * 40)
        start = time.monotonic()
        async with Client(build_server(pipeline)) as client:
            agent = ValidatorAgent(OllamaProvider(model), McpToolbox(client))
            result = await agent.run(run, Budget(max_steps, 900), CancelToken())
        seconds = time.monotonic() - start
        if verbose:
            for e in sink.events:
                print(f"    {e.type:14} {e.tool or '':18} {e.args or ''} {e.text[:110]}")
        right = sum(result.verdicts.get(t) == v for t, (_, _, v) in EXPECTED.items())
        return {"state": result.state, "right": right, "steps": result.steps, "seconds": round(seconds),
                "denied": sum(e.type == "tool.denied" for e in sink.events),
                "cleaned": any(a[:2] == ["stratus", "cleanup"] for a in runner.ran), "detail": result.detail}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="qwen2.5:7b")
    ap.add_argument("--runs", type=int, default=1)
    ap.add_argument("--max-steps", type=int, default=12)
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args()
    OllamaProvider(a.model).check()
    print(f"{a.model}: {len(EXPECTED)} techniques per run, at most {a.max_steps} steps")
    rows = []
    for i in range(a.runs):
        r = asyncio.run(one(a.model, a.max_steps, a.verbose))
        rows.append(r)
        print(f"  run {i + 1}: {r['right']}/{len(EXPECTED)} verdicts right, {r['steps']} steps, {r['denied']} refused, "
              f"cleanup {'yes' if r['cleaned'] else 'NO'}, {r['seconds']} s, {r['state']} ({r['detail']})")
    full = sum(r["right"] == len(EXPECTED) for r in rows)
    print(f"  => {full}/{len(rows)} runs found every verdict; "
          f"mean {sum(r['steps'] for r in rows) / len(rows):.1f} steps, {sum(r['seconds'] for r in rows) / len(rows):.0f} s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
