"""The attack box (manual mode as a real shell): the terminal bridge, `tf finding add`, manual findings from the
web and what they prove, and how the provisioner builds the box (home volume, gateway, private network)."""
import argparse
import json
from types import SimpleNamespace

import pytest

from trustflow.contracts import SessionMode
from trustflow.contracts.session import EventType
from trustflow.validation.adapters import docker_sandbox
from trustflow.validation.adapters.sandbox_config import SandboxConfig
from trustflow.validation.api import technique_results
from trustflow_sandbox import shell, tf
from trustflow_sandbox.events import EventLog, JsonlSink, MemorySink

from test_sandbox import _pipeline
from test_session_findings import _safeops_path_with_attack, ev
from test_sessions import H, PRIV, _approved, _client, web, world  # noqa: F401 (fixtures)


# ---- the terminal bridge -----------------------------------------------------------------------------------------

def test_resize_sequences_are_taken_out_of_the_keystrokes():
    data, sizes, keep = shell.split_controls(b"ls\x1b]tf;resize;120;40\x07 -la\r")
    assert (data, sizes, keep) == (b"ls -la\r", [(120, 40)], b"")


def test_a_resize_cut_in_two_waits_for_the_rest():
    data, sizes, keep = shell.split_controls(b"x\x1b]tf;resi")
    assert (data, sizes, keep) == (b"x", [], b"\x1b]tf;resi")
    data, sizes, _ = shell.split_controls(keep + b"ze;80;24\x07")
    assert (data, sizes) == (b"", [(80, 24)])


def test_a_lone_escape_key_goes_through_at_once():
    assert shell.split_controls(b"\x1b") == (b"\x1b", [], b"")          # vim's Esc must not wait
    assert shell.split_controls(b"\x1b[A") == (b"\x1b[A", [], b"")      # arrow keys


def test_the_recording_is_asciicast_with_output_and_resizes(tmp_path):
    r = shell.Recorder(tmp_path / "rec" / "s-1-001.cast", (100, 30), "s-1")
    r.output(b"hello\r\n")
    r.resize(120, 40)
    r.close()
    lines = (tmp_path / "rec" / "s-1-001.cast").read_text(encoding="utf-8").splitlines()
    head = json.loads(lines[0])
    assert head["version"] == 2 and (head["width"], head["height"]) == (100, 30)
    assert [json.loads(x)[1:] for x in lines[1:]] == [["o", "hello\r\n"], ["r", "120x40"]]


# ---- tf finding add ----------------------------------------------------------------------------------------------

def _args(**kw):
    base = dict(title="Read every secret as big-monolith-sa", verdict="worked", attack=["t1552.007"],
                edge=["e-1"], note="kubectl get secrets -A worked", evidence=[])
    return argparse.Namespace(**{**base, **kw})


def test_tf_finding_add_records_a_finding_event_with_its_evidence(tmp_path, capsys):
    p, sink = _pipeline(tmp_path)
    (tmp_path / "out.txt").write_text("NAME  TYPE\nvault-token  Opaque\n", encoding="utf-8")
    assert tf.finding_add(p, _args(evidence=[str(tmp_path / "out.txt")])) == 0
    e = sink.events[-1]
    assert e.type == EventType.finding and e.verdict == "holds" and e.attack == ["T1552.007"]
    assert e.args["edges"] == ["e-1"] and e.args["operator"] == "technician"
    stored = e.args["evidence"][0]
    assert stored.startswith("evidence/") and (p.settings.work_dir / stored).read_text().startswith("NAME")
    assert "recorded" in capsys.readouterr().out


def test_tf_finding_add_refuses_a_bad_attack_id(tmp_path):
    p, sink = _pipeline(tmp_path)
    assert tf.finding_add(p, _args(attack=["escape"])) == 2
    assert not [e for e in sink.events if e.type == EventType.finding]


def test_two_writers_share_one_numbering(tmp_path):
    """The MCP server and a `tf` in the shell both write the session's log: no sequence number twice."""
    log = tmp_path / "events.jsonl"
    a = EventLog("s-1", [JsonlSink(log)], shared=log)
    b = EventLog("s-1", [JsonlSink(log)], shared=log)
    seqs = [w.emit(EventType.agent_note, text="x").seq for w in (a, b, a, b, b, a)]
    assert seqs == sorted(set(seqs)) and len(seqs) == 6


# ---- manual findings: results, the web panel, and what they prove --------------------------------------------

def test_shell_and_web_findings_are_results_next_to_tool_verdicts():
    log = "\n".join([
        ev(1, "tool.finished", tool="stratus_detonate", args={"technique": PRIV}, attack=["T1611"],
           text="holds", verdict="holds"),
        ev(2, "finding", tool="manual", text="Read secrets", verdict="holds", attack=["T1552.007"],
           args={"edges": ["e-9"], "note": "n", "evidence": ["evidence/00002-1-x.txt"], "operator": "technician"}),
    ])
    r = technique_results("s-x", log)
    assert [(x.source, x.verdict) for x in r] == [("tool", "holds"), ("manual", "holds")]
    assert r[1].edges == ["e-9"] and r[1].recorded_by == "technician" and r[1].evidence


def test_only_the_operator_records_findings_and_they_keep_their_evidence(world):
    s = world["sessions"].start(_approved(world["gov"]).id, "technician")
    with pytest.raises(PermissionError):
        world["sessions"].record_finding(s.id, "lab-owner", title="x", verdict="worked", attack=[], edges=[])
    with pytest.raises(ValueError):
        world["sessions"].record_finding(s.id, "technician", title="x", verdict="maybe", attack=[], edges=[])
    world["sessions"].record_finding(s.id, "technician", title="Token readable from the pod", verdict="blocked",
                                     attack=["t1528"], edges=[], evidence_text="$ cat token\nPermission denied",
                                     files=[("../../shot.png", b"\x89PNG")])
    r = world["sessions"].results(s.id)[-1]
    assert (r.source, r.verdict, r.attack) == ("manual", "blocked", ["T1528"])
    assert len(r.evidence) == 2 and all(e.startswith("evidence/web-") for e in r.evidence)
    assert "../" not in "".join(r.evidence)
    assert world["sessions"].file(s.id, r.evidence[0]).read_text(encoding="utf-8").endswith("Permission denied")
    assert world["sessions"].file(s.id, "../session.json") is None


def test_a_manual_finding_that_worked_validates_the_edges_it_names_on_the_campaign_path(web, world):
    label, edge, attack, key = _safeops_path_with_attack()
    c = _client(web, "technician")
    camp = world["gov"].approve(world["gov"].request_campaign(
        title="Prove one path by hand", connection_id="kind-lab", mode=SessionMode.manual, live=True,
        techniques=[PRIV], paths=[label], requester="technician").id, "lab-owner")
    s = world["sessions"].start(camp.id, "technician")
    form = {"title": "Reached the next hop by hand", "verdict": "worked", "attack": "", "edges": f"{edge} not-an-edge",
            "note": "see terminal", "evidenceText": "$ curl ...\n200 OK"}
    assert c.post(f"/api/sessions/{s.id}/findings", data=form).status_code == 403          # no X-TrustFlow
    assert c.post(f"/api/sessions/{s.id}/findings", data=form, headers=H).status_code == 201
    after = c.get(f"/api/graph/edges/{edge}").json()
    assert after["status"] == "validated" and f"manual:{s.id}:Reached the next hop by hand" in after["evidence"]
    row = next(r for r in c.get("/api/findings/sessions").json() if r["source"] == "manual")
    assert row["edges"][0]["edge"] == edge and row["edges"][0]["validated"] and row["recordedBy"] == "technician"
    files = c.get(f"/api/sessions/{s.id}/files").json()
    assert files and c.get(f"/api/sessions/{s.id}/files/{files[0]}").text.endswith("200 OK")
    assert c.get(f"/api/sessions/{s.id}/files/evidence/..%2Fsession.json").status_code == 404


def test_reset_box_waits_for_running_sessions(web, world):
    c = _client(web, "technician")
    s = world["sessions"].start(_approved(world["gov"]).id, "technician")
    assert c.post("/api/box/reset", headers=H).status_code == 409
    world["sessions"].stop(s.id, "technician")
    assert c.post("/api/box/reset", headers=H).status_code == 200
    assert _client(web, "lab-owner").post("/api/box/reset", headers=H).status_code == 403   # not a validator


# ---- the provisioner: home volume, gateway, private network --------------------------------------------------

class FakeDocker:
    def __init__(self):
        self.ran: list[list[str]] = []

    def __call__(self, argv, timeout=60):
        self.ran.append([str(a) for a in argv])
        out = "gateway ready: x\n" if argv[1:2] == ["logs"] else ""
        code = 1 if argv[1:3] == ["volume", "inspect"] else 0
        return SimpleNamespace(returncode=code, stdout=out, stderr="")

    def find(self, *words):
        return [a for a in self.ran if all(w in a for w in words)]


def _provisioner(tmp_path, monkeypatch, network):
    fake = FakeDocker()
    monkeypatch.setattr(docker_sandbox, "_run", fake)
    monkeypatch.setattr(docker_sandbox, "_free_port", lambda: 41000)
    config = SandboxConfig.model_validate({
        "image": "trustflow-sandbox:test", "box": {"network": network},
        "targets": {"kind-lab": {"network": "kind", "apiServer": "https://lab-control-plane:6443"}}})
    prov = docker_sandbox.DockerProvisioner(config, tmp_path, b"pub", "trustflow-home-goat")
    prov.collect_files = lambda container: []          # a tar stream from the box: covered by the live smoke test
    return prov, fake


def _policy():
    return SimpleNamespace(policy=SimpleNamespace(connection_id="kind-lab"), model_dump_json=lambda **kw: "{}")


def test_api_only_puts_the_box_behind_a_gateway_that_relays_only_the_api(tmp_path, monkeypatch):
    prov, docker = _provisioner(tmp_path, monkeypatch, "api-only")
    box = prov.create("s-1", _policy(), "kubeconfig", agentic=True, mcp_token="t")
    assert docker.find("network", "create", "--internal", "trustflow-box-s-1")
    gw = docker.find("run", "trustflow-gw-s-1")[0]
    assert gw[gw.index("--network") + 1] == "kind" and "forward" in gw and "lab-control-plane:6443" in gw
    assert "127.0.0.1:41000:8811" in gw                                  # MCP reaches the box through the gateway
    assert docker.find("network", "connect", "--alias", "lab-control-plane", "trustflow-box-s-1", "trustflow-gw-s-1")
    run = docker.find("run", "trustflow-s-1")[-1]
    assert run[run.index("--network") + 1] == "trustflow-box-s-1" and "-p" not in run
    assert "trustflow-home-goat:/work/home" in run and box.mcp_url == "http://127.0.0.1:41000/mcp"
    assert docker.find("volume", "create", "trustflow-home-goat")       # made once, then chowned to the box user
    prov.remove(box.container)
    assert docker.find("rm", "-f", "trustflow-gw-s-1") and docker.find("network", "rm", "trustflow-box-s-1")
    assert not docker.find("volume", "rm")                               # the home is the project's: it stays


def test_full_network_joins_the_target_network_and_opens_a_shell(tmp_path, monkeypatch):
    prov, docker = _provisioner(tmp_path, monkeypatch, "full")
    monkeypatch.setattr(docker_sandbox, "ProcessStream", lambda argv, interactive: SimpleNamespace(argv=argv))
    prov.create("s-2", _policy(), "kubeconfig", agentic=False, mcp_token=None)
    run = docker.find("run", "trustflow-s-2")[-1]
    assert run[run.index("--network") + 1] == "kind" and run[-1] == "hold"
    assert not docker.find("trustflow-gw-s-2", "run")
    assert prov.open_console("trustflow-s-2").argv[-1] == "shell"


def test_home_volume_setting():
    from trustflow.bootstrap import _home_volume
    assert _home_volume("auto", "goat") == "trustflow-home-goat"
    assert _home_volume(None, "goat") is None
    assert _home_volume("my-volume", "goat") == "my-volume"
