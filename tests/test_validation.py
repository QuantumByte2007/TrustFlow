from pathlib import Path

import pytest

from trustflow import bootstrap
from trustflow.exposure.api import apply_evidence as apply_to_graph
from trustflow.findings.api import findings_from, findings_markdown, owner_notifications
from trustflow.governance.api import authorize_live
from trustflow.validation.api import demo_runner, evidence_of, plan, run

ROOT = Path(__file__).parent.parent / "fixtures" / "safeops"


@pytest.fixture
def project():
    return bootstrap.load_project(ROOT)


def _demo_run(project, operator="faik", path="G", approver="governance-lead"):
    p = plan(project, operator=operator, connection_id="sandbox-eks", path_id=path, live=True)
    return run(project, p, ".", approved_by=approver, runner=demo_runner), p


def test_playbook_covers_every_edge(project):
    edges = {e.id for e in project.graph.edges}
    covered = {eid for c in project.playbook.checks for r in c.results for eid in r.edges}
    assert covered == edges  # every edge has at least one check


def test_plan_selects_only_path_G_checks(project):
    p = plan(project, operator="faik", connection_id="sandbox-eks", path_id="G", live=True)
    assert [pc.check.id for pc in p.checks] == ["G"]
    assert p.runnable and p.checks[0].edges == ["e27", "e28", "e29"]


def test_analyst_without_validator_role_is_denied(project):
    p = plan(project, operator="aya", connection_id="sandbox-eks", path_id="G", live=True)
    assert not p.runnable
    assert any("validator role" in d for d in p.checks[0].denies)


def test_live_needs_approval_and_four_eyes(project):
    assert authorize_live(project.team, "faik", None)            # no approver
    assert authorize_live(project.team, "faik", "faik")          # self
    assert authorize_live(project.team, "faik", "validator-agent")  # agent
    assert authorize_live(project.team, "faik", "governance-lead") == []  # ok


def test_agent_can_run_but_not_approve(project):
    p = plan(project, operator="validator-agent", connection_id="sandbox-eks", path_id="G", live=True)
    assert p.operator_kind == "agent" and p.runnable
    assert "not human" in " ".join(authorize_live(project.team, "validator-agent", "validator-agent"))


def test_scope_blocks_technique_not_on_allowlist(project):
    # a check whose technique is not allowlisted on the connection is denied by scope
    project.playbook.checks[-1].technique = "not.allowlisted.technique"
    p = plan(project, operator="faik", connection_id="sandbox-eks", path_id="G", live=True)
    assert not p.runnable and any("allowlist" in d for d in p.checks[0].denies)


def test_demo_run_validates_path_and_builds_finding(project):
    rec, p = _demo_run(project)
    assert [s.verdict for s in rec.steps] == ["holds", "holds", "holds"]
    g2, changes = apply_to_graph(project.graph, rec)
    assert {c.split()[0] for c in changes} == {"e27", "e28", "e29"}
    status = {e.id: e.status for e in g2.edges}
    assert status["e27"] == status["e28"] == status["e29"] == "validated"
    findings = findings_from(project.graph, g2, rec)
    g = next(f for f in findings if f.path_id == "G")
    assert g.status == "proven" and g.owner == "platform-queue" and g.jewel == "BOOKINGS"


def test_evidence_has_no_secret_values(project):
    rec, _ = _demo_run(project)
    ev = evidence_of(rec, "sandbox-eks")
    assert len(ev) == 3 and all(e.secrets == [] for e in ev)
    assert all(e.verdict == "holds" and e.edge_id.startswith("e2") for e in ev)


def test_report_and_notifications(project):
    rec, _ = _demo_run(project)
    g2, changes = apply_to_graph(project.graph, rec)
    findings = findings_from(project.graph, g2, rec)
    md = findings_markdown(findings, rec, changes)
    assert "PROVEN" in md and "governance-lead" in md and "BOOKINGS" in md
    notes = owner_notifications(findings, rec)
    assert "platform-queue" in notes and "PROVEN" in notes["platform-queue"]


def test_supporting_check_does_not_change_status(project):
    # RLS check (read mode) has one exercised result for e17/e18; preflight supporting-only for others.
    p = plan(project, operator="faik", connection_id="sandbox-eks", check_ids=["preflight"], live=False)
    rec = run(project, p, ".", runner=demo_runner)
    g2, changes = apply_to_graph(project.graph, rec)
    # preflight is all supporting -> no status change
    assert changes == []
