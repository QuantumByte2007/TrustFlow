"""The shared rules (graph/rules.py): one tier order, one edge-status rule for merge and validation."""
from datetime import datetime, timedelta, timezone

import pytest

from trustflow.exposure.domain.merge import merge
from trustflow.exposure.domain.rules import Tier, merge_takes_other, run_outcome, tier_rank
from trustflow.contracts import GraphSnapshot
from trustflow.contracts.validation import RunRecord, StepResult
from trustflow.findings.domain.findings import apply_to_graph

T0 = datetime(2026, 12, 1, tzinfo=timezone.utc)
T1 = T0 + timedelta(days=1)


def test_tier_order_and_parsing():
    assert tier_rank("Track") < tier_rank("attend") < tier_rank(Tier.act)
    assert Tier.parse("ACT") is Tier.act and Tier.act.sla_days == 7
    assert [t.value for t in Tier.most_urgent_first()] == ["Act", "Attend", "Track"]
    with pytest.raises(ValueError):
        Tier.parse("urgent")


@pytest.mark.parametrize("steps, expected", [
    ([("holds", "exercised")], "validated"),
    ([("blocked", "exercised")], "refuted"),
    ([("blocked", "exercised"), ("holds", "exercised")], "validated"),  # one working technique is enough
    ([("holds", "supporting")], None),                                  # supporting checks never decide
    ([("error", "exercised"), (None, "exercised")], None),              # no conclusion
])
def test_run_outcome(steps, expected):
    assert run_outcome(steps) == expected


@pytest.mark.parametrize("current, current_at, other, other_at, takes", [
    ("validated", T0, "refuted", T1, True),     # a later re-test refutes (the fix worked)
    ("refuted", T0, "validated", T1, True),     # a later re-test validates (a regression)
    ("refuted", T1, "validated", T0, False),    # an older outcome never wins
    ("static", T1, "validated", T0, True),      # any outcome beats discovery
    ("validated", T0, "static", T1, False),     # discovery never replaces an outcome
    ("conditional", T0, "static", T0, True),    # between discovery statuses, the stronger wins
    ("static", T0, "conditional", T1, False),
])
def test_merge_rule(current, current_at, other, other_at, takes):
    assert merge_takes_other(current, current_at, other, other_at) is takes


def _snap(status, at):
    return GraphSnapshot.model_validate({
        "name": f"s-{status}", "takenAt": at,
        "nodes": [{"id": "A", "kind": "Pod", "name": "a"}, {"id": "B", "kind": "Node", "name": "b"}],
        "edges": [{"id": "e1", "from": {"kind": "Pod", "id": "A"}, "to": {"kind": "Node", "id": "B"},
                   "kind": "CE_PRIVILEGED", "source": "test", "status": status}],
    })


def test_merge_and_validation_now_agree_on_a_retest_after_a_fix():
    """Q1 (docs/design/03-validation-sandbox.md): a later refutation replaces an earlier validation, in both."""
    merged = merge([_snap("validated", T0), _snap("refuted", T1)], "m")
    assert merged.edges[0].status == "refuted"

    rec = RunRecord(id="retest", graph="g", playbook="p", connectionId="c", operator="o", operatorKind="human",
                    live=True, selection="e1", checks=["c1"], finishedAt=T1,
                    steps=[StepResult(checkId="c1", label="l", kitResult="FAIL", verdict="blocked", edges=["e1"],
                                      strength="exercised")])
    after, changes = apply_to_graph(_snap("validated", T0), rec)
    assert after.edges[0].status == "refuted" and changes == ["e1 -> refuted (c1)"]
