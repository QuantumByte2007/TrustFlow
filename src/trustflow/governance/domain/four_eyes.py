"""Four-eyes rule for live validation (docs/actors.md, rule 2; ADR 0006 moves the approval to the web UI)."""
from __future__ import annotations

from trustflow.contracts.validation import Team


def authorize_live(team: Team, operator: str, approved_by: str | None) -> list[str]:
    """Return the reasons a live run is refused (empty = allowed). Four-eyes, human approver, not the operator."""
    problems: list[str] = []
    if approved_by is None:
        return ["a live run needs --approved-by <member with the approver role>"]
    approver = team.get(approved_by)
    if approver is None:
        problems.append(f"approver {approved_by} is not in team.yaml")
    else:
        if "approver" not in approver.roles:
            problems.append(f"{approved_by} does not hold the approver role")
        if approver.kind != "human":
            problems.append(f"{approved_by} is not human: an agent cannot approve a live run")
    if approved_by == operator:
        problems.append("the operator cannot approve their own run (four-eyes)")
    return problems
