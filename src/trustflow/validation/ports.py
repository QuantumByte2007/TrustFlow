"""What the validation module needs from outside: something that runs checks."""
from __future__ import annotations

from typing import TYPE_CHECKING, Protocol

if TYPE_CHECKING:
    from trustflow.validation.domain.engine import Plan, Project


class CheckRunner(Protocol):
    """Runs a plan's allowed checks; returns {result label: (kit result, detail, log path)}."""

    def __call__(self, project: "Project", p: "Plan", kit_dir, run_id: str, approved_by: str | None,
                 extra_env: dict) -> dict[str, tuple]: ...
