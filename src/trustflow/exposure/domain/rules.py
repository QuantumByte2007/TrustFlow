"""The two rules every module must agree on: SLA tiers, and how an edge's status changes.

Before this module, tier names were typed out in six files in two different orders, and merge and validation
disagreed on whether `refuted` may replace `validated` (design: docs/design/modules/exposure.md, "Edge status").

Edge status rule, one sentence: **the most recent exercised result wins.**

- Within one validation run, an edge is validated if any step that exercises it holds (the graph is OR-only:
  one working technique is enough), and refuted if every exercising step was blocked.
- Across runs, the latest run's outcome replaces the earlier one (a fix refutes a validated edge; a regression
  validates a refuted one).
- A supporting check, a skipped step or an error never changes a status.
- When snapshots are merged, a validation outcome (validated, refuted) beats a discovery status (static,
  conditional); between two outcomes the more recent snapshot wins; between two discovery statuses the
  stronger one wins (static > conditional).
"""
from __future__ import annotations

from datetime import datetime
from enum import Enum

from trustflow.contracts.graph import EdgeStatus


class Tier(str, Enum):
    """SLA tier of an attack path, least to most urgent. Values are what the API and the UI show."""

    track = "Track"
    attend = "Attend"
    act = "Act"

    @property
    def rank(self) -> int:
        return _TIER_ORDER.index(self)

    @property
    def sla_days(self) -> int:
        return {"Track": 90, "Attend": 30, "Act": 7}[self.value]

    @classmethod
    def parse(cls, value: "str | Tier") -> "Tier":
        """Accept 'Act', 'act' or Tier.act."""
        if isinstance(value, Tier):
            return value
        for t in cls:
            if t.value.lower() == str(value).lower():
                return t
        raise ValueError(f"unknown tier {value!r}; expected one of {[t.value for t in cls]}")

    @classmethod
    def most_urgent_first(cls) -> list["Tier"]:
        return list(reversed(_TIER_ORDER))


_TIER_ORDER = [Tier.track, Tier.attend, Tier.act]


def tier_rank(value: "str | Tier") -> int:
    return Tier.parse(value).rank


# ---- edge status ------------------------------------------------------------------------------------------------

DISCOVERY = {EdgeStatus.conditional.value, EdgeStatus.static.value}
OUTCOMES = {EdgeStatus.validated.value, EdgeStatus.refuted.value}


def run_outcome(steps: list[tuple[str | None, str]]) -> str | None:
    """Outcome of one run for one edge, from its steps' (verdict, strength); None when nothing exercised it."""
    exercised = [verdict for verdict, strength in steps if strength == "exercised"]
    if "holds" in exercised:
        return EdgeStatus.validated.value
    if "blocked" in exercised:
        return EdgeStatus.refuted.value
    return None  # only supporting checks, errors or skips: no conclusion


def merge_takes_other(current: str, current_at: datetime, other: str, other_at: datetime) -> bool:
    """True when a merge should replace `current` with `other` (each with its snapshot's time)."""
    if current in OUTCOMES or other in OUTCOMES:
        if other not in OUTCOMES:
            return False
        if current not in OUTCOMES:
            return True
        return other_at > current_at
    return current == EdgeStatus.conditional.value and other == EdgeStatus.static.value
