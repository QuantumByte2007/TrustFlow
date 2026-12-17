"""Typed results of the exposure analysis. JSON field names are the web layer's business (web/mappers.py)."""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class AttackPath:
    """One entry-to-crown-jewel path, its likelihood and its SLA tier."""

    nodes: list[str]
    likelihood: float
    entry: str
    jewel: str
    tier: str
    validated: bool
    labels: list[str] = field(default_factory=list)  # named paths from a review (A, B, ...)


@dataclass(frozen=True)
class ChokePoint:
    """A pivot on at least one path; `pairs_cut` = entry-to-jewel pairs disconnected by removing it alone."""

    node: str
    name: str
    paths_through: int
    pairs_cut: int
    fix: str | None
    effort: str | None


@dataclass(frozen=True)
class CutFix:
    node: str
    fix: str
    effort: str


@dataclass(frozen=True)
class CutPlan:
    """Cheapest set of pivots whose removal disconnects every entry from every crown jewel."""

    cost: float | None                  # person-days; None when some entry reaches a jewel with no pivot between
    nodes: list[str]
    fixes: list[CutFix]
    fix_to_design: list[str]            # cut nodes without a designed fix (costed at UNKNOWN_FIX_COST)
    uncuttable: list[tuple[str, str]]   # entry -> jewel edges no pivot removal can cut
    note: str | None = None


@dataclass(frozen=True)
class FixRank:
    """Exposure removed by fixing one pivot, per person-day of effort."""

    node: str
    name: str
    fix: str | None
    effort: str
    delta_exposure: float
    delta_per_day: float
    share: float                        # of the total exposure


@dataclass(frozen=True)
class Sensitivity:
    """Does the top of the fix ranking change when every likelihood moves by +/- delta?"""

    delta: float
    top: int
    stable: bool
    rankings: dict[str, list[str]]      # "-0.2", "+0.0", "+0.2" -> top node ids


@dataclass
class Analysis:
    exposure: float
    paths: list[AttackPath]
    pairs: list[tuple[str, str]]
    choke_points: list[ChokePoint]
    min_cut: CutPlan
    fix_ranking: list[FixRank]
    sensitivity: Sensitivity
    edge_counts: dict[str, int]
