"""Response models (DTOs) of the web API: the JSON contract between the server and app.js.

Field names are snake_case here and camelCase on the wire (alias generator). Domain objects never reach the wire
directly: web/mappers.py builds these from them, so a domain refactor cannot change the API by accident, and the
golden tests (tests/golden/api) pin the result.

Endpoints whose payload is already a published contract (connections, OpenGraph) or a loose report (SLA, history,
charts, a run's findings) keep a plain dict for now.
"""
from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any, ClassVar

from pydantic import BaseModel, ConfigDict, Field, PlainSerializer, model_serializer
from pydantic.alias_generators import to_camel


# Python's isoformat ("+00:00"), as the API always sent, not pydantic's "Z".
Timestamp = Annotated[datetime, PlainSerializer(lambda d: d.isoformat(), return_type=str)]


class Dto(BaseModel):
    """camelCase on the wire; fields listed in `omit_if_none` are left out instead of sent as null."""

    model_config = ConfigDict(alias_generator=to_camel, populate_by_name=True, serialize_by_alias=True)
    omit_if_none: ClassVar[frozenset[str]] = frozenset()

    @model_serializer(mode="wrap")
    def _omit(self, handler):
        data = handler(self)
        for name in self.omit_if_none:
            if getattr(self, name) is None:
                data.pop(type(self).model_fields[name].alias or name, None)
        return data


# ---- exposure ----------------------------------------------------------------------------------------------------

class AttackPathDto(Dto):
    nodes: list[str]
    likelihood: float
    entry: str
    jewel: str
    tier: str
    validated: bool
    labels: list[str]


class ChokePointDto(Dto):
    node: str
    name: str
    paths_through: int
    pairs_cut: int
    fix: str | None
    effort: str | None


class CutFixDto(Dto):
    node: str
    fix: str
    effort: str


class CutPlanDto(Dto):
    omit_if_none = frozenset({"note"})

    cost: float | None
    nodes: list[str]
    fixes: list[CutFixDto]
    fix_to_design: list[str]
    uncuttable: list[list[str]]
    note: str | None = None


class FixRankDto(Dto):
    node: str
    name: str
    fix: str | None
    effort: str
    delta_exposure: float
    delta_per_day: float
    share: float


class SensitivityDto(Dto):
    delta: float
    top: int
    stable: bool
    rankings: dict[str, list[str]]


class HopDto(Dto):
    edge: str
    from_: str = Field(alias="from")
    to: str
    kind: str
    status: str
    p: float
    attack: list[str]
    evidence: list[str]
    precondition: str | None


class PathDto(Dto):
    key: str                 # node ids joined by ">": the path's id within a snapshot
    label: str               # the review's label, else P1, P2, ...
    nodes: list[str]
    names: list[str]
    likelihood: float
    tier: str
    labels: list[str]
    validated: bool
    hops: list[HopDto]


class GraphNodeDto(Dto):
    id: str
    label: str
    kind: str
    role: str
    choke: bool
    cut: bool


class GraphEdgeDto(Dto):
    id: str
    source: str
    target: str
    kind: str
    status: str
    paths: list[str]


class GraphDto(Dto):
    nodes: list[GraphNodeDto]
    edges: list[GraphEdgeDto]


class FixesDto(Dto):
    ranking: list[FixRankDto]
    choke_points: list[ChokePointDto]
    min_cut: CutPlanDto
    sensitivity: SensitivityDto


class ProjectionPointDto(Dto):
    omit_if_none = frozenset({"effort"})

    step: str
    exposure: float
    effort: str | None = None


class PreviousSnapshotDto(Dto):
    file: str
    taken_at: Timestamp
    new_paths: int
    removed_paths: int
    escalated: int
    exposure_before: float


class SlaSummaryDto(Dto):
    as_of: Timestamp
    days_ahead: int
    sla_days: dict[str, int]
    counts: dict[str, int]
    mean_age_days: float


class OverviewDto(Dto):
    snapshot: str
    taken_at: Timestamp
    exposure: float
    paths: int
    tiers: dict[str, int]
    entries: int
    jewels: int
    edges: int
    edge_status: dict[str, int]
    detection: dict[str, int]
    min_cut: CutPlanDto
    top_choke: ChokePointDto | None
    sensitivity_stable: bool
    projection: list[ProjectionPointDto]
    exposure_ceiling: float
    sla: SlaSummaryDto
    previous: PreviousSnapshotDto | None


# ---- validation --------------------------------------------------------------------------------------------------

class ValidationStatusDto(Dto):
    enabled: bool
    project: str | None


class PlaybookResultDto(Dto):
    label: str
    edges: list[str]
    strength: str


class PlaybookCheckDto(Dto):
    id: str
    title: str
    mode: str
    technique: str
    edges: list[str]
    paths: list[str]
    results: list[PlaybookResultDto]


class PlaybookDto(Dto):
    """`name` is null when the project has no validation playbook."""

    name: str | None = None
    checks: list[PlaybookCheckDto]


class PlannedCheckDto(Dto):
    id: str
    title: str
    mode: str
    edges: list[str]
    allowed: bool
    needs_approval: bool
    denies: list[str]


class PlanDto(Dto):
    """Only `checks` (empty) is meaningful when the project has no validation playbook."""

    path: str | None = None
    operator: str | None = None
    operator_kind: str | None = None
    live: bool | None = None
    checks: list[PlannedCheckDto]


# ---- findings ----------------------------------------------------------------------------------------------------

class FindingsDto(Dto):
    runs: list[str]
    latest: dict[str, Any] | None



# ---- permission checks (validation/domain/permissions.py) ---------------------------------------------------------

class PermissionVerdictDto(Dto):
    edge: str | None                  # the edge's id in the current graph; None when a new scan dropped it
    source: str
    target: str
    kind: str
    verdict: str                      # allowed | denied | unknown
    subject: str
    asked: list[str]
    reason: str


class PermissionCheckDto(Dto):
    id: str
    at: Timestamp
    by: str
    context: str
    applies: bool                     # False once a newer scan replaced the graph it checked
    counts: dict[str, int]
    skipped: dict[str, int]
    verdicts: list[PermissionVerdictDto]


class PermissionChecksDto(Dto):
    available: bool                   # the project names a cluster to ask
    latest: PermissionCheckDto | None

# ---- detail panels ----------------------------------------------------------------------------------------

class PathRefDto(Dto):
    key: str
    label: str
    tier: str
    likelihood: float
    entry: str
    jewel: str


class EndDto(Dto):
    id: str
    name: str
    kind: str


class NodeFixDto(Dto):
    node: str
    name: str
    fix: str | None
    effort: str | None
    in_cut: bool
    pairs_cut: int
    delta_exposure: float | None


class VerdictDto(Dto):
    """One validation step that exercised the edge."""
    run_id: str
    check_id: str
    label: str
    verdict: str
    strength: str | None
    at: str | None


class CheckRefDto(Dto):
    id: str
    title: str
    mode: str


class EdgeDetailDto(Dto):
    id: str
    kind: str
    producer: str
    source: EndDto
    target: EndDto
    status: str
    detected: str
    likelihood: float
    difficulty: float
    precondition: str | None
    precondition_likelihood: float | None
    attack: list[str]
    controls: list[str]
    evidence: list[str]
    first_seen: Timestamp
    intended: bool
    parallel: list[str]
    paths: list[PathRefDto]
    fixes: list[NodeFixDto]
    verdicts: list[VerdictDto]
    checks: list[CheckRefDto]


class EdgeRefDto(Dto):
    id: str
    kind: str
    status: str
    likelihood: float
    node: EndDto


class NodeDetailDto(Dto):
    id: str
    kind: str
    name: str
    role: str
    entry: dict | None
    crown_jewel: dict | None
    evidence: list[str]
    fix: NodeFixDto | None
    choke: ChokePointDto | None
    incoming: list[EdgeRefDto]
    outgoing: list[EdgeRefDto]
    paths: list[PathRefDto]


class ProjectInfoDto(Dto):
    """What the UI shell needs: which project, what is switched on."""
    name: str
    snapshot: str
    taken_at: Timestamp
    validation: bool
    sessions: bool
