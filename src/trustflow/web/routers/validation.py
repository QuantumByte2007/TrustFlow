"""Validation views: is validation set up, the team, the playbook's coverage, a plan."""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends

from trustflow.validation.api import plan, playbook_coverage
from trustflow.web import dto, mappers
from trustflow.web.routers.deps import state
from trustflow.web.workspace import ProjectState

router = APIRouter(prefix="/api", tags=["validation"])
State = Annotated[ProjectState, Depends(state)]


@router.get("/validation", response_model=dto.ValidationStatusDto)
def validation_available(s: State):
    return dto.ValidationStatusDto(enabled=s.project is not None,
                                   project=str(s.project_dir) if s.project else None)


@router.get("/actors")
def actors(s: State):
    return [m.model_dump(by_alias=True) for m in s.project.team.members] if s.project else []


@router.get("/playbook", response_model=dto.PlaybookDto)
def playbook(s: State):
    if not s.project:
        return dto.PlaybookDto(checks=[])
    return dto.PlaybookDto(name=s.project.playbook.name,
                           checks=[mappers.playbook_check(c)
                                   for c in playbook_coverage(s.project.playbook, s.snapshot, s.analysis)])


@router.get("/validation/plan", response_model=dto.PlanDto)
def validation_plan(s: State, operator: str, connection: str, path: str | None = None, live: bool = False):
    if not s.project:
        return dto.PlanDto(checks=[])
    return mappers.plan(plan(s.project, operator=operator, connection_id=connection, path_id=path, live=live,
                             a=s.assumptions))
