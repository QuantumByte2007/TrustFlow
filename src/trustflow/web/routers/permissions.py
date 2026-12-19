"""Permission checks: ask the project's cluster whether each permission edge holds (validation/domain/permissions.py).

GET  .../permission-checks          the latest check, mapped onto the current graph
POST .../permission-checks          run one now (signed in); read-only for the cluster, about 2 s
"""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request

from trustflow import bootstrap
from trustflow.web import dto
from trustflow.web.projects import project_of
from trustflow.web.routers.deps import state
from trustflow.web.security import current_member
from trustflow.web.workspace import ProjectState

router = APIRouter(tags=["permissions"])
State = Annotated[ProjectState, Depends(state)]


def _dto(check, s: ProjectState) -> dto.PermissionCheckDto:
    ids = {(e.from_.id, e.to.id, e.kind): e.id for e in s.snapshot.edges}
    order = {"denied": 0, "allowed": 1, "unknown": 2}
    verdicts = sorted(check.verdicts, key=lambda v: (order[v.verdict], v.kind, v.source, v.target))
    return dto.PermissionCheckDto(
        id=check.id, at=check.at, by=check.by, context=check.context, applies=check.at >= s.snapshot.taken_at,
        counts=check.counts(), skipped=check.skipped,
        verdicts=[dto.PermissionVerdictDto(edge=ids.get((v.source, v.target, v.kind)), source=v.source,
                                           target=v.target, kind=v.kind, verdict=v.verdict, subject=v.subject,
                                           asked=list(v.asked), reason=v.reason) for v in verdicts])


@router.get("/permission-checks", response_model=dto.PermissionChecksDto)
def latest(request: Request, s: State):
    spec = project_of(request).spec
    if spec.cluster is None:
        return dto.PermissionChecksDto(available=False, latest=None)
    check = bootstrap.permission_checks(spec).latest()
    return dto.PermissionChecksDto(available=True, latest=_dto(check, s) if check else None)


@router.post("/permission-checks", response_model=dto.PermissionCheckDto)
def run(request: Request, s: State, member=Depends(current_member)):
    spec = project_of(request).spec
    try:
        check = bootstrap.check_permissions(spec, s.snapshot, by=member.id)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(502, str(exc)) from exc
    return _dto(check, s)
