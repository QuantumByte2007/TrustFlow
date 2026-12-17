"""Findings view: the newest validation run of the project."""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends

from trustflow import bootstrap
from trustflow.web import dto
from trustflow.web.routers.deps import state
from trustflow.web.workspace import ProjectState

router = APIRouter(prefix="/api", tags=["findings"])
State = Annotated[ProjectState, Depends(state)]


@router.get("/findings", response_model=dto.FindingsDto)
def findings(s: State):
    """Runs under <project>/runs/, newest first, and the newest one in full. Read on every request: runs land
    while the server is up."""
    if not s.project:
        return dto.FindingsDto(runs=[], latest=None)
    runs = bootstrap.list_runs(s.project.root)
    return dto.FindingsDto(runs=runs, latest=bootstrap.read_run(s.project.root, runs[0]) if runs else None)
