"""Detail panels: one node or one edge of the graph, with everything known about it.

The edge panel joins three modules: exposure (the edge, its likelihood, the paths and fixes), validation (the
playbook checks that can prove it) and findings (the verdicts of the runs that exercised it).
"""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request

from trustflow import bootstrap
from trustflow.exposure.api import views
from trustflow.validation.api import playbook_coverage
from trustflow.web import dto, mappers
from trustflow.web.projects import project_of
from trustflow.web.routers.deps import state
from trustflow.web.workspace import ProjectState

router = APIRouter(tags=["exposure"])
State = Annotated[ProjectState, Depends(state)]
MAX_RUNS = 20   # verdicts come from the newest runs only


@router.get("/project", response_model=dto.ProjectInfoDto)
def project(s: State, request: Request):
    p = project_of(request)
    return dto.ProjectInfoDto(name=s.project_dir.name, snapshot=s.snapshot.name, taken_at=s.snapshot.taken_at,
                              validation=s.project is not None, sessions=p.validation is not None)


@router.get("/graph/nodes/{node_id:path}", response_model=dto.NodeDetailDto)
def node(s: State, node_id: str):
    d = views.node_detail(s.snapshot, s.graph, s.analysis, node_id)
    if d is None:
        raise HTTPException(404, f"no node {node_id} in this snapshot")
    return mappers.node_detail(d)


@router.get("/graph/edges/{edge_id:path}", response_model=dto.EdgeDetailDto)
def edge(s: State, edge_id: str):
    d = views.edge_detail(s.snapshot, s.graph, s.analysis, s.assumptions, edge_id)
    if d is None:
        raise HTTPException(404, f"no edge {edge_id} in this snapshot")
    return mappers.edge_detail(d, _verdicts(s, edge_id), _checks(s, edge_id))


def _verdicts(s: ProjectState, edge_id: str) -> list[dto.VerdictDto]:
    if not s.project:
        return []
    out = []
    for run_dir in bootstrap.list_runs(s.project.root)[:MAX_RUNS]:
        run = (bootstrap.read_run(s.project.root, run_dir) or {}).get("run") or {}
        for step in run.get("steps", []):
            if edge_id in step.get("edges", []):
                out.append(dto.VerdictDto(run_id=run.get("id", run_dir), check_id=step.get("checkId", ""),
                                          label=step.get("label", ""), verdict=step.get("verdict", ""),
                                          strength=step.get("strength"), at=run.get("finishedAt")))
    return out


def _checks(s: ProjectState, edge_id: str) -> list[dto.CheckRefDto]:
    if not s.project:
        return []
    return [dto.CheckRefDto(id=c.check.id, title=c.check.title, mode=c.check.mode)
            for c in playbook_coverage(s.project.playbook, s.snapshot, s.analysis) if edge_id in c.edges]
