"""The workspace's projects, for the project switcher and the Projects page (ADR 0007)."""
from __future__ import annotations

from fastapi import APIRouter, Request

from trustflow.exposure.api import views
from trustflow.web import dto
from trustflow.web.dto import Dto, Timestamp

router = APIRouter(prefix="/api", tags=["projects"])


class ProjectSummaryDto(Dto):
    id: str
    name: str
    description: str
    context: str | None = None           # the kubectl context it was scanned from
    scanned: bool
    snapshot: str | None = None
    taken_at: Timestamp | None = None
    nodes: int = 0
    edges: int = 0
    paths: int = 0
    exposure: float | None = None
    tiers: dict[str, int] = {}
    validated: int = 0
    sessions: bool
    connections: int = 0
    error: str | None = None


def _summary(p) -> ProjectSummaryDto:
    base = dict(id=p.id, name=p.spec.name, description=p.spec.description,
                context=p.spec.cluster.context if p.spec.cluster else None, scanned=p.spec.scanned,
                sessions=p.validation is not None, error=p.error)
    if not p.spec.scanned:
        return ProjectSummaryDto(**base)
    try:
        s = p.current()
    except Exception as exc:              # one broken project must not hide the others
        return ProjectSummaryDto(**{**base, "error": str(getattr(exc, "detail", exc))})
    res = s.analysis
    return ProjectSummaryDto(**base, snapshot=s.snapshot.name, taken_at=s.snapshot.taken_at, nodes=len(s.snapshot.nodes),
                             edges=len(s.snapshot.edges), paths=len(res.paths), exposure=res.exposure,
                             tiers=views.tier_counts(res), validated=res.edge_counts.get("validated", 0),
                             connections=len(s.connections))


class WorkspaceInfoDto(Dto):
    name: str
    logins: bool                          # sign-in is on (the workspace has a team and logins)


@router.get("/workspace", response_model=WorkspaceInfoDto)
def workspace(request: Request):
    return WorkspaceInfoDto(name=request.app.state.workspace_name, logins=request.app.state.auth is not None)


@router.get("/projects", response_model=list[ProjectSummaryDto])
def projects(request: Request):
    return [_summary(p) for p in request.app.state.projects.refresh()]


__all__ = ["router", "dto"]
