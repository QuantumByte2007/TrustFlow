"""What the routers take from the app, as FastAPI dependencies."""
from __future__ import annotations

from fastapi import Request

from trustflow.web.projects import project_of
from trustflow.web.workspace import ProjectState


def state(request: Request) -> ProjectState:
    """The request's project (from the path, or the default one), loaded."""
    return project_of(request).current()
