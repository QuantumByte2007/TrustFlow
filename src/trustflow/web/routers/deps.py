"""What the routers take from the app, as FastAPI dependencies."""
from __future__ import annotations

from fastapi import Request

from trustflow.web.workspace import ProjectState


def state(request: Request) -> ProjectState:
    return request.app.state.workspace.current()
