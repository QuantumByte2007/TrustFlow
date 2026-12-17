"""TrustFlow API and web UI.

Run:  trustflow serve --graph fixtures/safeops/graph.yaml --connections fixtures/safeops/connections.yaml
With validation sessions (login, campaigns, sandboxes): add --team, --users, --state, --key and --sandbox.

The app is assembled here and nothing else happens here: routers/ hold the endpoints (one per core module),
dto.py the JSON contract, mappers.py the domain-to-DTO mapping, workspace.py the loaded project and its reload,
terminal.py the terminal gateway, security.py the login cookie.
"""
from __future__ import annotations

import asyncio
import contextlib
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from trustflow.web.routers import auth, campaigns, exposure, findings, governance, sessions, validation
from trustflow.web.security import CookieSigner
from trustflow.web.terminal import TerminalHub
from trustflow.web.workspace import Workspace

STATIC = Path(__file__).parent / "static"
EXPIRY_CHECK_SECONDS = 30


def create_app(graph_path: str, connections_path: str, snapshots_dir: str | None = None,
               validation_services=None) -> FastAPI:
    @contextlib.asynccontextmanager
    async def lifespan(app: FastAPI):
        task = asyncio.create_task(_expire_sessions(app)) if validation_services else None
        yield
        if task:
            task.cancel()

    app = FastAPI(title="TrustFlow", version="0.1.0.dev0", lifespan=lifespan)
    app.state.workspace = Workspace(graph_path, connections_path, snapshots_dir)
    app.state.validation = validation_services
    if validation_services:
        app.state.cookies = CookieSigner(validation_services.cookie_secret)
        app.state.terminals = TerminalHub(validation_services.sessions)
    for module in (exposure, governance, validation, findings, auth, campaigns, sessions):
        app.include_router(module.router)
    app.mount("/static", StaticFiles(directory=STATIC), name="static")

    @app.get("/", include_in_schema=False)
    def index():
        return FileResponse(STATIC / "index.html")

    return app


async def _expire_sessions(app: FastAPI) -> None:
    """A campaign's expiry is a hard stop: sessions past it are stopped and cleaned up."""
    while True:
        await asyncio.sleep(EXPIRY_CHECK_SECONDS)
        try:
            for s in await asyncio.to_thread(app.state.validation.sessions.expire):
                app.state.terminals.close(s.id)
        except Exception:
            pass
