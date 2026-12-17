"""TrustFlow API and web UI: read-only views of one project, plus the scope checker.

Run:  trustflow serve --graph fixtures/safeops/graph.yaml --connections fixtures/safeops/connections.yaml

The app is assembled here and nothing else happens here: routers/ hold the endpoints (one per core module),
dto.py the JSON contract, mappers.py the domain-to-DTO mapping, workspace.py the loaded project and its reload.
"""
from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from trustflow.web.routers import exposure, findings, governance, validation
from trustflow.web.workspace import Workspace

STATIC = Path(__file__).parent / "static"


def create_app(graph_path: str, connections_path: str, snapshots_dir: str | None = None) -> FastAPI:
    app = FastAPI(title="TrustFlow", version="0.1.0.dev0")
    app.state.workspace = Workspace(graph_path, connections_path, snapshots_dir)
    for module in (exposure, governance, validation, findings):
        app.include_router(module.router)
    app.mount("/static", StaticFiles(directory=STATIC), name="static")

    @app.get("/", include_in_schema=False)
    def index():
        return FileResponse(STATIC / "index.html")

    return app
