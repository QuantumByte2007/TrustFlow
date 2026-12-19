"""TrustFlow API and web UI.

Run:  trustflow serve --workspace DIR            every project of a workspace (ADR 0007)
      trustflow serve --graph fixtures/safeops/graph.yaml --connections fixtures/safeops/connections.yaml
With validation sessions on one project: add --team, --users, --state, --key and --sandbox.

The app is assembled here and nothing else happens here: routers/ hold the endpoints (one per core module),
dto.py the JSON contract, mappers.py the domain-to-DTO mapping, projects.py the projects and which one a request
is about, workspace.py a project's loaded files and their reload, terminal.py the terminal gateway, security.py
the login cookie.

Every project route is served at /api/projects/{project}/... and, for the first project, at /api/... as well.

The UI is a React app (frontend/, built with `npm run build` into web/ui/). Any path that is not /api or /ws gets
its index.html, so the app's own routes (/paths/..., /graph) work on reload.
"""
from __future__ import annotations

import asyncio
import contextlib
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, HTMLResponse

from trustflow import bootstrap
from trustflow.web.check_evidence import Overlays, PermissionEvidence
from trustflow.web.projects import ProjectRuntime, Projects
from trustflow.web.routers import (auth, campaigns, details, exposure, findings, governance, permissions, projects,
                                   sessions, validation)
from trustflow.web.security import CookieSigner
from trustflow.web.session_evidence import SessionEvidence
from trustflow.web.terminal import TerminalHub
from trustflow.web.workspace import ProjectFiles

UI = Path(__file__).parent / "ui"
NOT_BUILT = """<!doctype html><html><head><meta charset="utf-8"><title>TrustFlow</title></head>
<body style="font-family:sans-serif;max-width:40rem;margin:4rem auto;line-height:1.5">
<h1>TrustFlow: the web UI is not built</h1>
<p>The API is up (<a href="/docs">/docs</a>). To build the UI once, with Node 20 or newer:</p>
<pre>npm --prefix frontend ci
npm --prefix frontend run build</pre>
<p>Then reload this page.</p></body></html>"""
EXPIRY_CHECK_SECONDS = 15


PROJECT_ROUTERS = (exposure, details, governance, validation, findings, permissions, campaigns, sessions)


def runtime(spec, validation=None, error: str | None = None) -> ProjectRuntime:
    """A project as the server holds it: its files (loaded on first use), its sessions and its terminal hub."""
    overlay = Overlays([SessionEvidence(validation) if validation else None,
                        PermissionEvidence(bootstrap.permission_checks(spec)) if spec.cluster else None]) or None

    def files():
        return ProjectFiles(spec.graph, spec.connections, spec.snapshots, overlay=overlay)

    return ProjectRuntime(spec=spec, files=files() if spec.scanned else None, validation=validation,
                          terminals=TerminalHub(validation.sessions) if validation else None, error=error,
                          make_files=files)


def create_app(graph_path: str, connections_path: str, snapshots_dir: str | None = None,
               validation_services=None) -> FastAPI:
    """One project from its files (trustflow serve --graph ...): the default and only project."""
    from trustflow.workspace.api import ProjectSpec, project_id

    graph = Path(graph_path).resolve()
    spec = ProjectSpec(id=project_id(graph.parent.name or "project"), name=graph.parent.name, root=graph.parent)
    rt = ProjectRuntime(spec=spec, files=ProjectFiles(graph, connections_path, snapshots_dir,
                                                      overlay=SessionEvidence(validation_services)
                                                      if validation_services else None),
                        validation=validation_services,
                        terminals=TerminalHub(validation_services.sessions) if validation_services else None)
    auth_ = None
    if validation_services:
        from trustflow.bootstrap import WorkspaceAuth
        auth_ = WorkspaceAuth(team=validation_services.team, accounts=validation_services.accounts,
                              cookie_secret=validation_services.cookie_secret)
    return build_app(Projects(lambda: [spec], lambda _s: rt), auth_, name=spec.name)


def create_workspace_app(root: str) -> FastAPI:
    """Every project of a workspace (trustflow serve --workspace DIR); folders added later are picked up."""
    from trustflow import bootstrap

    ws = bootstrap.load_workspace(root)
    auth_ = bootstrap.workspace_auth(ws)

    def build(spec) -> ProjectRuntime:
        try:
            return runtime(spec, bootstrap.project_services(bootstrap.load_workspace(root), spec, auth_))
        except Exception as exc:          # a broken sandbox.yaml turns the project's sessions off, not the project
            return runtime(spec, None, error=f"sessions off: {exc}")

    return build_app(Projects(lambda: bootstrap.load_workspace(root).projects, build), auth_, name=ws.name)


def build_app(projects_: Projects, auth_=None, name: str = "TrustFlow") -> FastAPI:
    @contextlib.asynccontextmanager
    async def lifespan(app: FastAPI):
        task = asyncio.create_task(_expire_sessions(app)) if auth_ else None
        yield
        if task:
            task.cancel()

    app = FastAPI(title="TrustFlow", version="0.1.0.dev0", lifespan=lifespan)
    app.state.projects, app.state.auth, app.state.workspace_name = projects_, auth_, name
    if auth_:
        app.state.cookies = CookieSigner(auth_.cookie_secret)
    app.include_router(auth.router)
    app.include_router(projects.router)
    for module in PROJECT_ROUTERS:
        app.include_router(module.router, prefix="/api/projects/{project}")
        app.include_router(module.router, prefix="/api", include_in_schema=False)     # the default project
    app.include_router(sessions.terminal_router, prefix="/ws/projects/{project}")
    app.include_router(sessions.terminal_router, prefix="/ws")

    @app.get("/{path:path}", include_in_schema=False)
    def ui(path: str):
        if path.split("/", 1)[0] in ("api", "ws"):
            raise HTTPException(404)
        root = UI.resolve()
        if path:
            f = (root / path).resolve()
            if f.is_file() and f.is_relative_to(root):     # built assets; never a file outside ui/
                return FileResponse(f)
        if not (root / "index.html").is_file():
            return HTMLResponse(NOT_BUILT)
        return FileResponse(root / "index.html")

    return app


async def _expire_sessions(app: FastAPI) -> None:
    """Every few seconds: copy running sessions' event logs out of their sandboxes, then stop the expired ones
    (a campaign's expiry is a hard stop)."""
    while True:
        await asyncio.sleep(EXPIRY_CHECK_SECONDS)
        for p in app.state.projects.all():
            if p.validation is None:
                continue
            try:
                await asyncio.to_thread(p.validation.sessions.record_events)   # the log survives the container
                for s in await asyncio.to_thread(p.validation.sessions.expire):
                    p.terminals.close(s.id)
            except Exception:
                pass
