"""TrustFlow API and web UI.

Run:  trustflow serve --graph fixtures/safeops/graph.yaml --connections fixtures/safeops/connections.yaml
With validation sessions (login, campaigns, sandboxes): add --team, --users, --state, --key and --sandbox.

The app is assembled here and nothing else happens here: routers/ hold the endpoints (one per core module),
dto.py the JSON contract, mappers.py the domain-to-DTO mapping, workspace.py the loaded project and its reload,
terminal.py the terminal gateway, security.py the login cookie.

The UI is a React app (frontend/, built with `npm run build` into web/ui/). Any path that is not /api or /ws gets
its index.html, so the app's own routes (/paths/..., /graph) work on reload.
"""
from __future__ import annotations

import asyncio
import contextlib
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, HTMLResponse

from trustflow.web.routers import auth, campaigns, details, exposure, findings, governance, sessions, validation
from trustflow.web.security import CookieSigner
from trustflow.web.terminal import TerminalHub
from trustflow.web.session_evidence import SessionEvidence
from trustflow.web.workspace import Workspace

UI = Path(__file__).parent / "ui"
NOT_BUILT = """<!doctype html><html><head><meta charset="utf-8"><title>TrustFlow</title></head>
<body style="font-family:sans-serif;max-width:40rem;margin:4rem auto;line-height:1.5">
<h1>TrustFlow: the web UI is not built</h1>
<p>The API is up (<a href="/docs">/docs</a>). To build the UI once, with Node 20 or newer:</p>
<pre>npm --prefix frontend ci
npm --prefix frontend run build</pre>
<p>Then reload this page.</p></body></html>"""
EXPIRY_CHECK_SECONDS = 15


def create_app(graph_path: str, connections_path: str, snapshots_dir: str | None = None,
               validation_services=None) -> FastAPI:
    @contextlib.asynccontextmanager
    async def lifespan(app: FastAPI):
        task = asyncio.create_task(_expire_sessions(app)) if validation_services else None
        yield
        if task:
            task.cancel()

    app = FastAPI(title="TrustFlow", version="0.1.0.dev0", lifespan=lifespan)
    overlay = SessionEvidence(validation_services) if validation_services else None
    app.state.workspace = Workspace(graph_path, connections_path, snapshots_dir, overlay=overlay)
    app.state.validation = validation_services
    if validation_services:
        app.state.cookies = CookieSigner(validation_services.cookie_secret)
        app.state.terminals = TerminalHub(validation_services.sessions)
    for module in (exposure, details, governance, validation, findings, auth, campaigns, sessions):
        app.include_router(module.router)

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
        try:
            await asyncio.to_thread(app.state.validation.sessions.record_events)   # the log survives the container
            for s in await asyncio.to_thread(app.state.validation.sessions.expire):
                app.state.terminals.close(s.id)
        except Exception:
            pass
