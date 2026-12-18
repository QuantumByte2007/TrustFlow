"""The agent runtime's HTTP interface, called by the core only (bearer token, 127.0.0.1)."""
from __future__ import annotations

import hmac

from fastapi import Depends, FastAPI, Header, HTTPException

from trustflow.contracts.agent import AgentRun, AgentStatus
from trustflow_agents.runtime import AgentRuntime


def create_app(runtime: AgentRuntime, token: str) -> FastAPI:
    if len(token) < 32:
        raise ValueError("the runtime token must be at least 32 characters")
    expected = f"Bearer {token}"

    def authorized(authorization: str = Header(default="")) -> None:
        if not hmac.compare_digest(authorization.encode(), expected.encode()):
            raise HTTPException(401, "runtime token required")

    app = FastAPI(title="TrustFlow agent runtime", docs_url=None, redoc_url=None, openapi_url=None,
                  dependencies=[Depends(authorized)])

    @app.get("/health")
    def health() -> dict:
        return {"ok": True, "llm": runtime.llm.name}

    @app.post("/agents/run", status_code=202, response_model=AgentStatus, response_model_by_alias=True)
    def run(body: AgentRun) -> AgentStatus:
        return runtime.start(body)

    @app.post("/agents/{session_id}/cancel", response_model=AgentStatus, response_model_by_alias=True)
    def cancel(session_id: str) -> AgentStatus:
        s = runtime.cancel(session_id)
        if s is None:
            raise HTTPException(404, f"no agent for session {session_id}")
        return s

    @app.get("/agents/{session_id}", response_model=AgentStatus, response_model_by_alias=True)
    def status(session_id: str) -> AgentStatus:
        s = runtime.status(session_id)
        if s is None:
            raise HTTPException(404, f"no agent for session {session_id}")
        return s

    return app
