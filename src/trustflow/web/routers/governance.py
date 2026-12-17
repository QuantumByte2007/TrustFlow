"""Governance views: the connections in scope, and the scope checker."""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends

from trustflow.governance.api import Action, Decision, check_scope, describe_auth
from trustflow.web.routers.deps import state
from trustflow.web.workspace import ProjectState

router = APIRouter(prefix="/api", tags=["governance"])
State = Annotated[ProjectState, Depends(state)]


@router.get("/connections")
def connections(s: State):
    """The connection contract as published (connection.schema.json), minus credentials, plus how auth works."""
    return [{**c.model_dump(by_alias=True, mode="json", exclude={"auth"}), "authMethod": c.auth.method,
             "authDescription": describe_auth(c)} for c in s.connections.values()]


@router.post("/scope/check", response_model=Decision)
def scope_check(action: Action, s: State):
    return check_scope(action, s.connections)
