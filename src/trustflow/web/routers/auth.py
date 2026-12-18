"""Login and who am I. Accounts are team.yaml members; the AccountStore checks the password (OIDC later)."""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel

from trustflow.contracts.validation import Member
from trustflow.web.security import COOKIE, TTL_SECONDS, auth, current_member

router = APIRouter(prefix="/api", tags=["auth"])


class Login(BaseModel):
    member: str
    password: str


def _me(m: Member) -> dict:
    return {"member": m.id, "name": m.name, "kind": m.kind, "roles": list(m.roles)}


@router.post("/login")
def login(body: Login, request: Request, response: Response):
    svc = auth(request.app)
    if svc is None:
        raise HTTPException(404, "logins are not enabled on this server")
    m = svc.team.get(body.member)
    if not svc.accounts.verify(body.member, body.password) or m is None or m.kind != "human":
        raise HTTPException(401, "wrong member or password")
    response.set_cookie(COOKIE, request.app.state.cookies.issue(m.id), max_age=TTL_SECONDS, httponly=True,
                        samesite="strict", secure=request.url.scheme == "https", path="/")
    return _me(m)


@router.post("/logout")
def logout(response: Response):
    response.delete_cookie(COOKIE, path="/")
    return {"ok": True}


@router.get("/me")
def me(m: Annotated[Member, Depends(current_member)]):
    return _me(m)
