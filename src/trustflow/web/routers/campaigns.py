"""Campaigns: a validator requests, a different human approver approves or rejects (ADR 0006, section 8)."""
from __future__ import annotations

from datetime import timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field
from pydantic.alias_generators import to_camel

from trustflow.contracts import SessionMode
from trustflow.contracts.validation import Member
from trustflow.governance.api import NotFound, PolicyRefused
from trustflow.web.security import current_member, services

router = APIRouter(prefix="/api", tags=["campaigns"])
Me = Annotated[Member, Depends(current_member)]


class CampaignRequest(BaseModel):
    model_config = ConfigDict(alias_generator=to_camel, populate_by_name=True, extra="forbid")
    title: str = Field(min_length=3, max_length=200)
    connection_id: str
    mode: SessionMode
    live: bool = False
    techniques: list[str] = Field(default_factory=list, max_length=50)
    paths: list[str] = Field(default_factory=list, max_length=50)
    ttl_hours: int = Field(default=24, ge=1, le=168)


class Reject(BaseModel):
    reason: str = Field(default="", max_length=500)


def _out(gov, c) -> dict:
    d = c.model_dump(mode="json", by_alias=True)
    d["approvalProblems"] = gov.approval_problems(c.id) if c.status == "approved" else []
    return d


def _refused(exc: PolicyRefused) -> HTTPException:
    return HTTPException(422, {"refused": exc.reasons})


@router.get("/campaigns")
def campaigns(request: Request, me: Me):
    gov = services(request).governance
    return [_out(gov, c) for c in gov.campaigns()]


@router.post("/campaigns")
def request_campaign(body: CampaignRequest, request: Request, me: Me):
    gov = services(request).governance
    try:
        c = gov.request_campaign(title=body.title, connection_id=body.connection_id, mode=body.mode, live=body.live,
                                 techniques=body.techniques, paths=body.paths, requester=me.id,
                                 ttl=timedelta(hours=body.ttl_hours))
    except PolicyRefused as exc:
        raise _refused(exc)
    return _out(gov, c)


@router.post("/campaigns/{campaign_id}/approve")
def approve(campaign_id: str, request: Request, me: Me):
    gov = services(request).governance
    try:
        return _out(gov, gov.approve(campaign_id, me.id))
    except NotFound as exc:
        raise HTTPException(404, str(exc))
    except PolicyRefused as exc:
        raise _refused(exc)


@router.post("/campaigns/{campaign_id}/reject")
def reject(campaign_id: str, body: Reject, request: Request, me: Me):
    gov = services(request).governance
    try:
        return _out(gov, gov.reject(campaign_id, me.id, body.reason))
    except NotFound as exc:
        raise HTTPException(404, str(exc))
    except PolicyRefused as exc:
        raise _refused(exc)
