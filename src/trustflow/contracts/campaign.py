"""Validation campaigns: what a validator asks to test, and the approval a second, human approver signs (ADR 0006).

An approval covers exactly the campaign it was given for: it carries the digest of the request, so a campaign
edited after approval no longer verifies and cannot start a session.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from enum import Enum

from pydantic import BaseModel, ConfigDict, Field

from trustflow.contracts.session import SessionMode

SCHEMA = "trustflow.io/v1alpha1"


class _M(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="forbid", use_enum_values=True)


class CampaignStatus(str, Enum):
    requested = "requested"
    approved = "approved"
    rejected = "rejected"


class Approval(_M):
    approver: str
    at: datetime
    digest: str = Field(description="sha256 of the campaign request it approves")
    key_id: str = Field(alias="keyId")
    signature: str = Field(description="core's Ed25519 signature of approval_bytes()")


class Rejection(_M):
    by: str
    at: datetime
    reason: str


class Campaign(_M):
    schema_version: str = Field(default=SCHEMA, alias="schemaVersion")
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{2,80}$")
    title: str = Field(min_length=3, max_length=200)
    connection_id: str = Field(alias="connectionId")
    mode: SessionMode
    live: bool
    techniques: list[str] = Field(default_factory=list)
    paths: list[str] = Field(default_factory=list, description="attack paths (labels) the campaign sets out to prove")
    requested_by: str = Field(alias="requestedBy")
    requested_at: datetime = Field(alias="requestedAt")
    expires_at: datetime = Field(alias="expiresAt")
    status: CampaignStatus = CampaignStatus.requested
    approval: Approval | None = None
    rejection: Rejection | None = None

    def expired(self, now: datetime | None = None) -> bool:
        return (now or datetime.now(timezone.utc)) >= self.expires_at


_REQUEST_FIELDS = ("id", "title", "connection_id", "mode", "live", "techniques", "paths", "requested_by",
                   "requested_at", "expires_at")


def campaign_digest(c: Campaign) -> str:
    """Digest of what was requested: everything but status, approval and rejection."""
    body = c.model_dump(mode="json", by_alias=True, include=set(_REQUEST_FIELDS))
    return "sha256:" + hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def approval_bytes(campaign_id: str, digest: str, approver: str, at: datetime) -> bytes:
    """The exact bytes an approval signs."""
    return json.dumps({"campaign": campaign_id, "digest": digest, "approver": approver, "at": at.isoformat()},
                      sort_keys=True, separators=(",", ":")).encode()
