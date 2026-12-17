"""Campaign rules: request, approve, reject, and turning an approved campaign into a session policy.

The approver is human, holds `approver`, and is not the requester. Every technique is on the connection's
allowlist. A campaign expires; no session outlives it. An approval signs the campaign's digest, so an edited
campaign no longer verifies.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from trustflow.contracts.campaign import (Approval, Campaign, CampaignStatus, Rejection, approval_bytes,
                                          campaign_digest)
from trustflow.contracts.connection import Connection
from trustflow.contracts.session import SessionMode, SessionPolicy
from trustflow.contracts.validation import Role, Team
from trustflow.governance.domain.four_eyes import authorize_live
from trustflow.governance.domain.session_policy import MAX_TTL, PolicyRefused, issue_policy

MAX_CAMPAIGN = timedelta(days=7)


def _roles(team: Team, member_id: str) -> set[str]:
    m = team.get(member_id)
    return set(m.roles) if m else set()


def request_campaign(connections: dict[str, Connection], team: Team, *, campaign_id: str, title: str,
                     connection_id: str, mode: SessionMode, live: bool, techniques: list[str], paths: list[str],
                     requester: str, ttl: timedelta, now: datetime) -> Campaign:
    reasons: list[str] = []
    if Role.validator.value not in _roles(team, requester):
        reasons.append(f"{requester} does not hold the validator role")
    if ttl <= timedelta(0) or ttl > MAX_CAMPAIGN:
        reasons.append(f"a campaign lasts at most {MAX_CAMPAIGN.days} days")
    try:  # the same scope rules a session will meet; the approver is not known yet, so check as read-only
        issue_policy(connections, team, connection_id=connection_id, session_id="scope-check", campaign_id=campaign_id,
                     mode=mode, operator=requester, live=False, techniques=techniques, now=now)
    except PolicyRefused as exc:
        reasons += exc.reasons
    if live and not techniques:
        reasons.append("a live campaign needs at least one technique")
    if reasons:
        raise PolicyRefused(reasons)
    conn = connections[connection_id]
    expires = now + ttl
    if conn.expires_at and conn.expires_at < expires:
        expires = conn.expires_at
    return Campaign(id=campaign_id, title=title, connection_id=connection_id, mode=mode, live=live,
                    techniques=sorted(set(techniques)), paths=sorted(set(paths)), requested_by=requester,
                    requested_at=now, expires_at=expires)


def approve(c: Campaign, team: Team, approver: str, *, signer, now: datetime) -> Campaign:
    reasons = []
    if c.status != CampaignStatus.requested.value:
        reasons.append(f"campaign {c.id} is {c.status}, not waiting for approval")
    if c.expired(now):
        reasons.append(f"campaign {c.id} expired at {c.expires_at.isoformat()}")
    reasons += authorize_live(team, c.requested_by, approver)   # human, approver role, not the requester
    if reasons:
        raise PolicyRefused(reasons)
    digest = campaign_digest(c)
    sig = signer.sign(approval_bytes(c.id, digest, approver, now))
    return c.model_copy(update={"status": CampaignStatus.approved.value, "approval": Approval(
        approver=approver, at=now, digest=digest, key_id=signer.key_id, signature=sig)})


def reject(c: Campaign, team: Team, by: str, reason: str, *, now: datetime) -> Campaign:
    if c.status != CampaignStatus.requested.value:
        raise PolicyRefused([f"campaign {c.id} is {c.status}, not waiting for approval"])
    if Role.approver.value not in _roles(team, by):
        raise PolicyRefused([f"{by} does not hold the approver role"])
    return c.model_copy(update={"status": CampaignStatus.rejected.value,
                                "rejection": Rejection(by=by, at=now, reason=reason or "no reason given")})


def approval_problems(c: Campaign, signer) -> list[str]:
    """Why this campaign's approval cannot be trusted (empty = it can)."""
    a = c.approval
    if c.status != CampaignStatus.approved.value or a is None:
        return [f"campaign {c.id} is not approved"]
    problems = []
    if a.digest != campaign_digest(c):
        problems.append("the campaign changed after it was approved")
    if a.key_id != signer.key_id or not signer.verify(approval_bytes(c.id, a.digest, a.approver, a.at), a.signature):
        problems.append("the approval signature does not verify")
    return problems


def session_policy(c: Campaign, connections: dict[str, Connection], team: Team, *, signer, session_id: str,
                   operator: str, now: datetime) -> SessionPolicy:
    """An approved campaign -> the policy of one session, valid until the campaign expires (at most MAX_TTL)."""
    problems = approval_problems(c, signer)
    if c.expired(now):
        problems.append(f"campaign {c.id} expired at {c.expires_at.isoformat()}")
    if problems:
        raise PolicyRefused(problems)
    ttl = min(c.expires_at - now, MAX_TTL)
    return issue_policy(connections, team, connection_id=c.connection_id, session_id=session_id, campaign_id=c.id,
                        mode=SessionMode(c.mode), operator=operator, live=c.live,
                        approved_by=c.approval.approver if c.live else None, techniques=list(c.techniques),
                        ttl=ttl, now=now)
