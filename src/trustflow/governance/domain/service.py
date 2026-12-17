"""The governance facade's behaviour, over its ports: campaigns, approvals, session policies."""
from __future__ import annotations

import secrets
from collections.abc import Callable
from datetime import datetime, timedelta, timezone

from trustflow.contracts.campaign import Campaign
from trustflow.contracts.connection import Connection
from trustflow.contracts.session import SessionMode, SignedPolicy, canonical_bytes
from trustflow.contracts.validation import Team
from trustflow.governance.domain import campaigns as rules
from trustflow.governance.domain.session_policy import PolicyRefused
from trustflow.governance.ports import CampaignRepository, Signer


class NotFound(LookupError):
    pass


class Governance:
    def __init__(self, connections: dict[str, Connection], team: Team, campaigns: CampaignRepository,
                 signer: Signer, now: Callable[[], datetime] = lambda: datetime.now(timezone.utc)):
        self.connections, self.team, self.repo, self.signer, self.now = connections, team, campaigns, signer, now

    def campaigns(self) -> list[Campaign]:
        return sorted(self.repo.list(), key=lambda c: c.requested_at, reverse=True)

    def campaign(self, campaign_id: str) -> Campaign:
        c = self.repo.get(campaign_id)
        if c is None:
            raise NotFound(f"no campaign {campaign_id}")
        return c

    def request_campaign(self, *, title: str, connection_id: str, mode: SessionMode, live: bool,
                         techniques: list[str], paths: list[str], requester: str,
                         ttl: timedelta = timedelta(days=1)) -> Campaign:
        now = self.now()
        cid = f"c-{now.strftime('%Y%m%d')}-{secrets.token_hex(3)}"
        c = rules.request_campaign(self.connections, self.team, campaign_id=cid, title=title,
                                   connection_id=connection_id, mode=mode, live=live, techniques=techniques,
                                   paths=paths, requester=requester, ttl=ttl, now=now)
        self.repo.save(c)
        return c

    def approve(self, campaign_id: str, approver: str) -> Campaign:
        c = rules.approve(self.campaign(campaign_id), self.team, approver, signer=self.signer, now=self.now())
        self.repo.save(c)
        return c

    def reject(self, campaign_id: str, by: str, reason: str) -> Campaign:
        c = rules.reject(self.campaign(campaign_id), self.team, by, reason, now=self.now())
        self.repo.save(c)
        return c

    def approval_problems(self, campaign_id: str) -> list[str]:
        return rules.approval_problems(self.campaign(campaign_id), self.signer)

    def session_policy(self, campaign_id: str, *, session_id: str, operator: str) -> SignedPolicy:
        """The signed policy a sandbox enforces. Refused unless the campaign is approved, unaltered and in date."""
        policy = rules.session_policy(self.campaign(campaign_id), self.connections, self.team, signer=self.signer,
                                      session_id=session_id, operator=operator, now=self.now())
        return SignedPolicy(policy=policy, key_id=self.signer.key_id,
                            signature=self.signer.sign(canonical_bytes(policy)))


__all__ = ["Governance", "NotFound", "PolicyRefused"]
