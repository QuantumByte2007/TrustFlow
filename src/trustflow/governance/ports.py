"""What governance needs from the outside world (ADR 0005). Adapters in adapters/, wired in bootstrap.py."""
from __future__ import annotations

from typing import Protocol

from trustflow.contracts.campaign import Campaign


class Signer(Protocol):
    """Core's signing key (Ed25519 file today, a KMS later)."""

    key_id: str

    def sign(self, data: bytes) -> str: ...            # base64 signature

    def verify(self, data: bytes, signature: str) -> bool: ...


class CampaignRepository(Protocol):
    def get(self, campaign_id: str) -> Campaign | None: ...

    def list(self) -> list[Campaign]: ...

    def save(self, campaign: Campaign) -> None: ...


class AccountStore(Protocol):
    """Who may log in, and how they prove it. Local password hashes today; OIDC later (same member ids)."""

    def verify(self, member_id: str, password: str) -> bool: ...
