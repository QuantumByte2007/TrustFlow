"""Validation sessions: the policy core signs for one sandbox, and the events the sandbox emits (ADR 0006).

The sandbox trusts nothing but a policy whose Ed25519 signature checks out against core's public key. The bytes
that are signed are `canonical_bytes(policy)`: both sides must compute them the same way, so the function lives
here, in the one package both depend on.
"""
from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from enum import Enum

from pydantic import BaseModel, ConfigDict, Field, field_validator

SCHEMA = "trustflow.io/v1alpha1"


class _M(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="forbid", use_enum_values=True)


class SessionMode(str, Enum):
    agentic = "agentic"    # the validator agent decides the next step; the technician watches and can stop
    manual = "manual"      # the technician types console commands


class SessionPolicy(_M):
    """What one sandbox may do, for how long. Issued by core from the connection's scope and the campaign."""

    schema_version: str = Field(default=SCHEMA, alias="schemaVersion")
    session_id: str = Field(alias="sessionId", pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{2,80}$")
    campaign_id: str = Field(alias="campaignId")
    connection_id: str = Field(alias="connectionId")
    mode: SessionMode
    operator: str = Field(description="team member who runs the session (a human, or the agent's id)")
    approved_by: str | None = Field(default=None, alias="approvedBy", description="second person, for live sessions")
    live: bool = Field(description="may change the sandbox cluster (warm up, detonate, clean up)")
    techniques: list[str] = Field(default_factory=list, description="Stratus technique ids allowed")
    namespaces: list[str] = Field(default_factory=lambda: ["*"])
    exclude_namespaces: list[str] = Field(default_factory=list, alias="excludeNamespaces")
    checks: list[str] = Field(default_factory=list, description="playbook check ids allowed")
    tools: list[str] | None = Field(default=None, description="tool names allowed; None = every tool of the image")
    issued_at: datetime = Field(alias="issuedAt")
    expires_at: datetime = Field(alias="expiresAt")

    @field_validator("issued_at", "expires_at")
    @classmethod
    def _aware(cls, v: datetime) -> datetime:
        if v.tzinfo is None:
            raise ValueError("timestamps must carry a time zone")
        return v

    def expired(self, now: datetime | None = None) -> bool:
        return (now or datetime.now(timezone.utc)) >= self.expires_at

    def namespace_allowed(self, namespace: str) -> bool:
        if namespace in self.exclude_namespaces:
            return False
        return "*" in self.namespaces or namespace in self.namespaces


class SignedPolicy(_M):
    policy: SessionPolicy
    key_id: str = Field(alias="keyId", description="which core key signed it")
    signature: str = Field(description="base64 Ed25519 signature of canonical_bytes(policy)")


def canonical_bytes(policy: SessionPolicy) -> bytes:
    """The exact bytes that are signed: sorted keys, no spaces, aliases, ISO timestamps."""
    return json.dumps(policy.model_dump(mode="json", by_alias=True), sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def key_id(public_pem: bytes) -> str:
    """Short, stable name of a public key, so a sandbox can tell which key a policy claims to be signed with."""
    return "ed25519:" + hashlib.sha256(public_pem).hexdigest()[:16]


class EventType(str, Enum):
    session = "session"          # opened, stopped, closed
    tool_started = "tool.started"
    tool_output = "tool.output"  # one line of output, already redacted
    tool_finished = "tool.finished"
    tool_denied = "tool.denied"  # the scope guard refused the call
    agent_note = "agent.note"    # the agent says what it does next and why (agentic mode only)
    finding = "finding"          # the operator recorded a finding by hand (`tf finding add`, or the web panel)


class ToolEvent(_M):
    """One line of a session's history. The web terminal renders these; the evidence store keeps them."""

    session_id: str = Field(alias="sessionId")
    seq: int = Field(ge=0)
    at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    type: EventType
    tool: str | None = None
    args: dict = Field(default_factory=dict)
    text: str = ""
    verdict: str | None = Field(default=None, description="holds | blocked | error, for tools that decide one")
    attack: list[str] = Field(default_factory=list, description="ATT&CK ids of the technique the tool ran")
    live: bool = False
