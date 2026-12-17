"""Evidence schema: proof attached to an edge (ADR 0001).

Secret values never appear here. Use `SecretFingerprint` (name, length, SHA-256 prefix).
"""
from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from enum import Enum

from pydantic import BaseModel, ConfigDict, Field


class Verdict(str, Enum):
    holds = "holds"          # pass condition met: the edge exists
    blocked = "blocked"      # pass condition not met: the edge did not hold
    error = "error"          # the test itself failed; no conclusion


class SecretFingerprint(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="forbid")
    name: str
    length: int
    sha256_prefix: str = Field(alias="sha256Prefix", min_length=12, max_length=12)

    @classmethod
    def of(cls, name: str, value: str) -> "SecretFingerprint":
        return cls(name=name, length=len(value), sha256Prefix=hashlib.sha256(value.encode()).hexdigest()[:12])


class Evidence(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="forbid", use_enum_values=True)
    id: str
    edge_id: str = Field(alias="edgeId")
    connection_id: str = Field(alias="connectionId", description="Connection the action ran through")
    action: str = Field(description="Command or API call, as run (no secret values)")
    target: str
    dry_run: bool = Field(alias="dryRun")
    pass_condition: str = Field(alias="passCondition", description="The coded condition that decides the verdict")
    verdict: Verdict
    detected: bool | None = Field(default=None, description="Did a detection fire within the window?")
    output_excerpt: str = Field(default="", alias="outputExcerpt", max_length=4000)
    secrets: list[SecretFingerprint] = Field(default_factory=list)
    approved_by: str | None = Field(default=None, alias="approvedBy")
    at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
