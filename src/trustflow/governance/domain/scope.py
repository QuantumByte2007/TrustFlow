"""Scope enforcement (ADR 0003).

`check()` runs before every collector call and every validation step. It is plain code: an LLM
agent can ask for an action, but only this function decides whether the action may run.
Anything not explicitly in scope is denied.
"""
from __future__ import annotations

import ipaddress
from datetime import datetime, timezone
from enum import Enum

from pydantic import BaseModel, ConfigDict, Field

from trustflow.contracts.connection import Connection, ConnectionMode


class Operation(str, Enum):
    collect = "collect"     # read-only discovery
    validate = "validate"   # run a technique against the target


class Action(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="forbid", use_enum_values=True)
    connection_id: str = Field(alias="connectionId")
    operation: Operation
    account: str | None = None
    region: str | None = None
    cluster: str | None = None
    namespace: str | None = None
    ip: str | None = None
    repo: str | None = None
    technique: str | None = None
    dry_run: bool = Field(default=True, alias="dryRun")
    run_approved_by: str | None = Field(default=None, alias="runApprovedBy")


class Decision(BaseModel):
    allow: bool
    reasons: list[str]


def _in(value: str, allowed: list[str]) -> bool:
    return "*" in allowed or value in allowed


def check(action: Action, connections: dict[str, Connection], now: datetime | None = None) -> Decision:
    now = now or datetime.now(timezone.utc)
    deny: list[str] = []
    conn = connections.get(action.connection_id)
    if conn is None:
        return Decision(allow=False, reasons=[f"unknown connection {action.connection_id}"])
    s = conn.scope

    if conn.expires_at and conn.expires_at <= now:
        deny.append(f"connection {conn.id} expired at {conn.expires_at.isoformat()}")

    if action.operation == Operation.validate.value:
        if conn.mode != ConnectionMode.validation.value:
            deny.append(f"connection {conn.id} is {conn.mode}: validation is not allowed")
        if not conn.sandbox:
            deny.append(f"connection {conn.id} is not a sandbox")
        if not action.technique:
            deny.append("validation needs a technique id")
        elif action.technique not in s.techniques:
            deny.append(f"technique {action.technique} is not in the allowlist")
        if not action.dry_run and not action.run_approved_by:
            deny.append("live step needs a per-run human approval (runApprovedBy)")
    elif action.technique:
        deny.append("collect operations cannot carry a technique")

    if action.account is not None and action.account not in s.accounts:
        deny.append(f"account {action.account} out of scope")
    if action.region is not None and action.region not in s.regions:
        deny.append(f"region {action.region} out of scope")
    if action.cluster is not None and action.cluster not in s.clusters:
        deny.append(f"cluster {action.cluster} out of scope")
    if action.namespace is not None:
        if action.namespace in s.exclude_namespaces:
            deny.append(f"namespace {action.namespace} is excluded")
        elif not _in(action.namespace, s.namespaces):
            deny.append(f"namespace {action.namespace} out of scope")
    if action.repo is not None and action.repo not in s.repos:
        deny.append(f"repo {action.repo} out of scope")
    if action.ip is not None:
        try:
            ip = ipaddress.ip_address(action.ip)
            if not any(ip in ipaddress.ip_network(c, strict=False) for c in s.cidrs):
                deny.append(f"ip {action.ip} outside the allowed CIDRs")
        except ValueError:
            deny.append(f"invalid ip {action.ip}")

    if not any(v is not None for v in (action.account, action.region, action.cluster, action.namespace, action.ip, action.repo)):
        deny.append("action names no target: refusing an unscoped action")

    return Decision(allow=not deny, reasons=deny or ["in scope"])
