"""Issue the policy of one validation session (ADR 0006): what its sandbox may do, and until when.

Every rule that already guards validation applies here once, at issue time: the connection must be a validation
sandbox in date, every technique must be in its allowlist, and a live session needs a second, human approver.
The sandbox then enforces the policy on every tool call; it never sees the connection or the team.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from trustflow.contracts.connection import Connection
from trustflow.contracts.session import SessionMode, SessionPolicy
from trustflow.contracts.validation import Team
from trustflow.governance.domain.four_eyes import authorize_live
from trustflow.governance.domain.scope import Action, Operation, check

MAX_TTL = timedelta(hours=8)


class PolicyRefused(ValueError):
    def __init__(self, reasons: list[str]):
        super().__init__("; ".join(reasons))
        self.reasons = reasons


def issue_policy(connections: dict[str, Connection], team: Team, *, connection_id: str, session_id: str,
                 campaign_id: str, mode: SessionMode, operator: str, live: bool, approved_by: str | None = None,
                 techniques: list[str] | None = None, checks: list[str] | None = None,
                 ttl: timedelta = timedelta(hours=1), now: datetime | None = None) -> SessionPolicy:
    now = now or datetime.now(timezone.utc)
    conn = connections.get(connection_id)
    if conn is None:
        raise PolicyRefused([f"unknown connection {connection_id}"])
    reasons: list[str] = []
    if team.get(operator) is None:
        reasons.append(f"operator {operator} is not in team.yaml")
    if ttl <= timedelta(0) or ttl > MAX_TTL:
        reasons.append(f"a session lasts between 1 second and {MAX_TTL}")
    if live:
        reasons += authorize_live(team, operator, approved_by)
    techniques = list(conn.scope.techniques if techniques is None else techniques)
    target = conn.scope.clusters[0] if conn.scope.clusters else None
    if live and not techniques:
        reasons.append("a live session needs at least one technique")
    actions = [Action(connection_id=connection_id, operation=Operation.validate, technique=t, cluster=target,
                      dry_run=not live, run_approved_by=approved_by) for t in techniques]
    if not techniques:  # a read-only session (scans, lookups): the connection must still be in date and in scope
        actions = [Action(connection_id=connection_id, operation=Operation.collect, cluster=target)]
    for action in actions:
        d = check(action, connections, now)
        if not d.allow:
            reasons += [r for r in d.reasons if r not in reasons]
    if reasons:
        raise PolicyRefused(reasons)
    expires = now + ttl
    if conn.expires_at and conn.expires_at < expires:
        expires = conn.expires_at
    return SessionPolicy(session_id=session_id, campaign_id=campaign_id, connection_id=connection_id, mode=mode,
                         operator=operator, approved_by=approved_by, live=live, techniques=techniques,
                         namespaces=conn.scope.namespaces or ["*"], exclude_namespaces=conn.scope.exclude_namespaces,
                         checks=list(checks or []), issued_at=now, expires_at=expires)
