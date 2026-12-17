"""The scope guard: plain code that decides whether a tool call may run. An agent can ask; only this decides.

Order: session active (not stopped, not expired) -> tool allowed -> arguments valid -> arguments in scope.
Cleanup tools skip the first check: a stopped or expired session must still be able to undo what it did.
"""
from __future__ import annotations

from collections.abc import Callable
from datetime import datetime

from pydantic import ValidationError

from trustflow.contracts.session import SessionPolicy
from trustflow_sandbox.state import SessionState
from trustflow_sandbox.tools.base import Args, Tool


class ScopeGuard:
    def __init__(self, policy: SessionPolicy, state: SessionState, now: Callable[[], datetime]):
        self.policy, self.state, self.now = policy, state, now

    def listed(self, tool: Tool) -> bool:
        """Visible to the caller at all. The agent cannot call what it cannot see."""
        p = self.policy
        return ((p.tools is None or tool.name in p.tools) and (p.live or not tool.live) and tool.available(p))

    def check(self, tool: Tool | None, name: str, raw_args: dict) -> tuple[Args | None, list[str]]:
        """Parsed arguments, and the reasons to refuse (empty = run it)."""
        if tool is None or not self.listed(tool):
            return None, [f"tool {name} is not available in this session"]
        if not tool.cleanup:
            if self.state.stopped:
                return None, ["the session was stopped: only cleanup and status run now"]
            if self.policy.expired(self.now()):
                return None, [f"the session expired at {self.policy.expires_at.isoformat()}: only cleanup and status run now"]
        try:
            args = tool.args.model_validate(raw_args or {})
        except ValidationError as exc:
            return None, [f"invalid arguments: {e['loc'][0] if e['loc'] else 'input'}: {e['msg']}" for e in exc.errors()]
        return args, tool.scope(args, self.policy)
