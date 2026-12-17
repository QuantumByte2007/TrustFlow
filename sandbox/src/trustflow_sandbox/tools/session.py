"""The session itself: who, what, how long, and what is still warm in the cluster."""
from __future__ import annotations

from trustflow_sandbox.tools.base import BaseTool, NoArgs, ToolContext, ToolResult


class SessionStatus(BaseTool):
    name = "session_status"
    description = "This session's scope, time left, and the techniques still warmed up in the cluster."
    cleanup = True     # Stop must not hide what still needs cleaning

    async def run(self, args: NoArgs, ctx: ToolContext) -> ToolResult:
        p = ctx.policy
        left = max(0, int((p.expires_at - ctx.now()).total_seconds()))
        state = "stopped" if ctx.state.stopped else "expired" if left == 0 else "active"
        return ToolResult(ok=True, summary=f"session {p.session_id} {state}, {left // 60} min left, "
                                           f"{len(ctx.state.warm)} technique(s) warm",
                          data={"session": p.session_id, "campaign": p.campaign_id, "mode": p.mode,
                                "operator": p.operator, "approvedBy": p.approved_by, "live": p.live,
                                "state": state, "secondsLeft": left, "techniques": p.techniques,
                                "namespaces": p.namespaces, "excludeNamespaces": p.exclude_namespaces,
                                "warm": sorted(ctx.state.warm), "calls": ctx.state.calls,
                                "image": ctx.settings.image})
