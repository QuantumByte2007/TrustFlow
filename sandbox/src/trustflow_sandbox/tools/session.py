"""The session itself: who, what, how long, and what is still warm in the cluster."""
from __future__ import annotations

from typing import ClassVar

from pydantic import Field

from trustflow.contracts.session import SessionMode
from trustflow_sandbox.tools.base import Args, BaseTool, NoArgs, ToolContext, ToolResult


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


class NoteArgs(Args):
    text: str = Field(min_length=1, max_length=400, description="one or two sentences: what comes next and why")


class AgentNote(BaseTool):
    """The agent's reasoning, in the log the technician watches. It changes nothing and reaches no cluster."""

    name = "agent_note"
    description = "Write a short note in the session log for the people watching: what you do next and why."
    args = NoteArgs
    note: ClassVar[bool] = True     # the pipeline records it as an agent.note event, not as a tool call

    def available(self, policy) -> bool:
        return policy.mode == SessionMode.agentic.value

    async def run(self, args: NoteArgs, ctx: ToolContext) -> ToolResult:
        return ToolResult(ok=True, summary=args.text)
