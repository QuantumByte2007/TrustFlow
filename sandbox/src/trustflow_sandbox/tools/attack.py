"""Resolve an ATT&CK technique id (as a technician types it) to the Stratus techniques this session allows."""
from __future__ import annotations

from typing import ClassVar

from pydantic import Field

from trustflow_sandbox.tools.base import Args, BaseTool, ToolContext, ToolResult


class AttackArgs(Args):
    attack_id: str = Field(pattern=r"^[Tt]\d{4}(\.\d{3})?$", description="ATT&CK technique id, e.g. T1611")


def matches(attack_id: str, mapped: list[str]) -> bool:
    """T1098 matches T1098 and its sub-techniques (T1098.006); T1098.006 matches only itself."""
    a = attack_id.upper()
    return any(m == a or m.startswith(a + ".") for m in mapped)


class AttackResolve(BaseTool):
    name = "attack_resolve"
    description = "Which Stratus techniques implement an ATT&CK technique id, split into allowed and not allowed here."
    args: ClassVar[type[Args]] = AttackArgs

    async def run(self, args: AttackArgs, ctx: ToolContext) -> ToolResult:
        found = [t for t, ids in ctx.attack_map.items() if matches(args.attack_id, ids)]
        allowed = [t for t in found if t in ctx.policy.techniques]
        refused = [t for t in found if t not in ctx.policy.techniques]
        if not found:
            summary = f"{args.attack_id.upper()} has no Kubernetes technique in this image"
        else:
            summary = f"{args.attack_id.upper()}: {len(allowed)} allowed, {len(refused)} not allowed in this session"
        return ToolResult(ok=True, summary=summary, data={"attackId": args.attack_id.upper(), "allowed": allowed,
                                                          "notAllowed": refused,
                                                          "sessionTechniques": ctx.policy.techniques})
