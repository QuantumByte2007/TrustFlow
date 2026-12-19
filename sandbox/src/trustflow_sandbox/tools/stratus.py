"""Stratus Red Team: list, show, warm up, detonate and clean up the session's allowed Kubernetes techniques."""
from __future__ import annotations

import re
from typing import ClassVar

from pydantic import Field

from trustflow.contracts.session import SessionPolicy
from trustflow_sandbox.tools.base import Args, BaseTool, NoArgs, ToolContext, ToolResult

STRATUS = "stratus"
TIMEOUT = 300
TECHNIQUE = r"^k8s\.[a-z-]+\.[a-z0-9-]+$"
# What a refusal by the cluster looks like: RBAC, Pod Security admission, an admission webhook.
_BLOCKED = re.compile(r"forbidden|is not allowed|cannot (create|get|list)|violates PodSecurity|admission webhook"
                      r"|denied the request|Unauthorized", re.I)


def verdict_of(exit_code: int | None, output: str) -> str:
    """The coded pass condition of a detonation: it ran = the step holds; the cluster refused it = blocked."""
    if exit_code == 0:
        return "holds"
    return "blocked" if _BLOCKED.search(output) else "error"


class TechniqueArgs(Args):
    technique: str = Field(pattern=TECHNIQUE, description="Stratus technique id, e.g. k8s.privilege-escalation.privileged-pod")


class _TechniqueTool(BaseTool):
    args: ClassVar[type[Args]] = TechniqueArgs

    def available(self, policy: SessionPolicy) -> bool:
        return bool(policy.techniques)

    def scope(self, args: TechniqueArgs, policy: SessionPolicy) -> list[str]:
        if args.technique not in policy.techniques:
            return [f"technique {args.technique} is not allowed in this session "
                    f"(allowed: {', '.join(policy.techniques) or 'none'})"]
        return []


class StratusList(BaseTool):
    name = "stratus_list"
    description = "List the Stratus techniques this session allows, with their ATT&CK ids."
    args = NoArgs

    def available(self, policy: SessionPolicy) -> bool:
        return bool(policy.techniques)

    async def run(self, args: NoArgs, ctx: ToolContext) -> ToolResult:
        rows = [{"technique": t, "attack": ctx.attack_map.get(t, []), "warm": t in ctx.state.warm}
                for t in ctx.policy.techniques]
        return ToolResult(ok=True, summary=f"{len(rows)} techniques allowed", data={"techniques": rows})


class StratusShow(_TechniqueTool):
    name = "stratus_show"
    description = "Describe a technique: what it does, what warm-up creates, how it is cleaned up."

    async def run(self, args: TechniqueArgs, ctx: ToolContext) -> ToolResult:
        r = await ctx.runner.run([STRATUS, "show", args.technique], timeout=60)
        return ToolResult(ok=r.exit_code == 0, summary=f"{args.technique}", output=r.output,
                          data={"attack": ctx.attack_map.get(args.technique, [])})


class StratusWarmup(_TechniqueTool):
    name = "stratus_warmup"
    description = "Create the technique's prerequisites in the sandbox cluster (changes the cluster)."
    live = True

    async def run(self, args: TechniqueArgs, ctx: ToolContext) -> ToolResult:
        ctx.state.warm.add(args.technique)
        ctx.state.save()
        r = await ctx.runner.run([STRATUS, "warmup", args.technique], timeout=TIMEOUT, on_line=ctx.on_line)
        if r.exit_code != 0:      # Stratus destroys what it created when warm-up fails
            ctx.state.warm.discard(args.technique)
            ctx.state.save()
        return ToolResult(ok=r.exit_code == 0, output=r.output, data={"exitCode": r.exit_code, "seconds": r.seconds},
                          summary=f"warm-up of {args.technique} " + ("done" if r.exit_code == 0 else "failed"))


class StratusDetonate(_TechniqueTool):
    name = "stratus_detonate"
    description = ("Run the technique against the sandbox cluster and report whether it holds (the cluster let it "
                   "happen) or is blocked (the cluster refused it). Warms up first if needed. Changes the cluster.")
    live = True

    async def run(self, args: TechniqueArgs, ctx: ToolContext) -> ToolResult:
        ctx.state.warm.add(args.technique)
        ctx.state.save()
        r = await ctx.runner.run([STRATUS, "detonate", args.technique], timeout=TIMEOUT, on_line=ctx.on_line)
        verdict = "error" if r.timed_out else verdict_of(r.exit_code, r.output)
        return ToolResult(ok=verdict != "error", verdict=verdict, output=r.output,
                          data={"exitCode": r.exit_code, "seconds": r.seconds, "timedOut": r.timed_out,
                                "attack": ctx.attack_map.get(args.technique, []),
                                "passCondition": "stratus detonate exits 0; a refusal by RBAC or admission = blocked"},
                          summary=f"{args.technique}: {verdict}")


class CleanupArgs(Args):
    technique: str = Field(description="Stratus technique id, or 'all' for every technique this session warmed up",
                           pattern=TECHNIQUE + "|^all$")


STATUS_ROW = re.compile(r"(k8s\.[\w.-]+)\s*\|.*\|\s*(WARM|DETONATED)\s*\|?\s*$", re.MULTILINE)


async def _not_cold(ctx: ToolContext) -> set[str]:
    """Techniques Stratus itself holds as warm or detonated: those `tf` started, and those the operator ran by hand
    in the shell (both share the session's Stratus state). Cleanup reverts them all."""
    r = await ctx.runner.run([STRATUS, "status"], timeout=60)
    return {t for t, _ in STATUS_ROW.findall(r.output)} if r.exit_code == 0 else set()


class StratusCleanup(BaseTool):
    name = "stratus_cleanup"
    description = "Remove what warm-up and detonation created. Runs even after Stop or expiry."
    args = CleanupArgs
    live = True
    cleanup = True

    def available(self, policy: SessionPolicy) -> bool:
        return bool(policy.techniques)

    def scope(self, args: CleanupArgs, policy: SessionPolicy) -> list[str]:
        if args.technique != "all" and args.technique not in policy.techniques:
            return [f"technique {args.technique} is not allowed in this session"]
        return []

    async def run(self, args: CleanupArgs, ctx: ToolContext) -> ToolResult:
        targets = sorted(ctx.state.warm | await _not_cold(ctx)) if args.technique == "all" else [args.technique]
        failed, outputs = [], []
        for t in targets:
            r = await ctx.runner.run([STRATUS, "cleanup", t], timeout=TIMEOUT, on_line=ctx.on_line)
            outputs.append(r.output)
            already_clean = "already COLD" in r.output
            if r.exit_code == 0 or already_clean:
                ctx.state.warm.discard(t)
            else:
                failed.append(t)
        ctx.state.save()
        summary = ("nothing to clean up" if not targets else
                   f"cleaned up {len(targets) - len(failed)} of {len(targets)}" +
                   (f"; FAILED: {', '.join(failed)} (needs attention)" if failed else ""))
        return ToolResult(ok=not failed, summary=summary, output="\n".join(outputs),
                          data={"cleaned": [t for t in targets if t not in failed], "failed": failed})
