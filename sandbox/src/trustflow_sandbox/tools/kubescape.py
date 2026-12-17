"""Kubescape scan of the sandbox cluster, within the session's namespaces. The report stays in the session's
work folder (core collects it as evidence and can feed it to `trustflow adapt kubescape`)."""
from __future__ import annotations

import json
from typing import ClassVar

from pydantic import Field

from trustflow.contracts.session import SessionPolicy
from trustflow_sandbox.tools.base import Args, BaseTool, ToolContext, ToolResult

NS = r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$"


class ScanArgs(Args):
    namespaces: list[str] = Field(default_factory=list, max_length=50,
                                  description="namespaces to scan; empty = every namespace the session allows")


class KubescapeScan(BaseTool):
    name = "kubescape_scan"
    description = "Scan the sandbox cluster's configuration with Kubescape and summarise the failed controls. Read-only."
    args: ClassVar[type[Args]] = ScanArgs

    def scope(self, args: ScanArgs, policy: SessionPolicy) -> list[str]:
        bad = [n for n in args.namespaces if not policy.namespace_allowed(n)]
        if not args.namespaces and "*" not in policy.namespaces:
            return ["name the namespaces: this session is limited to " + ", ".join(policy.namespaces)]
        return [f"namespace {n} is out of this session's scope" for n in bad]

    async def run(self, args: ScanArgs, ctx: ToolContext) -> ToolResult:
        reports = ctx.settings.work_dir / "reports"
        reports.mkdir(parents=True, exist_ok=True)
        out = reports / f"kubescape-{ctx.now().strftime('%Y%m%dT%H%M%SZ')}.json"
        # every control (the offline artifacts have no "clusterscan" bundle), so runs are comparable
        argv = ["kubescape", "scan", "framework", "allcontrols", "--format", "json", "--format-version", "v2",
                "--output", str(out)]
        if args.namespaces:
            argv += ["--include-namespaces", ",".join(args.namespaces)]
        elif ctx.policy.exclude_namespaces:
            argv += ["--exclude-namespaces", ",".join(ctx.policy.exclude_namespaces)]
        if ctx.settings.kubescape_artifacts:
            argv += ["--use-artifacts-from", str(ctx.settings.kubescape_artifacts)]
        r = await ctx.runner.run(argv, timeout=900, on_line=ctx.on_line)
        if r.exit_code != 0 or not out.exists():
            return ToolResult(ok=False, summary="kubescape scan failed", output=r.output)
        report = json.loads(out.read_text(encoding="utf-8"))
        failed = sorted({c["controlID"] for res in report.get("results", []) for c in res.get("controls", [])
                         if c.get("status", {}).get("status") == "failed"})
        return ToolResult(ok=True, summary=f"{len(report.get('results', []))} resources scanned, "
                                           f"{len(failed)} controls failed",
                          data={"report": out.name, "failedControls": failed,
                                "resources": len(report.get("results", []))})
