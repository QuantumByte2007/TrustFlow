"""Read-only kubectl: list objects of a few kinds, by name only. No describe, no -o yaml: nothing secret leaves."""
from __future__ import annotations

from typing import ClassVar, Literal

from pydantic import Field

from trustflow.contracts.session import SessionPolicy
from trustflow_sandbox.tools.base import Args, BaseTool, ToolContext, ToolResult

NAMESPACED = {"pods", "deployments", "daemonsets", "statefulsets", "services", "serviceaccounts", "roles",
              "rolebindings", "networkpolicies"}
CLUSTER = {"namespaces", "nodes", "clusterroles", "clusterrolebindings"}
Kind = Literal["pods", "deployments", "daemonsets", "statefulsets", "services", "serviceaccounts", "roles",
               "rolebindings", "networkpolicies", "namespaces", "nodes", "clusterroles", "clusterrolebindings"]
MAX_NAMES = 200


class GetArgs(Args):
    kind: Kind
    namespace: str | None = Field(default=None, pattern=r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$",
                                  description="namespace for namespaced kinds; omit for all allowed namespaces")


class KubectlGet(BaseTool):
    name = "kubectl_get"
    description = "List the names of objects of one kind (pods, roles, nodes, ...). Read-only."
    args: ClassVar[type[Args]] = GetArgs

    def scope(self, args: GetArgs, policy: SessionPolicy) -> list[str]:
        if args.kind in CLUSTER and args.namespace:
            return [f"{args.kind} are cluster-scoped: drop the namespace"]
        if args.namespace and not policy.namespace_allowed(args.namespace):
            return [f"namespace {args.namespace} is out of this session's scope"]
        if args.kind in NAMESPACED and not args.namespace and "*" not in policy.namespaces:
            return ["name a namespace: this session is limited to " + ", ".join(policy.namespaces)]
        return []

    async def run(self, args: GetArgs, ctx: ToolContext) -> ToolResult:
        if args.kind in NAMESPACED and not args.namespace:
            # every namespace, then keep only those in scope (excluded ones are dropped, not just hidden)
            r = await ctx.runner.run(["kubectl", "get", args.kind, "--all-namespaces", "--no-headers", "-o",
                                      "custom-columns=NS:.metadata.namespace,NAME:.metadata.name"], timeout=60)
            rows = [line.split(None, 1) for line in r.output.splitlines() if line.strip()]
            names = [f"{ns}/{n}" for ns, n in rows if ctx.policy.namespace_allowed(ns)]
        else:
            argv = ["kubectl", "get", args.kind, "-o", "name"] + (["-n", args.namespace] if args.namespace else [])
            r = await ctx.runner.run(argv, timeout=60)
            names = [n for n in r.output.splitlines() if n.strip()]
        if r.exit_code != 0:
            return ToolResult(ok=False, summary=f"kubectl get {args.kind} failed", output=r.output)
        return ToolResult(ok=True, summary=f"{len(names)} {args.kind}",
                          data={"count": len(names), "names": names[:MAX_NAMES], "truncated": len(names) > MAX_NAMES})
