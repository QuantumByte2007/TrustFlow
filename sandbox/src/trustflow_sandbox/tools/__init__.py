"""The tool catalog (docs/design/03-validation-sandbox.md, section 3). Adding a tool = one class in this package."""
from __future__ import annotations

from trustflow_sandbox.tools.attack import AttackResolve
from trustflow_sandbox.tools.base import Tool, ToolContext, ToolResult
from trustflow_sandbox.tools.kubectl import KubectlGet
from trustflow_sandbox.tools.kubescape import KubescapeScan
from trustflow_sandbox.tools.session import AgentNote, SessionStatus
from trustflow_sandbox.tools.stratus import (StratusCleanup, StratusDetonate, StratusList, StratusShow,
                                             StratusWarmup)


def catalog() -> list[Tool]:
    return [SessionStatus(), AttackResolve(), StratusList(), StratusShow(), StratusWarmup(), StratusDetonate(),
            StratusCleanup(), KubescapeScan(), KubectlGet(), AgentNote()]


__all__ = ["Tool", "ToolContext", "ToolResult", "catalog"]
