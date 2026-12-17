"""What every tool is, and what it gets to work with."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, ClassVar, Protocol

from pydantic import BaseModel, ConfigDict

from trustflow.contracts.session import SessionPolicy
from trustflow_sandbox.runner import CommandRunner
from trustflow_sandbox.settings import Settings
from trustflow_sandbox.state import SessionState


class Args(BaseModel):
    """Base of every tool's arguments: unknown arguments are refused, not ignored."""

    model_config = ConfigDict(extra="forbid")


class NoArgs(Args):
    pass


@dataclass
class ToolResult:
    ok: bool
    summary: str
    data: dict[str, Any] = field(default_factory=dict)
    verdict: str | None = None      # holds | blocked | error, for tools whose pass condition decides one
    output: str = ""                # raw output (redacted by the pipeline before it leaves)


@dataclass
class ToolContext:
    policy: SessionPolicy
    state: SessionState
    runner: CommandRunner
    settings: Settings
    attack_map: dict[str, list[str]]
    on_line: Callable[[str], None]  # stream one output line to the session's events
    now: Callable[[], datetime]


class Tool(Protocol):
    name: ClassVar[str]
    description: ClassVar[str]
    args: ClassVar[type[Args]]
    live: ClassVar[bool]            # changes the cluster: hidden unless the policy is live
    cleanup: ClassVar[bool]         # still runs after Stop or expiry, so a session can always undo itself

    def available(self, policy: SessionPolicy) -> bool: ...

    def scope(self, args: Args, policy: SessionPolicy) -> list[str]: ...

    async def run(self, args: Args, ctx: ToolContext) -> ToolResult: ...


class BaseTool:
    """Defaults for the Tool protocol: read-only, always available, no argument outside the schema to check."""

    live: ClassVar[bool] = False
    cleanup: ClassVar[bool] = False
    args: ClassVar[type[Args]] = NoArgs

    def available(self, policy: SessionPolicy) -> bool:
        return True

    def scope(self, args: Args, policy: SessionPolicy) -> list[str]:
        return []
