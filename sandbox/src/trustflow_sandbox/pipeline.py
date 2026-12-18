"""Every tool call, whoever makes it (agent or console), goes through this one pipeline:

    session active? -> tool allowed? -> arguments in scope? -> run with timeout -> redact -> verdict -> events

The MCP server and the console are two doors into it; neither can skip a step.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timezone

from trustflow.contracts.session import EventType, SessionPolicy
from trustflow_sandbox.events import EventLog
from trustflow_sandbox.guard import ScopeGuard
from trustflow_sandbox.redact import redact
from trustflow_sandbox.runner import CommandRunner
from trustflow_sandbox.settings import Settings
from trustflow_sandbox.state import SessionState
from trustflow_sandbox.tools.base import Tool, ToolContext, ToolResult

MAX_OUTPUT_CHARS = 16_000


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


@dataclass
class ToolPipeline:
    policy: SessionPolicy
    tools: list[Tool]
    state: SessionState
    runner: CommandRunner
    events: EventLog
    settings: Settings
    attack_map: dict[str, list[str]]
    now: Callable[[], datetime] = utcnow

    def __post_init__(self):
        self.guard = ScopeGuard(self.policy, self.state, self.now)
        self._by_name = {t.name: t for t in self.tools}

    def visible(self) -> list[Tool]:
        return [t for t in self.tools if self.guard.listed(t)]

    async def call(self, name: str, raw_args: dict | None) -> ToolResult:
        raw_args = raw_args or {}
        tool = self._by_name.get(name)
        args, refused = self.guard.check(tool, name, raw_args)
        if refused:
            self.events.emit(EventType.tool_denied, tool=name, args=raw_args, text="; ".join(refused))
            return ToolResult(ok=False, summary="refused: " + "; ".join(refused), data={"refused": refused})
        assert tool is not None and args is not None
        if getattr(tool, "note", False):
            text = redact(args.text)
            self.events.emit(EventType.agent_note, tool=name, text=text)
            return ToolResult(ok=True, summary="noted")
        shown_args = args.model_dump(exclude_defaults=True)
        attack = list(self.attack_map.get(str(shown_args.get("technique", "")), []))
        self.events.emit(EventType.tool_started, tool=name, args=shown_args, live=tool.live, attack=attack)
        self.state.count(name)

        def on_line(line: str) -> None:
            self.events.emit(EventType.tool_output, tool=name, text=redact(line))

        ctx = ToolContext(policy=self.policy, state=self.state, runner=self.runner, settings=self.settings,
                          attack_map=self.attack_map, on_line=on_line, now=self.now)
        try:
            result = await tool.run(args, ctx)
        except Exception as exc:  # a broken tool must not take the session down; it is an error verdict
            result = ToolResult(ok=False, summary=f"{name} failed: {type(exc).__name__}: {exc}", verdict=None)
        result.summary = redact(result.summary)
        result.output = redact(result.output)[-MAX_OUTPUT_CHARS:]
        self.events.emit(EventType.tool_finished, tool=name, args=shown_args, text=result.summary,
                         verdict=result.verdict, live=tool.live, attack=attack)
        return result
