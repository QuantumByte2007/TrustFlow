"""The console loop: read a line, run its command through MCP, print. No shell, no escape to one."""
from __future__ import annotations

import asyncio
import shlex
import sys

from mcp import Client

from trustflow.contracts.session import EventType, ToolEvent
from trustflow_sandbox.console.commands import COMMANDS, ConsoleIO, Reply, UsageError
from trustflow_sandbox.pipeline import ToolPipeline
from trustflow_sandbox.server import build_server


class LiveOutput:
    """Event sink that prints a running tool's output lines as they come (manual mode sees progress live)."""

    def __init__(self, out):
        self.out = out

    def publish(self, event: ToolEvent) -> None:
        if event.type == EventType.tool_output.value:
            self.out(f"  | {event.text}")


async def execute(line: str, io: ConsoleIO) -> bool:
    try:
        argv = shlex.split(line)
    except ValueError as exc:
        io.out(f"  ! {exc}")
        return True
    if not argv:
        return True
    cmd = COMMANDS.get(argv[0].lower())
    if cmd is None:
        io.out(f"  ! {argv[0]!r} is not a console command. This is not a shell: only TrustFlow commands run here.\n"
               f"    Try: techniques | show T1611 | launch T1611 --live | status | cleanup | help")
        return True
    try:
        return await cmd.run(argv[1:], io)
    except UsageError:
        io.out(f"  usage: {cmd.usage}")
        return True


def _reply(result) -> Reply:
    s = result.structured_content or {}
    text = "".join(getattr(c, "text", "") for c in result.content)
    return Reply(ok=bool(s.get("ok", not result.is_error)), summary=s.get("summary", text), verdict=s.get("verdict"),
                 data=s.get("data", {}), output=s.get("output", ""))


async def run_console(pipeline: ToolPipeline, *, read=input, out=print) -> None:
    pipeline.events.sinks.append(LiveOutput(out))
    async with Client(build_server(pipeline)) as client:
        async def call(name: str, args: dict) -> Reply:
            return _reply(await client.call_tool(name, args))

        async def ask(prompt: str) -> str:
            return await asyncio.to_thread(read, prompt)

        io = ConsoleIO(call=call, out=out, ask=ask)
        p = pipeline.policy
        out(f"TrustFlow sandbox console - session {p.session_id} ({p.mode}), campaign {p.campaign_id}")
        out(f"operator {p.operator}; live: {p.live}; expires {p.expires_at.isoformat()}.")
        out("Not a shell: TrustFlow commands only. Start with: techniques, then launch <ATT&CK id> --live. Type help.")
        while True:
            try:
                line = await asyncio.to_thread(read, f"trustflow:{p.session_id}> ")
            except (EOFError, KeyboardInterrupt):
                line = "exit"
            if not await execute(line, io):
                break


async def one_command(pipeline: ToolPipeline, argv: list[str]) -> int:
    """One console command from the shell (`tf launch T1611 --live`): the same commands, the same pipeline."""
    pipeline.events.sinks.append(LiveOutput(lambda s: print(s, flush=True)))
    async with Client(build_server(pipeline)) as client:
        async def call(name: str, args: dict) -> Reply:
            return _reply(await client.call_tool(name, args))

        async def ask(prompt: str) -> str:
            return await asyncio.to_thread(input, prompt)

        await execute(shlex.join(argv), ConsoleIO(call=call, out=lambda s: print(s, flush=True), ask=ask))
    return 0


def main(pipeline: ToolPipeline) -> int:
    asyncio.run(run_console(pipeline, out=lambda s: print(s, flush=True)))
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit("run: trustflow-sandbox console")
