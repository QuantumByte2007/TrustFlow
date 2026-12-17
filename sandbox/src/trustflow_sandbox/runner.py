"""Run a tool binary with a timeout, streaming its output line by line (the web terminal shows it live)."""
from __future__ import annotations

import asyncio
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol

MAX_KEPT_LINES = 400


@dataclass(frozen=True)
class CommandResult:
    argv: list[str]
    exit_code: int | None          # None when the process was killed on timeout
    output: str                    # stdout and stderr merged, last MAX_KEPT_LINES lines
    seconds: float
    timed_out: bool = False


class CommandRunner(Protocol):
    async def run(self, argv: list[str], *, timeout: float,
                  on_line: Callable[[str], None] | None = None) -> CommandResult: ...


class ProcessRunner:
    """The real runner. No shell: argv goes to exec as is, so arguments cannot inject commands."""

    def __init__(self, env: dict[str, str] | None = None):
        self.env = env

    async def run(self, argv: list[str], *, timeout: float,
                  on_line: Callable[[str], None] | None = None) -> CommandResult:
        start = time.monotonic()
        proc = await asyncio.create_subprocess_exec(*argv, stdout=asyncio.subprocess.PIPE,
                                                    stderr=asyncio.subprocess.STDOUT, env=self.env)
        kept: deque[str] = deque(maxlen=MAX_KEPT_LINES)

        async def pump():
            assert proc.stdout is not None
            async for raw in proc.stdout:
                line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
                kept.append(line)
                if on_line:
                    on_line(line)

        try:
            await asyncio.wait_for(asyncio.gather(pump(), proc.wait()), timeout)
            timed_out = False
        except TimeoutError:
            proc.kill()
            await proc.wait()
            timed_out = True
        return CommandResult(argv=argv, exit_code=None if timed_out else proc.returncode, output="\n".join(kept),
                             seconds=round(time.monotonic() - start, 2), timed_out=timed_out)
