"""Console commands. Adding one = one class with a `name` and `run`, registered in COMMANDS."""
from __future__ import annotations

import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, ClassVar

ATTACK_ID = re.compile(r"^[Tt]\d{4}(\.\d{3})?$")


@dataclass
class Reply:
    ok: bool
    summary: str
    verdict: str | None
    data: dict[str, Any]
    output: str


@dataclass
class ConsoleIO:
    call: Callable[[str, dict], Awaitable[Reply]]   # one MCP tool call
    out: Callable[[str], None]
    ask: Callable[[str], Awaitable[str]]


class UsageError(Exception):
    pass


class Command:
    name: ClassVar[str]
    usage: ClassVar[str]
    help: ClassVar[str]

    async def run(self, argv: list[str], io: ConsoleIO) -> bool:
        """Run; return False to end the console."""
        raise NotImplementedError


def _show(io: ConsoleIO, r: Reply) -> None:
    io.out(("  " if r.ok else "  ! ") + r.summary)


async def pick_technique(arg: str, io: ConsoleIO) -> str | None:
    """An ATT&CK id or a Stratus technique id -> one allowed technique, asking when several match."""
    if not ATTACK_ID.match(arg):
        return arg
    r = await io.call("attack_resolve", {"attack_id": arg})
    if not r.ok:
        _show(io, r)
        return None
    allowed, refused = r.data["allowed"], r.data["notAllowed"]
    if not allowed:
        io.out(f"  ! {r.summary}")
        if refused:
            io.out("    matching but not allowed here: " + ", ".join(refused))
        io.out("    allowed in this session: " + (", ".join(r.data["sessionTechniques"]) or "none"))
        return None
    if len(allowed) == 1:
        io.out(f"  {arg.upper()} -> {allowed[0]}")
        return allowed[0]
    io.out(f"  {arg.upper()} matches {len(allowed)} techniques allowed here:")
    for i, t in enumerate(allowed, 1):
        io.out(f"    {i}. {t}")
    answer = (await io.ask("  which one? (number, empty to cancel) ")).strip()
    if answer.isdigit() and 1 <= int(answer) <= len(allowed):
        return allowed[int(answer) - 1]
    io.out("  cancelled")
    return None


class Help(Command):
    name, usage, help = "help", "help", "list the commands"

    async def run(self, argv, io):
        for c in COMMANDS.values():
            io.out(f"  {c.usage:42} {c.help}")
        return True


class Techniques(Command):
    name, usage, help = "techniques", "techniques", "techniques this session allows, with ATT&CK ids"

    async def run(self, argv, io):
        r = await io.call("stratus_list", {})
        if not r.ok:
            _show(io, r)
            return True
        for row in r.data["techniques"]:
            io.out(f"  {', '.join(row['attack']) or '-':18} {row['technique']}" + ("   [warm]" if row["warm"] else ""))
        return True


class Show(Command):
    name, usage, help = "show", "show <ATT&CK id | technique>", "what a technique does and creates"

    async def run(self, argv, io):
        if len(argv) != 1:
            raise UsageError
        technique = await pick_technique(argv[0], io)
        if technique:
            r = await io.call("stratus_show", {"technique": technique})
            io.out(r.output or r.summary)
        return True


class Launch(Command):
    name, usage, help = "launch", "launch <ATT&CK id | technique> [--live]", "detonate; without --live, only explains"

    async def run(self, argv, io):
        live = "--live" in argv
        rest = [a for a in argv if a != "--live"]
        if len(rest) != 1:
            raise UsageError
        technique = await pick_technique(rest[0], io)
        if not technique:
            return True
        if not live:
            io.out(f"  dry run: `launch {rest[0]} --live` would warm up and detonate {technique} in the sandbox "
                   "cluster, then report holds or blocked. `show` tells what it creates.")
            return True
        io.out(f"  detonating {technique} ...")
        r = await io.call("stratus_detonate", {"technique": technique})
        if r.verdict:
            word = {"holds": "HOLDS: the cluster let it happen", "blocked": "BLOCKED: the cluster refused it",
                    "error": "ERROR: no conclusion, see the output"}[r.verdict]
            io.out(f"  => {technique}: {word}")
            if r.verdict == "error" and r.output:
                io.out("\n".join("     " + line for line in r.output.splitlines()[-8:]))
            io.out("  `cleanup` reverts what it created.")
        else:
            _show(io, r)
        return True


class Cleanup(Command):
    name, usage, help = "cleanup", "cleanup [technique | all]", "revert what this session created (default all)"

    async def run(self, argv, io):
        if len(argv) > 1:
            raise UsageError
        _show(io, await io.call("stratus_cleanup", {"technique": argv[0] if argv else "all"}))
        return True


class Scan(Command):
    name, usage, help = "scan", "scan kubescape [namespace ...]", "scan the cluster's configuration"

    async def run(self, argv, io):
        if not argv or argv[0] != "kubescape":
            raise UsageError
        r = await io.call("kubescape_scan", {"namespaces": argv[1:]})
        _show(io, r)
        if r.ok:
            io.out(f"  report: {r.data['report']}; failed controls: {', '.join(r.data['failedControls'][:20])}")
        return True


class Get(Command):
    name, usage, help = "get", "get <kind> [-n namespace]", "list object names (pods, roles, nodes, ...)"

    async def run(self, argv, io):
        if not argv:
            raise UsageError
        args: dict = {"kind": argv[0]}
        if len(argv) == 3 and argv[1] in ("-n", "--namespace"):
            args["namespace"] = argv[2]
        elif len(argv) != 1:
            raise UsageError
        r = await io.call("kubectl_get", args)
        _show(io, r)
        for n in r.data.get("names", []):
            io.out(f"    {n}")
        return True


class Status(Command):
    name, usage, help = "status", "status", "time left, scope, what is still warm"

    async def run(self, argv, io):
        r = await io.call("session_status", {})
        _show(io, r)
        d = r.data
        io.out(f"  operator {d['operator']}, approved by {d['approvedBy'] or '-'}, live: {d['live']}")
        io.out(f"  warm: {', '.join(d['warm']) or 'nothing'}")
        return True


class NotYet(Command):
    def __init__(self, name: str, usage: str, help: str):
        self.name, self.usage, self.help = name, usage, help

    async def run(self, argv, io):
        io.out(f"  `{self.name}` is not in this image yet (KubeHound and the PoC kit come next).")
        return True


class Exit(Command):
    name, usage, help = "exit", "exit", "clean up everything and close the session"

    async def run(self, argv, io):
        r = await io.call("session_status", {})
        if r.ok and r.data.get("warm"):
            io.out("  cleaning up before leaving ...")
            _show(io, await io.call("stratus_cleanup", {"technique": "all"}))
        io.out("  bye")
        return False


COMMANDS: dict[str, Command] = {c.name: c for c in (
    Help(), Techniques(), Show(), Launch(), Cleanup(), Scan(), Get(), Status(),
    NotYet("hound", "hound <query>", "KubeHound query (not yet)"),
    NotYet("check", "check <check id>", "PoC kit check (not yet)"), Exit())}
