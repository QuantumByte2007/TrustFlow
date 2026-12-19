"""tf: TrustFlow's commands in the attack box's shell.

    tf techniques                  what this session allows, with ATT&CK ids
    tf show T1611                  what a technique does and creates
    tf launch T1611 --live         detonate (without --live: explain only); prints holds / blocked / error
    tf cleanup [technique|all]     revert what this session created
    tf status                      time left, scope, what is still warm
    tf scan kubescape [ns ...]     scan the cluster's configuration
    tf finding add ...             record a finding by hand (see `tf finding add --help`)
    tf finding list                the findings recorded in this session

The attack commands are the console's and go through the same pipeline: the signed policy, the scope guard and
the session's event log see them, and their verdicts become findings by themselves. Everything else run in this
shell is the operator's own: the session's token and network bound it, and the recording keeps it. A finding
about it is recorded with `tf finding add`.
"""
from __future__ import annotations

import argparse
import asyncio
import re
import shutil
import sys
from pathlib import Path

from trustflow.contracts.session import EventType

ATTACK = re.compile(r"^T\d{4}(\.\d{3})?$")
VERDICTS = {"worked": "holds", "blocked": "blocked", "inconclusive": "error"}
MAX_EVIDENCE_BYTES = 10 * 1024 * 1024
CONSOLE = ("techniques", "show", "launch", "cleanup", "status", "scan", "get", "help")


def _ask(prompt: str) -> str:
    try:
        return input(prompt)
    except EOFError:
        return ""


def _evidence(pipeline, sources: list[str], seq_hint: int) -> list[str]:
    """Copy each file (or stdin for '-') into <work>/evidence/; returns the stored names."""
    d = pipeline.settings.work_dir / "evidence"
    d.mkdir(parents=True, exist_ok=True)
    names = []
    for i, src in enumerate(sources, 1):
        if src == "-":
            data = sys.stdin.buffer.read(MAX_EVIDENCE_BYTES + 1)
            base = "stdin.txt"
        else:
            p = Path(src)
            if not p.is_file():
                raise SystemExit(f"tf: no such file: {src}")
            if p.stat().st_size > MAX_EVIDENCE_BYTES:
                raise SystemExit(f"tf: {src} is over 10 MB; keep an excerpt")
            data, base = None, p.name
        name = f"{seq_hint:05d}-{i}-{re.sub(r'[^A-Za-z0-9._-]', '_', base)[:80]}"
        if data is None:
            shutil.copyfile(src, d / name)
        else:
            if len(data) > MAX_EVIDENCE_BYTES:
                raise SystemExit("tf: stdin is over 10 MB; keep an excerpt")
            (d / name).write_bytes(data)
        names.append(f"evidence/{name}")
    return names


def finding_add(pipeline, a: argparse.Namespace) -> int:
    title = (a.title or "").strip() or _ask("title (what you found): ").strip()
    if not title:
        print("tf: a finding needs a title", file=sys.stderr)
        return 2
    verdict = a.verdict
    while verdict not in VERDICTS:
        verdict = _ask("did it work? [worked/blocked/inconclusive]: ").strip().lower() or "worked"
    attack = [x.upper() for x in a.attack]
    bad = [x for x in attack if not ATTACK.match(x)]
    if bad:
        print(f"tf: not an ATT&CK technique id: {', '.join(bad)} (e.g. T1611, T1552.007)", file=sys.stderr)
        return 2
    from trustflow_sandbox.events import last_seq
    seq = last_seq(pipeline.settings.work_dir / "events.jsonl")
    stored = _evidence(pipeline, a.evidence, seq) if a.evidence else []
    e = pipeline.events.emit(EventType.finding, tool="manual", text=title, verdict=VERDICTS[verdict],
                             attack=attack, args={"edges": a.edge, "note": a.note or "", "evidence": stored,
                                                  "operator": pipeline.policy.operator})
    print(f"finding #{e.seq} recorded: {title} ({verdict})"
          + (f", evidence: {', '.join(stored)}" if stored else ""))
    return 0


def finding_list(pipeline) -> int:
    import json
    path = pipeline.settings.work_dir / "events.jsonl"
    rows = []
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            try:
                e = json.loads(line)
            except ValueError:
                continue
            if e.get("type") == EventType.finding.value or (e.get("type") == EventType.tool_finished.value
                                                            and e.get("verdict")):
                rows.append(e)
    if not rows:
        print("no findings yet: `tf launch ... --live` records verdicts, `tf finding add` records yours")
    for e in rows:
        who = "you" if e.get("type") == EventType.finding.value else e.get("tool")
        print(f"#{e['seq']:<5} {e.get('verdict') or '-':8} {','.join(e.get('attack') or []) or '-':14} "
              f"{e.get('text', '')[:70]}  ({who})")
    return 0


def _parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="tf", description=__doc__.split("\n\n")[0],
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd")
    for name in CONSOLE:
        c = sub.add_parser(name, add_help=False)
        c.add_argument("rest", nargs=argparse.REMAINDER)
    f = sub.add_parser("finding", help="record or list findings")
    fs = f.add_subparsers(dest="fcmd", required=True)
    fa = fs.add_parser("add", help="record a finding by hand",
                       description="Record what you found. Example:\n  kubectl auth can-i --list | "
                                   "tf finding add --title 'SA can read secrets' --worked --attack T1552.007 "
                                   "--evidence -", formatter_class=argparse.RawDescriptionHelpFormatter)
    fa.add_argument("--title", "-t")
    v = fa.add_mutually_exclusive_group()
    v.add_argument("--worked", dest="verdict", action="store_const", const="worked",
                   help="the attack step worked (validates matching edges on the campaign's paths)")
    v.add_argument("--blocked", dest="verdict", action="store_const", const="blocked")
    v.add_argument("--inconclusive", dest="verdict", action="store_const", const="inconclusive")
    fa.add_argument("--attack", "-a", action="append", default=[], help="ATT&CK technique id (repeatable)")
    fa.add_argument("--edge", "-e", action="append", default=[], help="graph edge id it is about (repeatable)")
    fa.add_argument("--note", "-n")
    fa.add_argument("--evidence", action="append", default=[], help="a file to keep, or - for stdin (repeatable)")
    fs.add_parser("list", help="the findings recorded in this session")
    return ap


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    a = _parser().parse_args(argv)
    if not a.cmd:
        print(__doc__)
        return 0
    from trustflow_sandbox import app
    from trustflow_sandbox.settings import Settings
    try:
        pipeline = app.build(Settings.from_env())
    except Exception as exc:
        print(f"tf: this shell has no valid session: {exc}", file=sys.stderr)
        return 2
    if a.cmd == "finding":
        return finding_add(pipeline, a) if a.fcmd == "add" else finding_list(pipeline)
    from trustflow_sandbox.console.repl import one_command
    return asyncio.run(one_command(pipeline, [a.cmd, *a.rest]))


if __name__ == "__main__":
    sys.exit(main())
