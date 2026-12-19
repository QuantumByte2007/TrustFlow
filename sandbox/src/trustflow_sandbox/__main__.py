"""trustflow-sandbox: shell | console | mcp [--http] | hold | stop | cleanup | selfcheck"""
from __future__ import annotations

import argparse
import asyncio
import os
import sys

from trustflow_sandbox.settings import Settings


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="trustflow-sandbox")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("shell", help="the operator's shell (manual mode): bash on a terminal, recorded")
    sub.add_parser("console", help="the command console (manual mode, before the shell)")
    m = sub.add_parser("mcp", help="the MCP server (stdio, or HTTP for the agent)")
    m.add_argument("--http", action="store_true")
    m.add_argument("--host", default="0.0.0.0")
    m.add_argument("--port", type=int, default=8811)
    sub.add_parser("stop", help="stop the session: from now on only cleanup and status run")
    sub.add_parser("selfcheck", help="verify the policy signature and print the session")
    sub.add_parser("cleanup", help="revert everything this session warmed up; prints a JSON report")
    sub.add_parser("hold", help="manual mode: verify the policy, then keep the container up for the console")
    fw = sub.add_parser("forward", help="the box's gateway (network: api-only): relay the cluster API, and MCP")
    fw.add_argument("--api", required=True, help="HOST:PORT of the cluster's API server")
    fw.add_argument("--mcp", help="BOX:PORT of the box's MCP server (agentic mode)")
    args = ap.parse_args(argv)
    if args.cmd == "forward":          # the gateway holds no policy and no credentials
        from trustflow_sandbox import forward
        return forward.main(args.api, args.mcp)
    settings = Settings.from_env()

    from trustflow_sandbox import app
    from trustflow_sandbox.state import SessionState

    if args.cmd == "stop":
        SessionState(settings.work_dir).stop()
        print("session stopped: only cleanup and status run now")
        return 0
    try:
        pipeline = app.build(settings)
    except Exception as exc:
        print(f"refusing to start: {exc}", file=sys.stderr)
        return 2
    if args.cmd == "selfcheck":
        p = pipeline.policy
        print(f"policy OK: session {p.session_id}, campaign {p.campaign_id}, {p.mode}, live={p.live}, "
              f"expires {p.expires_at.isoformat()}")
        print("tools: " + ", ".join(t.name for t in pipeline.visible()))
        return 0
    if args.cmd == "hold":
        import time
        print(f"session {pipeline.policy.session_id} ready; console: trustflow-sandbox console", flush=True)
        while True:            # core stops and removes the container; it never exits on its own
            time.sleep(3600)
    if args.cmd == "cleanup":
        import json
        r = asyncio.run(pipeline.call("stratus_cleanup", {"technique": "all"}))
        if r.summary.startswith("refused") and "not available" in r.summary:   # a session with no techniques
            print(json.dumps({"ok": True, "cleaned": [], "failed": [], "detail": "nothing to clean up"}))
            return 0
        print(json.dumps({"ok": r.ok, "cleaned": r.data.get("cleaned", []), "failed": r.data.get("failed", []),
                          "detail": r.summary}))
        return 0 if r.ok else 1
    if args.cmd == "shell":
        from trustflow_sandbox import shell
        return shell.run(pipeline.policy.session_id, settings.work_dir)
    if args.cmd == "console":
        from trustflow_sandbox.console import repl
        return repl.main(pipeline)

    from trustflow_sandbox.server import build_server, http_app
    server = build_server(pipeline)
    if args.http:
        import uvicorn
        token_file = os.environ.get("TRUSTFLOW_SESSION_TOKEN_FILE")   # a mounted file keeps it out of `docker inspect`
        token = (open(token_file, encoding="utf-8").read().strip() if token_file
                 else os.environ.get("TRUSTFLOW_SESSION_TOKEN", ""))
        uvicorn.run(http_app(server, token, args.host), host=args.host, port=args.port, log_level="warning")
        return 0
    from mcp.server.stdio import stdio_server

    async def serve():
        async with stdio_server() as (read, write):
            await server.run(read, write, server.create_initialization_options())
    asyncio.run(serve())
    return 0


if __name__ == "__main__":
    sys.exit(main())
