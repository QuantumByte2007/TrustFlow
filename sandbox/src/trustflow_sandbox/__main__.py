"""trustflow-sandbox: console | mcp [--http] | stop | selfcheck"""
from __future__ import annotations

import argparse
import asyncio
import os
import sys

from trustflow_sandbox.settings import Settings


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="trustflow-sandbox")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("console", help="the technician's console (manual mode)")
    m = sub.add_parser("mcp", help="the MCP server (stdio, or HTTP for the agent)")
    m.add_argument("--http", action="store_true")
    m.add_argument("--host", default="0.0.0.0")
    m.add_argument("--port", type=int, default=8811)
    sub.add_parser("stop", help="stop the session: from now on only cleanup and status run")
    sub.add_parser("selfcheck", help="verify the policy signature and print the session")
    args = ap.parse_args(argv)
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
    if args.cmd == "console":
        from trustflow_sandbox.console import repl
        return repl.main(pipeline)

    from trustflow_sandbox.server import build_server, http_app
    server = build_server(pipeline)
    if args.http:
        import uvicorn
        token = os.environ.get("TRUSTFLOW_SESSION_TOKEN", "")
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
