"""The MCP door into the tool pipeline: stdio for local use, streamable HTTP (bearer token) for the agent."""
from __future__ import annotations

import hmac

import mcp_types as types
from mcp.server.lowlevel import Server

from trustflow_sandbox.pipeline import ToolPipeline
from trustflow_sandbox.tools.base import ToolResult

INSTRUCTIONS = ("Tools of one TrustFlow validation session. Only the tools and techniques this session allows are "
                "listed. Every call is checked against the session's signed scope and recorded. A detonation's "
                "verdict comes from the tool's pass condition: report it, do not reinterpret it. Always finish with "
                "stratus_cleanup technique=all.")


def to_mcp(result: ToolResult) -> types.CallToolResult:
    text = result.summary + (f"\n\n{result.output}" if result.output else "")
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=text)],
        structured_content={"ok": result.ok, "summary": result.summary, "verdict": result.verdict,
                            "data": result.data, "output": result.output},
        is_error=not result.ok)


def build_server(pipeline: ToolPipeline) -> Server:
    async def list_tools(ctx, params) -> types.ListToolsResult:
        return types.ListToolsResult(tools=[
            types.Tool(name=t.name, description=t.description, input_schema=t.args.model_json_schema(),
                       annotations=types.ToolAnnotations(read_only_hint=not t.live, destructive_hint=t.live,
                                                         open_world_hint=False))
            for t in pipeline.visible()])

    async def call_tool(ctx, params: types.CallToolRequestParams) -> types.CallToolResult:
        return to_mcp(await pipeline.call(params.name, params.arguments or {}))

    return Server("trustflow-sandbox", version="0.1.0.dev0", instructions=INSTRUCTIONS,
                  on_list_tools=list_tools, on_call_tool=call_tool)


class BearerToken:
    """ASGI middleware: every HTTP request needs `Authorization: Bearer <session token>`. Constant-time compare."""

    def __init__(self, app, token: str):
        if len(token) < 32:
            raise ValueError("the session token must be at least 32 characters")
        self.app, self._expected = app, f"Bearer {token}".encode()

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            given = dict(scope.get("headers") or []).get(b"authorization", b"")
            if not hmac.compare_digest(given, self._expected):
                await send({"type": "http.response.start", "status": 401,
                            "headers": [(b"content-type", b"text/plain"), (b"www-authenticate", b"Bearer")]})
                await send({"type": "http.response.body", "body": b"session token required\n"})
                return
        await self.app(scope, receive, send)


def http_app(server: Server, token: str, host: str):
    return BearerToken(server.streamable_http_app(host=host), token)
