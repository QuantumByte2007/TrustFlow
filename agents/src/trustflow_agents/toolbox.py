"""The agent's only door to the cluster: the session's MCP server. Hidden behind a small port so the loop can be
tested with a fake, and with the real sandbox server in-process."""
from __future__ import annotations

from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Any, AsyncIterator, Protocol


@dataclass
class ToolSpec:
    name: str
    description: str
    schema: dict[str, Any]
    live: bool = False

    def for_llm(self) -> dict:
        return {"type": "function", "function": {"name": self.name, "description": self.description,
                                                 "parameters": _slim(self.schema)}}


@dataclass
class Outcome:
    ok: bool
    text: str
    verdict: str | None = None
    data: dict[str, Any] = field(default_factory=dict)


class Toolbox(Protocol):
    async def list(self) -> list[ToolSpec]: ...

    async def call(self, name: str, arguments: dict[str, Any]) -> Outcome: ...


def _slim(schema: dict) -> dict:
    """Drop JSON-schema titles: they cost context and tell a small model nothing new."""
    if isinstance(schema, dict):
        return {k: _slim(v) for k, v in schema.items() if k != "title"}
    if isinstance(schema, list):
        return [_slim(v) for v in schema]
    return schema


class McpToolbox:
    """Wraps a connected mcp.Client."""

    def __init__(self, client):
        self.client = client

    async def list(self) -> list[ToolSpec]:
        result = await self.client.list_tools()
        return [ToolSpec(t.name, t.description or "", t.input_schema or {"type": "object"},
                         live=bool(t.annotations and t.annotations.destructive_hint)) for t in result.tools]

    async def call(self, name: str, arguments: dict[str, Any]) -> Outcome:
        r = await self.client.call_tool(name, arguments)
        s = r.structured_content or {}
        text = "".join(getattr(c, "text", "") for c in r.content or []) or s.get("summary", "")
        return Outcome(ok=not r.is_error, text=text, verdict=s.get("verdict"), data=s.get("data") or {})


@asynccontextmanager
async def connect_http(url: str, token: str) -> AsyncIterator[McpToolbox]:
    """Streamable HTTP with the session's bearer token. The SDK 2.3 needs mode="legacy" against this server."""
    from mcp import Client
    from mcp.client.streamable_http import streamable_http_client
    from mcp.shared._httpx_utils import create_mcp_http_client

    http = create_mcp_http_client(headers={"Authorization": f"Bearer {token}"})
    async with http:
        async with Client(streamable_http_client(url, http_client=http), mode="legacy",
                          read_timeout_seconds=900) as client:
            yield McpToolbox(client)
