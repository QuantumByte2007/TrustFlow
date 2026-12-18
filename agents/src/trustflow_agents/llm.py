"""The LLM port and its Ollama adapter. The agent never sees which model or provider answers."""
from __future__ import annotations

import asyncio
import json
import re
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Protocol


@dataclass
class ToolCall:
    name: str
    arguments: dict[str, Any]


@dataclass
class Reply:
    content: str
    tool_calls: list[ToolCall] = field(default_factory=list)


class LLMProvider(Protocol):
    name: str

    async def chat(self, messages: list[dict], tools: list[dict]) -> Reply: ...


class LLMError(RuntimeError):
    pass


_JSON_CALL = re.compile(r"\{.*\}", re.S)


def calls_in_text(content: str, known: set[str]) -> list[ToolCall]:
    """Small models sometimes write the call as JSON text instead of using tool calling. Accept that form only
    when it names a tool that was offered."""
    m = _JSON_CALL.search(content or "")
    if not m:
        return []
    try:
        obj = json.loads(m.group(0))
    except ValueError:
        return []
    if isinstance(obj, dict) and obj.get("name") in known and isinstance(obj.get("arguments", {}), dict):
        return [ToolCall(obj["name"], obj.get("arguments") or {})]
    return []


class OllamaProvider:
    """POST /api/chat with tool definitions. Temperature 0 and a fixed context window: Ollama's default window is
    small and silently drops the start of long conversations."""

    def __init__(self, model: str, base_url: str = "http://127.0.0.1:11434", *, num_ctx: int = 8192,
                 temperature: float = 0.0, timeout: float = 300.0):
        self.model, self.base_url, self.timeout = model, base_url.rstrip("/"), timeout
        self.options = {"num_ctx": num_ctx, "temperature": temperature}
        self.name = f"ollama/{model}"

    def _post(self, path: str, body: dict) -> dict:
        req = urllib.request.Request(self.base_url + path, data=json.dumps(body).encode(),
                                     headers={"Content-Type": "application/json"}, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                return json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            raise LLMError(f"ollama {path}: HTTP {e.code}: {e.read().decode('utf-8', 'replace')[:300]}") from e
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise LLMError(f"ollama at {self.base_url} not reachable: {e}") from e

    async def chat(self, messages: list[dict], tools: list[dict]) -> Reply:
        body = {"model": self.model, "messages": messages, "tools": tools, "stream": False,
                "options": self.options, "keep_alive": "15m"}
        data = await asyncio.to_thread(self._post, "/api/chat", body)
        msg = data.get("message") or {}
        calls = [ToolCall(c["function"]["name"], c["function"].get("arguments") or {})
                 for c in msg.get("tool_calls") or [] if c.get("function", {}).get("name")]
        content = msg.get("content") or ""
        if not calls:
            calls = calls_in_text(content, {t["function"]["name"] for t in tools})
        return Reply(content=content, tool_calls=calls)

    def check(self) -> str:
        """The model is pulled and answers. Returns its details; raises LLMError otherwise."""
        tags = self._get("/api/tags")
        names = {m.get("name") for m in tags.get("models", [])}
        if self.model not in names and f"{self.model}:latest" not in names:
            raise LLMError(f"model {self.model} is not pulled: run `ollama pull {self.model}`")
        return self.model

    def _get(self, path: str) -> dict:
        try:
            with urllib.request.urlopen(self.base_url + path, timeout=10) as r:
                return json.loads(r.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise LLMError(f"ollama at {self.base_url} not reachable: {e}") from e
