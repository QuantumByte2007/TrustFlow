"""Runs one agent per session, each on its own thread and event loop, and cancels it on request."""
from __future__ import annotations

import asyncio
import threading
from collections.abc import Callable
from contextlib import AbstractAsyncContextManager

from trustflow.contracts.agent import AgentRun, AgentStatus
from trustflow_agents.llm import LLMProvider
from trustflow_agents.toolbox import Toolbox, connect_http
from trustflow_agents.validator import Budget, CancelToken, ValidatorAgent

Connect = Callable[[str, str], AbstractAsyncContextManager[Toolbox]]


class AgentRuntime:
    def __init__(self, llm: LLMProvider, connect: Connect = connect_http):
        self.llm, self.connect = llm, connect
        self._status: dict[str, AgentStatus] = {}
        self._cancel: dict[str, CancelToken] = {}
        self._threads: dict[str, threading.Thread] = {}
        self._lock = threading.Lock()

    def start(self, run: AgentRun) -> AgentStatus:
        with self._lock:
            current = self._status.get(run.session_id)
            if current and current.state == "running":
                return current
            status = AgentStatus(session_id=run.session_id, state="running")
            self._status[run.session_id], self._cancel[run.session_id] = status, CancelToken()
            t = threading.Thread(target=self._run, args=(run,), name=f"agent-{run.session_id}", daemon=True)
            self._threads[run.session_id] = t
        t.start()
        return status

    def cancel(self, session_id: str) -> AgentStatus | None:
        token = self._cancel.get(session_id)
        if token:
            token.cancel()
        return self._status.get(session_id)

    def status(self, session_id: str) -> AgentStatus | None:
        return self._status.get(session_id)

    def join(self, session_id: str, timeout: float | None = None) -> None:
        t = self._threads.get(session_id)
        if t:
            t.join(timeout)

    def _update(self, session_id: str, **fields) -> None:
        with self._lock:
            self._status[session_id] = self._status[session_id].model_copy(update=fields)

    def _run(self, run: AgentRun) -> None:
        sid = run.session_id
        try:
            result = asyncio.run(self._drive(run))
            self._update(sid, state=result.state, steps=result.steps, verdicts=result.verdicts, detail=result.detail)
        except Exception as exc:          # the MCP server went away, the session was removed, ...
            self._update(sid, state="cancelled" if self._cancel[sid].cancelled else "failed",
                         detail=f"{type(exc).__name__}: {exc}")

    async def _drive(self, run: AgentRun):
        budget = Budget(run.budget.max_steps, run.budget.max_seconds)
        async with self.connect(run.mcp_url, run.mcp_token) as tools:
            agent = ValidatorAgent(self.llm, tools,
                                   on_step=lambda steps, v: self._update(run.session_id, steps=steps, verdicts=v))
            return await agent.run(run, budget, self._cancel[run.session_id])
