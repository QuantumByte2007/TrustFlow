"""The terminal gateway (docs/design/modules/web.md): a session's sandbox stream, shared by every browser watching it.

Manual mode: the stream is a bash shell on a terminal inside the box (the attack box); only the operator's
keystrokes reach it. Leaving the shell (`exit`) does not end the session: reconnecting opens a new shell, and the
session runs until Stop.
Agentic mode: the stream is the session's event log, rendered as terminal lines; nobody types.
A viewer who joins late gets everything from the start (replay buffer).
"""
from __future__ import annotations

import asyncio
import json
import threading
from collections import deque
from collections.abc import Callable

MAX_BUFFER_CHUNKS = 5000

DIM, CYAN, RED, GREEN, YELLOW, MAGENTA, RESET = ("\x1b[2m", "\x1b[36m", "\x1b[31m", "\x1b[32m", "\x1b[33m",
                                                 "\x1b[35m", "\x1b[0m")
VERDICT_COLOUR = {"holds": RED, "blocked": GREEN, "error": YELLOW}   # red: the attack step worked


class EventRenderer:
    """events.jsonl lines -> terminal lines. Keeps a partial line until its newline arrives."""

    def __init__(self):
        self._partial = ""

    @staticmethod
    def line(e: dict) -> str:
        t, tool = e.get("type"), e.get("tool") or ""
        args = " ".join(f"{k}={v}" for k, v in (e.get("args") or {}).items())
        if t == "tool.started":
            return f"{CYAN}$ {tool} {args}{RESET}" + (f" {DIM}(changes the cluster){RESET}" if e.get("live") else "")
        if t == "tool.output":
            return f"  {DIM}|{RESET} {e.get('text', '')}"
        if t == "tool.finished":
            v = e.get("verdict")
            return f"  => {VERDICT_COLOUR.get(v, '')}{e.get('text', '')}{RESET if v else ''}"
        if t == "agent.note":
            return f"{MAGENTA}# {e.get('text', '')}{RESET}"
        if t == "finding":
            v = e.get("verdict")
            att = ",".join(e.get("attack") or [])
            return (f"{VERDICT_COLOUR.get(v, '')}* finding recorded: {e.get('text', '')}"
                    f"{' [' + att + ']' if att else ''} ({v or 'no verdict'}){RESET}")
        if t == "tool.denied":
            return f"{YELLOW}! refused {tool} {args}: {e.get('text', '')}{RESET}"
        return f"{DIM}{e.get('text', '')}{RESET}"

    def __call__(self, chunk: str) -> str:
        data = self._partial + chunk
        lines = data.split("\n")
        self._partial = lines.pop()
        out = []
        for raw in lines:
            raw = raw.strip()
            if not raw:
                continue
            try:
                out.append(self.line(json.loads(raw)))
            except ValueError:
                out.append(raw)
        return "".join(line + "\n" for line in out)


class Channel:
    def __init__(self, stream, render: Callable[[str], str] | None, on_end: Callable[[], None]):
        self.stream, self.render, self.on_end = stream, render, on_end
        self.buffer: deque[str] = deque(maxlen=MAX_BUFFER_CHUNKS)
        self.ended = False
        self._subs: list[tuple[asyncio.AbstractEventLoop, asyncio.Queue]] = []
        self._lock = threading.Lock()
        threading.Thread(target=self._pump, daemon=True).start()

    def _fan_out(self, item: str | None) -> None:
        with self._lock:
            if item is not None:
                self.buffer.append(item)
            else:
                self.ended = True
            subs = list(self._subs)
        for loop, q in subs:
            loop.call_soon_threadsafe(q.put_nowait, item)

    def _pump(self) -> None:
        try:
            while True:
                chunk = self.stream.read()
                if not chunk:
                    break
                text = self.render(chunk) if self.render else chunk
                if text:
                    self._fan_out(text)
        except Exception as exc:  # the stream died (container removed): say so, then end
            self._fan_out(f"\n[stream ended: {exc}]\n")
        self._fan_out(None)
        self.on_end()

    def subscribe(self, loop: asyncio.AbstractEventLoop) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue()
        with self._lock:
            for item in self.buffer:
                q.put_nowait(item)
            if self.ended:
                q.put_nowait(None)
            else:
                self._subs.append((loop, q))
        return q

    def unsubscribe(self, q: asyncio.Queue) -> None:
        with self._lock:
            self._subs = [(lp, x) for lp, x in self._subs if x is not q]

    def write(self, text: str) -> None:
        self.stream.write(text)

    def close(self) -> None:
        threading.Thread(target=self.stream.close, daemon=True).start()


class TerminalHub:
    """One channel per running session, opened on first need, closed when the session stops."""

    def __init__(self, sessions):
        self.sessions = sessions
        self._channels: dict[str, Channel] = {}
        self._lock = threading.Lock()

    def get(self, session_id: str) -> Channel | None:
        return self._channels.get(session_id)

    def open(self, session, member_id: str) -> Channel:
        with self._lock:
            ch = self._channels.get(session.id)
            if ch and not ch.ended:
                return ch
            if session.mode == "manual":
                stream = self.sessions.open_console(session.id, member_id)   # only the operator can open it
                ch = Channel(stream, None, on_end=lambda: self._shell_ended(session.id))
            else:
                stream = self.sessions.follow_events(session.id)
                ch = Channel(stream, EventRenderer(), on_end=lambda: None)
            self._channels[session.id] = ch
            return ch

    def _shell_ended(self, session_id: str) -> None:
        """The operator left the shell. The session keeps running (Stop ends it); the next connection opens a
        new shell, so the ended channel is dropped here."""
        with self._lock:
            ch = self._channels.get(session_id)
            if ch is not None and ch.ended:
                self._channels.pop(session_id, None)

    def close(self, session_id: str) -> None:
        with self._lock:
            ch = self._channels.pop(session_id, None)
        if ch:
            ch.close()
