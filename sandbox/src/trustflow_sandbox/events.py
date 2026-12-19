"""The session's event log: every tool call, every output line, every refusal, in order."""
from __future__ import annotations

import json
import os
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Protocol

try:                    # the sandbox runs on Linux; tests may run elsewhere
    import fcntl
except ImportError:     # pragma: no cover
    fcntl = None

from trustflow.contracts.session import EventType, ToolEvent


class EventSink(Protocol):
    def publish(self, event: ToolEvent) -> None: ...


class JsonlSink:
    """Appends to <work>/events.jsonl. Redis comes with the session service (migration step 7)."""

    def __init__(self, path: Path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)

    def publish(self, event: ToolEvent) -> None:
        with self.path.open("a", encoding="utf-8") as f:
            f.write(event.model_dump_json(by_alias=True) + "\n")


class MemorySink:
    def __init__(self):
        self.events: list[ToolEvent] = []

    def publish(self, event: ToolEvent) -> None:
        self.events.append(event)


class EventLog:
    """Numbers and publishes events. With `shared` (the session's events.jsonl), several processes write the same
    log (the MCP server, `tf` commands in the operator's shell): each event takes the next number under a file
    lock, so no two get the same one."""

    def __init__(self, session_id: str, sinks: list[EventSink], start_seq: int = 0, shared: Path | None = None):
        self.session_id = session_id
        self.sinks = sinks
        self._seq = start_seq
        self._lock = threading.Lock()
        self._shared = shared

    @contextmanager
    def _numbering(self):
        with self._lock:
            if self._shared is None:
                yield
                return
            if fcntl is None:              # no file locks here (not the box's Linux): re-read, best effort
                self._seq = max(self._seq, last_seq(self._shared))
                yield
                return
            self._shared.parent.mkdir(parents=True, exist_ok=True)
            with open(self._shared.with_suffix(".lock"), "a") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                try:
                    self._seq = max(self._seq, last_seq(self._shared))
                    yield
                finally:
                    fcntl.flock(lock, fcntl.LOCK_UN)

    def emit(self, type: EventType, **fields) -> ToolEvent:
        with self._numbering():
            event = ToolEvent(session_id=self.session_id, seq=self._seq, type=type, **fields)
            self._seq += 1
            for sink in self.sinks:      # inside the lock: the file gets events in number order
                sink.publish(event)
        return event


def last_seq(path: Path) -> int:
    """The number after the log's last event (0 for none). Reads only the end of the file."""
    if not path.exists():
        return 0
    with path.open("rb") as f:
        f.seek(0, os.SEEK_END)
        size = f.tell()
        f.seek(max(0, size - 65536))
        tail = f.read().decode("utf-8", errors="replace").splitlines()
    for line in reversed(tail):
        try:
            return json.loads(line)["seq"] + 1
        except (ValueError, KeyError):
            continue
    return 0
