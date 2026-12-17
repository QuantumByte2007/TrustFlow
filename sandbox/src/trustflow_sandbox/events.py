"""The session's event log: every tool call, every output line, every refusal, in order."""
from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Protocol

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
    def __init__(self, session_id: str, sinks: list[EventSink], start_seq: int = 0):
        self.session_id = session_id
        self.sinks = sinks
        self._seq = start_seq
        self._lock = threading.Lock()

    def emit(self, type: EventType, **fields) -> ToolEvent:
        with self._lock:
            event = ToolEvent(session_id=self.session_id, seq=self._seq, type=type, **fields)
            self._seq += 1
        for sink in self.sinks:
            sink.publish(event)
        return event


def last_seq(path: Path) -> int:
    """Continue numbering after a restart of the server inside the same session."""
    if not path.exists():
        return 0
    lines = path.read_text(encoding="utf-8").splitlines()
    return json.loads(lines[-1])["seq"] + 1 if lines else 0
