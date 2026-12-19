"""SessionRepository over a folder per session: session.json, events.jsonl after it closes, secrets (owner-only)."""
from __future__ import annotations

import os
import re
from pathlib import Path

from trustflow.validation.domain.sessions import Session

_ID = re.compile(r"^s-[a-z0-9-]{6,60}$")


class JsonSessionRepository:
    def __init__(self, folder: str | Path):
        self.folder = Path(folder)
        self.folder.mkdir(parents=True, exist_ok=True)

    def _dir(self, session_id: str) -> Path:
        if not _ID.match(session_id):          # ids come from URLs: never let one become a path
            raise ValueError(f"invalid session id {session_id!r}")
        d = self.folder / session_id
        d.mkdir(exist_ok=True)
        return d

    def get(self, session_id: str) -> Session | None:
        if not _ID.match(session_id):
            return None
        p = self.folder / session_id / "session.json"
        return Session.model_validate_json(p.read_text(encoding="utf-8")) if p.exists() else None

    def list(self) -> list[Session]:
        return [Session.model_validate_json(p.read_text(encoding="utf-8"))
                for p in sorted(self.folder.glob("s-*/session.json"))]

    def save(self, session: Session) -> None:
        p = self._dir(session.id) / "session.json"
        tmp = p.with_suffix(".tmp")
        tmp.write_text(session.model_dump_json(by_alias=True, indent=2), encoding="utf-8")
        os.replace(tmp, p)

    def save_events(self, session_id: str, jsonl: str) -> None:
        p = self._dir(session_id) / "events.jsonl"
        if p.exists() and p.read_text(encoding="utf-8") == jsonl:
            return              # unchanged: keep the file's time, or every project reload would think it changed
        p.write_text(jsonl, encoding="utf-8")

    def stamp(self) -> tuple:
        """Changes whenever a session's saved log does: one stat() per session."""
        out = []
        for p in sorted(self.folder.glob("s-*/events.jsonl")):
            try:
                st = p.stat()
                out.append((p.parent.name, st.st_mtime_ns, st.st_size))
            except OSError:
                pass
        return tuple(out)

    def events(self, session_id: str) -> str:
        p = self.folder / session_id / "events.jsonl"
        return p.read_text(encoding="utf-8") if _ID.match(session_id) and p.exists() else ""

    def save_secret(self, session_id: str, name: str, value: str) -> None:
        p = self._dir(session_id) / name
        p.write_text(value, encoding="utf-8")
        p.chmod(0o600)
