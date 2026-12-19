"""PermissionCheckRepository over a folder: one JSON file per check, named by its id (which sorts by time)."""
from __future__ import annotations

import json
import os
from dataclasses import asdict
from datetime import datetime
from pathlib import Path

from trustflow.validation.domain.permissions import EdgeVerdict, PermissionCheck


class JsonPermissionChecks:
    def __init__(self, folder: str | Path):
        self.folder = Path(folder)

    def save(self, check: PermissionCheck) -> None:
        self.folder.mkdir(parents=True, exist_ok=True)
        data = {"id": check.id, "at": check.at.isoformat(), "by": check.by, "context": check.context,
                "skipped": check.skipped, "verdicts": [asdict(v) for v in check.verdicts]}
        p = self.folder / f"{check.id}.json"
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=1), encoding="utf-8")
        os.replace(tmp, p)

    def latest(self) -> PermissionCheck | None:
        files = sorted(self.folder.glob("pc-*.json")) if self.folder.is_dir() else []
        if not files:
            return None
        d = json.loads(files[-1].read_text(encoding="utf-8"))
        return PermissionCheck(id=d["id"], at=datetime.fromisoformat(d["at"]), by=d["by"], context=d["context"],
                               skipped=d.get("skipped") or {},
                               verdicts=[EdgeVerdict(**{**v, "asked": tuple(v["asked"])}) for v in d["verdicts"]])

    def stamp(self) -> tuple:
        if not self.folder.is_dir():
            return ()
        return tuple((p.name, p.stat().st_mtime_ns) for p in sorted(self.folder.glob("pc-*.json")))
