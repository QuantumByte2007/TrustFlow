"""What this session has changed in the cluster, so cleanup and Stop know what to revert."""
from __future__ import annotations

import json
from pathlib import Path


class SessionState:
    def __init__(self, work_dir: Path):
        self.work_dir = work_dir
        self._file = work_dir / "state.json"
        self._stop = work_dir / "STOP"
        data = json.loads(self._file.read_text(encoding="utf-8")) if self._file.exists() else {}
        self.warm: set[str] = set(data.get("warm", []))     # techniques with resources in the cluster
        self.calls: dict[str, int] = data.get("calls", {})

    @property
    def stopped(self) -> bool:
        """Set by Stop (core runs `trustflow-sandbox stop` in the container). Only cleanup runs afterwards."""
        return self._stop.exists()

    def stop(self) -> None:
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self._stop.touch()

    def count(self, tool: str) -> None:
        self.calls[tool] = self.calls.get(tool, 0) + 1
        self.save()

    def save(self) -> None:
        self.work_dir.mkdir(parents=True, exist_ok=True)
        self._file.write_text(json.dumps({"warm": sorted(self.warm), "calls": self.calls}), encoding="utf-8")
