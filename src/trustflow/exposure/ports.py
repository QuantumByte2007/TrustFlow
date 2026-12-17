"""What the exposure module needs from outside: somewhere to read and write snapshots."""
from __future__ import annotations

from pathlib import Path
from typing import Protocol

from trustflow.contracts.graph import GraphSnapshot


class SnapshotRepository(Protocol):
    def load(self, ref: str | Path) -> GraphSnapshot: ...

    def save(self, snapshot: GraphSnapshot, ref: str | Path) -> None: ...

    def history(self, folder: str | Path | None) -> list[tuple[str, GraphSnapshot]]:
        """Earlier snapshots as (name, snapshot), oldest file name first; empty when there are none."""
        ...
