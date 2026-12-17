"""Snapshots as YAML files: the project folder layout used today (graph.yaml, snapshots/*.yaml)."""
from __future__ import annotations

from pathlib import Path

import yaml

from trustflow.contracts.graph import GraphSnapshot


def load_snapshot(path: str | Path) -> GraphSnapshot:
    return GraphSnapshot.model_validate(yaml.safe_load(Path(path).read_text(encoding="utf-8")))


def save_snapshot(snapshot: GraphSnapshot, path: str | Path) -> None:
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(yaml.safe_dump(snapshot.model_dump(by_alias=True, mode="json", exclude_none=True),
                                  sort_keys=False, width=120), encoding="utf-8")


class YamlSnapshotRepository:
    """SnapshotRepository over plain files. A Postgres implementation can replace it (ADR 0002)."""

    def load(self, ref: str | Path) -> GraphSnapshot:
        return load_snapshot(ref)

    def save(self, snapshot: GraphSnapshot, ref: str | Path) -> None:
        save_snapshot(snapshot, ref)

    def history(self, folder: str | Path | None) -> list[tuple[str, GraphSnapshot]]:
        folder = Path(folder) if folder else None
        if not folder or not folder.is_dir():
            return []
        return [(f.name, load_snapshot(f)) for f in sorted(folder.glob("*.y*ml"))]
