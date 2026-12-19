"""Snapshots as YAML files: the project folder layout used today (graph.yaml, snapshots/*.yaml)."""
from __future__ import annotations

from pathlib import Path

import threading
from collections import OrderedDict

import yaml

from trustflow.contracts.graph import GraphSnapshot

# libyaml's parser when PyYAML was built with it: a collected graph is thousands of lines, and the pure-Python
# parser took seconds per file.
_Loader = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
_Dumper = getattr(yaml, "CSafeDumper", yaml.SafeDumper)

# Parsed files by (path, mtime, size): a reload re-reads every archived snapshot for the history, and those do not
# change. The parsed data is kept, not the model, so every caller gets its own GraphSnapshot to change.
_CACHE: OrderedDict[tuple, object] = OrderedDict()
_CACHE_SIZE = 32
_lock = threading.Lock()


def _parsed(path: Path):
    st = path.stat()
    key = (str(path.resolve()), st.st_mtime_ns, st.st_size)
    with _lock:
        if key in _CACHE:
            _CACHE.move_to_end(key)
            return _CACHE[key]
    data = yaml.load(path.read_text(encoding="utf-8"), Loader=_Loader)
    with _lock:
        _CACHE[key] = data
        while len(_CACHE) > _CACHE_SIZE:
            _CACHE.popitem(last=False)
    return data


def load_snapshot(path: str | Path) -> GraphSnapshot:
    return GraphSnapshot.model_validate(_parsed(Path(path)))


def save_snapshot(snapshot: GraphSnapshot, path: str | Path) -> None:
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(yaml.dump(snapshot.model_dump(by_alias=True, mode="json", exclude_none=True), Dumper=_Dumper,
                             sort_keys=False, width=120, allow_unicode=False), encoding="utf-8")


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
