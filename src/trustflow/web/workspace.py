"""The project the server shows, loaded and analysed once, and loaded again when its files change.

A request costs one stat() per watched file; the analysis runs again only after an edit (a new graph.yaml from
`trustflow merge`, a new snapshot under snapshots/, an edited team.yaml or playbook.yaml). If the new files do not
load (a half-written YAML), the server keeps showing the last good state and logs why.
"""
from __future__ import annotations

import logging
import threading
from dataclasses import dataclass
from pathlib import Path

import networkx as nx

from trustflow import bootstrap
from trustflow.contracts.connection import Connection
from trustflow.contracts.graph import GraphSnapshot
from trustflow.exposure.api import Analysis, Assumptions, analyze, apply_proofs, diff, to_networkx, views
from trustflow.validation.api import Project

log = logging.getLogger("trustflow.web")


@dataclass(frozen=True)
class PreviousSnapshot:
    file: str
    taken_at: str
    new_paths: int
    removed_paths: int
    escalated: int
    exposure_before: float


@dataclass(frozen=True)
class ProjectState:
    """Everything one request reads. Immutable: a reload builds a new one and swaps it in."""

    graph_path: Path
    snapshot: GraphSnapshot
    connections: dict[str, Connection]
    assumptions: Assumptions
    analysis: Analysis
    graph: nx.DiGraph
    history: list[dict]
    previous: PreviousSnapshot | None
    project: Project | None             # None when the folder holds no validation project (team, playbook)
    session_changes: tuple[str, ...] = ()   # edges sessions and permission checks proved (web/check_evidence.py)

    @property
    def project_dir(self) -> Path:
        return self.graph_path.parent


def load_state(graph_path: Path, connections_path: Path, snapshots_dir: Path, a: Assumptions,
               overlay=None) -> ProjectState:
    snap = bootstrap.snapshots.load(graph_path)
    res = analyze(snap, a)
    session_changes: list[str] = []
    if overlay is not None:             # session verdicts on top of the collected graph; the file is not rewritten
        proofs = overlay.proofs(snap, to_networkx(snap, a), res)
        if proofs:
            snap, session_changes = apply_proofs(snap, proofs)
            res = analyze(snap, a)
    hist = views.history(bootstrap.snapshots.history(snapshots_dir), a)
    previous = None
    earlier = [h for h in hist if h["takenAt"] < snap.taken_at]
    if earlier:
        d = diff(bootstrap.snapshots.load(snapshots_dir / earlier[-1]["file"]), snap, a)
        previous = PreviousSnapshot(file=earlier[-1]["file"], taken_at=earlier[-1]["takenAt"],
                                    new_paths=len(d.new_paths), removed_paths=len(d.removed_paths),
                                    escalated=len(d.escalated_paths), exposure_before=d.exposure_before)
    project = None
    try:
        if bootstrap.is_validation_project(graph_path.parent):
            project = bootstrap.load_project(graph_path.parent)
    except Exception as exc:  # a broken team or playbook file must not take the exposure views down
        log.warning("validation project in %s not loaded: %s", graph_path.parent, exc)
    return ProjectState(graph_path=graph_path, snapshot=snap, connections=bootstrap.load_connections(connections_path),
                        assumptions=a, analysis=res, graph=to_networkx(snap, a), history=hist, previous=previous,
                        project=project, session_changes=tuple(session_changes))


class ProjectFiles:
    """Hands out the current ProjectState, reloading it when a watched file changed since the last load."""

    def __init__(self, graph_path: str | Path, connections_path: str | Path, snapshots_dir: str | Path | None = None,
                 assumptions: Assumptions | None = None, overlay=None):
        self.overlay = overlay          # session verdicts and permission checks (web/check_evidence.Overlays)
        self.graph_path = Path(graph_path)
        self.connections_path = Path(connections_path)
        self.snapshots_dir = Path(snapshots_dir) if snapshots_dir else self.graph_path.parent / "snapshots"
        self.assumptions = assumptions or Assumptions()
        self._lock = threading.Lock()
        self._stamp = self._fingerprint()
        self._state = self._load()      # fail fast at startup: a server with no data is no use
        self.last_error: str | None = None

    def current(self) -> ProjectState:
        stamp = self._fingerprint()
        if stamp == self._stamp:
            return self._state
        with self._lock:
            if stamp != self._stamp:
                try:
                    self._state = self._load()
                    self.last_error = None
                    log.info("reloaded %s", self.graph_path)
                except Exception as exc:
                    self.last_error = str(exc)
                    log.warning("reload of %s failed, still serving the previous state: %s", self.graph_path, exc)
                self._stamp = stamp      # do not retry a broken file on every request; the next edit retries
        return self._state

    def _load(self) -> ProjectState:
        return load_state(self.graph_path, self.connections_path, self.snapshots_dir, self.assumptions, self.overlay)

    def _watched(self) -> list[Path]:
        files = [self.graph_path, self.connections_path, *sorted(self.graph_path.parent.glob("*.yaml"))]
        if self.snapshots_dir.is_dir():
            files += sorted(self.snapshots_dir.glob("*.yaml"))
        return files

    def _fingerprint(self) -> tuple:
        out = []
        for f in self._watched():
            try:
                st = f.stat()
                out.append((str(f), st.st_mtime_ns, st.st_size))
            except OSError:
                out.append((str(f), None, None))
        if self.overlay is not None:
            try:
                out.append(("sessions", self.overlay.stamp()))
            except Exception:
                pass
        return tuple(out)
