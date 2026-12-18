"""The projects a server shows (ADR 0007), and which one a request is about.

A request names its project in the path, /api/projects/{project}/... and /ws/projects/{project}/...; the older
/api/... routes mean the default (first) project. Each project has its own loaded graph (ProjectFiles), its own
campaigns and sessions, and its own terminal hub; logins are the workspace's.

New project folders are picked up when the project list is read, so `trustflow project add` needs no restart.
"""
from __future__ import annotations

import logging
import threading
from dataclasses import dataclass, field
from typing import Callable

from fastapi import HTTPException, Request, WebSocket

from trustflow.workspace.api import ProjectSpec

log = logging.getLogger("trustflow.web")


@dataclass
class ProjectRuntime:
    spec: ProjectSpec
    files: object | None                 # ProjectFiles, once the project has a graph.yaml
    validation: object | None            # bootstrap.ValidationServices, when the project can run sessions
    terminals: object | None = None      # TerminalHub
    error: str | None = None             # why sessions are off, when they failed to load
    make_files: Callable[[], object] | None = field(default=None, repr=False)

    @property
    def id(self) -> str:
        return self.spec.id

    def current(self):
        """The project's loaded state; 409 until it has been scanned."""
        if self.files is None and self.make_files is not None and self.spec.scanned:
            self.files = self.make_files()
        if self.files is None:
            raise HTTPException(409, f"project {self.id} has no graph yet: trustflow project scan {self.spec.root}")
        return self.files.current()


class Projects:
    def __init__(self, discover: Callable[[], list[ProjectSpec]], build: Callable[[ProjectSpec], ProjectRuntime]):
        self._discover, self._build = discover, build
        self._by_id: dict[str, ProjectRuntime] = {}
        self._order: list[str] = []
        self._lock = threading.Lock()
        self.refresh()

    def refresh(self) -> list[ProjectRuntime]:
        """Read the project folders again; build the new ones. A project that fails to load is logged and skipped."""
        try:
            specs = self._discover()
        except Exception as exc:                        # a broken workspace.yaml keeps the projects already loaded
            log.warning("workspace not reloaded: %s", exc)
            return self.all()
        with self._lock:
            for spec in specs:
                if spec.id not in self._by_id:
                    try:
                        self._by_id[spec.id] = self._build(spec)
                    except Exception as exc:
                        log.warning("project %s not loaded: %s", spec.id, exc)
                        continue
                else:
                    self._by_id[spec.id].spec = spec    # name or description edited
            self._order = [s.id for s in specs if s.id in self._by_id] or self._order
            return self.all()

    def all(self) -> list[ProjectRuntime]:
        return [self._by_id[i] for i in self._order]

    def get(self, pid: str) -> ProjectRuntime | None:
        if pid not in self._by_id:
            self.refresh()
        return self._by_id.get(pid)

    @property
    def default(self) -> ProjectRuntime:
        if not self._order:
            raise HTTPException(404, "this workspace has no project yet: trustflow project add")
        return self._by_id[self._order[0]]


def project_of(conn: Request | WebSocket) -> ProjectRuntime:
    projects: Projects = conn.app.state.projects
    pid = conn.path_params.get("project")
    if pid is None:
        return projects.default
    p = projects.get(pid)
    if p is None:
        raise HTTPException(404, f"no project {pid!r}")
    return p
