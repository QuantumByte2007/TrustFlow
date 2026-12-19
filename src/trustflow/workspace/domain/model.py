"""A workspace holds projects; a project is one cluster (or one graph) with its own scans, campaigns and sessions.

What a workspace shares: the people (team), their logins, the key that signs session policies, and the agent
runtime. What each project owns: its connections, its sandbox targets, its graph and snapshots, its campaigns and
sessions. Nothing here knows about kind or any other cluster flavour: a project names a kubectl context.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

PROJECT_ID = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")


def project_id(text: str) -> str:
    """A folder or a name as a project id: lowercase, dashes, at most 63 characters."""
    pid = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:63]
    if not PROJECT_ID.match(pid):
        raise ValueError(f"{text!r} does not make a project id (lowercase letters, digits and dashes)")
    return pid


@dataclass(frozen=True)
class Cluster:
    """Where `trustflow project scan` reads from: a kubectl context, in the default kubeconfig or a given one."""

    context: str
    kubeconfig: Path | None = None


@dataclass(frozen=True)
class ProjectSpec:
    id: str
    name: str
    root: Path
    description: str = ""
    cluster: Cluster | None = None

    @property
    def graph(self) -> Path:
        return self.root / "graph.yaml"

    @property
    def connections(self) -> Path:
        return self.root / "connections.yaml"

    @property
    def snapshots(self) -> Path:
        return self.root / "snapshots"

    @property
    def sandbox(self) -> Path:
        return self.root / "sandbox.yaml"

    @property
    def declarations(self) -> Path:
        return self.root / "declarations.yaml"

    @property
    def scans(self) -> Path:
        return self.root / "scans"

    @property
    def state(self) -> Path:
        return self.root / "state"

    @property
    def scanned(self) -> bool:
        return self.graph.is_file()


@dataclass(frozen=True)
class WorkspaceSpec:
    root: Path
    name: str
    team: Path
    users: Path
    key: Path
    agents: dict | None = None          # sandbox.yaml's `agents:` section, the default for every project
    projects: list[ProjectSpec] = field(default_factory=list)
    tools: dict[str, Path] = field(default_factory=dict)    # collector binaries, e.g. {"kubehound": ...}

    @property
    def state(self) -> Path:
        return self.root / "state"

    @property
    def projects_dir(self) -> Path:
        return self.root / "projects"

    def project(self, pid: str) -> ProjectSpec:
        for p in self.projects:
            if p.id == pid:
                return p
        raise KeyError(f"no project {pid!r} in workspace {self.root} (projects: {', '.join(self.ids) or 'none'})")

    @property
    def ids(self) -> list[str]:
        return [p.id for p in self.projects]
