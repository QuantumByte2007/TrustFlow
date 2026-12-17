"""Composition root: the only place that knows which adapter implements which port.

The CLI and the web layer get their repositories and loaders from here; modules never import each other's
adapters (ADR 0005). Swapping YAML files for Postgres (ADR 0002) changes this file, not the modules.
"""
from __future__ import annotations

from pathlib import Path

from trustflow.exposure.adapters.yaml_snapshots import YamlSnapshotRepository, load_snapshot, save_snapshot
from trustflow.findings.adapters.run_files import list_runs, read_run, write_run
from trustflow.governance.adapters.yaml_repository import load_connections, load_team
from trustflow.validation.adapters.yaml_repository import load_playbook
from trustflow.validation.api import Project

snapshots = YamlSnapshotRepository()


def is_validation_project(root: str | Path) -> bool:
    """A project folder can be validated when it has a playbook and a team next to its graph."""
    root = Path(root)
    return (root / "playbook.yaml").exists() and (root / "team.yaml").exists()


def load_project(root: str | Path) -> Project:
    """A project folder: graph.yaml, playbook.yaml, connections.yaml, team.yaml (fixtures/safeops is one)."""
    root = Path(root)
    return Project(graph=snapshots.load(root / "graph.yaml"), playbook=load_playbook(root / "playbook.yaml"),
                   connections=load_connections(root / "connections.yaml"), team=load_team(root / "team.yaml"),
                   root=root)


__all__ = ["is_validation_project", "list_runs", "load_connections", "load_playbook", "load_project",
           "load_snapshot", "load_team", "read_run", "save_snapshot", "snapshots", "write_run"]
