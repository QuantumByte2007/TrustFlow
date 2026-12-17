"""Connections and team as YAML files (connections.yaml, team.yaml)."""
from __future__ import annotations

from pathlib import Path

import yaml

from trustflow.contracts.connection import Connection
from trustflow.contracts.validation import Team


def load_connections(path: str | Path) -> dict[str, Connection]:
    items = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or []
    return {c.id: c for c in (Connection.model_validate(i) for i in items)}


def load_team(path: str | Path) -> Team:
    return Team.model_validate(yaml.safe_load(Path(path).read_text(encoding="utf-8")))
