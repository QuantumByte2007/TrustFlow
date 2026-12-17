"""The playbook as a YAML file (playbook.yaml)."""
from __future__ import annotations

from pathlib import Path

import yaml

from trustflow.contracts.validation import Playbook


def load_playbook(path: str | Path) -> Playbook:
    return Playbook.model_validate(yaml.safe_load(Path(path).read_text(encoding="utf-8")))
