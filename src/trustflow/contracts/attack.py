"""Which ATT&CK techniques each Stratus technique exercises (attack_map.yaml, next to this file).

One reviewed table, read by the sandbox (attack_resolve, launch <T-id>, the ids on its events) and by the core
(session findings, matching graph edges). Stratus itself names tactics only, not technique ids.
"""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

import yaml

ATTACK_MAP = Path(__file__).with_name("attack_map.yaml")


@lru_cache(maxsize=4)
def attack_map(path: Path = ATTACK_MAP) -> dict[str, list[str]]:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    return {str(k): [str(i) for i in v] for k, v in data.items()}


def attack_ids(technique: str) -> list[str]:
    return list(attack_map().get(technique, []))
