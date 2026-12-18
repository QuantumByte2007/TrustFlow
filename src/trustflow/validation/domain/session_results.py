"""What a session found: one result per technique it detonated, read from the session's event log.

The verdict is the one the sandbox recorded from the tool's pass condition, never re-decided here. The output
excerpt is the tool's own output lines, already redacted by the sandbox.
"""
from __future__ import annotations

import json
from datetime import datetime

from collections.abc import Mapping

from pydantic import BaseModel, ConfigDict, Field

DETONATE = "stratus_detonate"
EXCERPT_LINES = 40


class TechniqueResult(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    session_id: str = Field(alias="sessionId")
    seq: int = Field(description="position in the session's event log")
    technique: str
    attack: list[str] = Field(default_factory=list)
    verdict: str = Field(description="holds | blocked | error")
    summary: str
    output: list[str] = Field(default_factory=list, description="the tool's last output lines, redacted")
    at: datetime


def technique_results(session_id: str, events_jsonl: str,
                      attack_map: Mapping[str, list[str]] | None = None) -> list[TechniqueResult]:
    """Every detonation with a verdict, in order. A technique tested twice appears twice: both are evidence.
    attack_map fills the ATT&CK ids of logs written before the sandbox put them on its events."""
    results, open_output = [], {}
    for line in events_jsonl.splitlines():
        try:
            e = json.loads(line)
        except ValueError:
            continue                                  # a half-written last line while the session runs
        if e.get("tool") != DETONATE:
            continue
        key = e.get("tool")
        if e.get("type") == "tool.started":
            open_output[key] = []
        elif e.get("type") == "tool.output":
            open_output.setdefault(key, []).append(e.get("text", ""))
        elif e.get("type") == "tool.finished" and e.get("verdict"):
            technique = (e.get("args") or {}).get("technique", "")
            results.append(TechniqueResult(session_id=session_id, seq=e.get("seq", 0), technique=technique,
                                           attack=e.get("attack") or list((attack_map or {}).get(technique, [])), verdict=e["verdict"],
                                           summary=e.get("text", ""), output=open_output.pop(key, [])[-EXCERPT_LINES:],
                                           at=e.get("at")))
    return results
