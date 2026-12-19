"""What a session found, read from the session's event log and its manual findings.

Tool results: one per technique detonated through TrustFlow's tools (the agent's, or `tf launch`). The verdict is
the one the sandbox recorded from the tool's pass condition, never re-decided here; the output excerpt is the
tool's own output lines, already redacted by the sandbox.

Manual findings: what the operator recorded, with `tf finding add` in the shell (a `finding` event in the log) or
from the web's Record finding panel (manual.jsonl in the session's folder). Worked / blocked / inconclusive map
to holds / blocked / error, so both kinds read the same way; `source` tells them apart.
"""
from __future__ import annotations

import json
from datetime import datetime

from collections.abc import Mapping

from pydantic import BaseModel, ConfigDict, Field

DETONATE = "stratus_detonate"
EXCERPT_LINES = 40
VERDICTS = {"worked": "holds", "blocked": "blocked", "inconclusive": "error"}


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
    source: str = Field(default="tool", description="tool: a detonation; manual: a finding the operator recorded")
    edges: list[str] = Field(default_factory=list, description="manual: the graph edges the operator named")
    note: str = ""
    evidence: list[str] = Field(default_factory=list, description="manual: evidence files, in the session's folder")
    recorded_by: str | None = Field(default=None, alias="recordedBy")


def manual_finding_event(*, title: str, verdict: str, attack: list[str], edges: list[str], note: str,
                         evidence: list[str], operator: str, at: datetime, seq: int) -> dict:
    """The record the web's Record finding panel stores: the same shape as the shell's `tf finding add` event."""
    if verdict not in VERDICTS:
        raise ValueError(f"verdict must be one of {', '.join(VERDICTS)}")
    return {"seq": seq, "type": "finding", "tool": "manual", "text": title.strip()[:300],
            "verdict": VERDICTS[verdict], "attack": attack, "at": at.isoformat(),
            "args": {"edges": edges, "note": note[:5000], "evidence": evidence, "operator": operator}}


def _finding(session_id: str, e: dict) -> TechniqueResult:
    a = e.get("args") or {}
    return TechniqueResult(session_id=session_id, seq=e.get("seq", 0), technique=e.get("text", ""),
                           attack=list(e.get("attack") or []), verdict=e.get("verdict") or "error",
                           summary=e.get("text", ""), output=[], at=e.get("at"), source="manual",
                           edges=list(a.get("edges") or []), note=a.get("note") or "",
                           evidence=list(a.get("evidence") or []), recorded_by=a.get("operator"))


def technique_results(session_id: str, events_jsonl: str,
                      attack_map: Mapping[str, list[str]] | None = None) -> list[TechniqueResult]:
    """Every detonation with a verdict and every manual finding, in order. A technique tested twice appears twice: both are evidence.
    attack_map fills the ATT&CK ids of logs written before the sandbox put them on its events."""
    results, open_output = [], {}
    for line in events_jsonl.splitlines():
        try:
            e = json.loads(line)
        except ValueError:
            continue                                  # a half-written last line while the session runs
        if e.get("type") == "finding":
            results.append(_finding(session_id, e))
            continue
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
