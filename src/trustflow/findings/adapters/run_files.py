"""A validation run on disk: <project>/runs/<run id>/ with run.json, evidence.json, graph.yaml, findings.json,
findings.md and notifications.json."""
from __future__ import annotations

import json
from pathlib import Path

import yaml

from trustflow.contracts.evidence import Evidence
from trustflow.contracts.graph import GraphSnapshot
from trustflow.contracts.validation import RunRecord
from trustflow.findings.domain.findings import Finding

FILES = ("run.json", "evidence.json", "graph.yaml", "findings.md", "findings.json", "notifications.json")


def write_run(outdir: str | Path, rec: RunRecord, evidence: list[Evidence], graph_after: GraphSnapshot,
              findings: list[Finding], markdown: str, notifications: dict[str, str]) -> Path:
    out = Path(outdir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "run.json").write_text(rec.model_dump_json(by_alias=True, indent=2), encoding="utf-8")
    (out / "evidence.json").write_text(json.dumps([e.model_dump(by_alias=True, mode="json") for e in evidence], indent=2), encoding="utf-8")
    (out / "graph.yaml").write_text(yaml.safe_dump(graph_after.model_dump(by_alias=True, mode="json", exclude_none=True),
                                                   sort_keys=False, width=120), encoding="utf-8")
    (out / "findings.json").write_text(json.dumps([f.__dict__ for f in findings], indent=2, default=str), encoding="utf-8")
    (out / "findings.md").write_text(markdown, encoding="utf-8")
    (out / "notifications.json").write_text(json.dumps(notifications, indent=2), encoding="utf-8")
    return out


def list_runs(project_root: str | Path) -> list[str]:
    """Run ids with findings, newest first."""
    runs_dir = Path(project_root) / "runs"
    if not runs_dir.exists():
        return []
    return sorted((d.name for d in runs_dir.glob("*") if (d / "findings.json").exists()), reverse=True)


def read_run(project_root: str | Path, run_id: str) -> dict:
    d = Path(project_root) / "runs" / run_id
    return {"id": run_id, "findings": json.loads((d / "findings.json").read_text(encoding="utf-8")),
            "run": json.loads((d / "run.json").read_text(encoding="utf-8"))}
