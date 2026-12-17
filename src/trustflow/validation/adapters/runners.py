"""CheckRunner implementations: the PoC kit (scripts + results.tsv) and a demo runner that needs no cluster.

ADR 0006 replaces the kit runner with the sandbox container's MCP tool `kit_run_check`.
"""
from __future__ import annotations

import csv
import os
import subprocess
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from trustflow.validation.domain.engine import Plan, Project


def demo_runner(project: Project, p: Plan, kit_dir, run_id, approved_by, extra_env) -> dict[str, tuple]:
    """No cluster, no kit: mark every result of every runnable check as PASS, clearly labelled as a demo.
    Lets a technical user see the whole validate -> findings -> report flow locally before they have a sandbox."""
    out: dict[str, tuple] = {}
    runnable_ids = {pc.check.id for pc in p.runnable}
    for c in project.playbook.checks:
        if c.id not in runnable_ids:
            continue
        for r in c.results:
            out[r.label] = ("PASS", f"demo run (no cluster): would check — {r.pass_condition}", None)
    return out


def kit_runner(project: Project, p: Plan, kit_dir, run_id, approved_by, extra_env) -> dict[str, tuple]:
    """Run each allowed check's script, then read evidence/<run_id>/results.tsv. One script per check."""
    kit_dir = Path(kit_dir)
    env = {**os.environ, "RUN_ID": run_id, **extra_env}
    live = p.live and any(pc.needs_approval for pc in p.runnable)
    for pc in p.runnable:
        if pc.needs_approval and live:
            for k, v in pc.check.gates.items():
                env[k] = v
    for pc in p.runnable:
        script = kit_dir / pc.check.script
        if not script.exists():
            continue
        try:
            subprocess.run(["bash", str(script)], cwd=kit_dir, env=env, timeout=pc.check.timeout_seconds,
                           capture_output=True, text=True)
        except subprocess.TimeoutExpired:
            pass
    tsv = kit_dir / "evidence" / run_id / "results.tsv"
    out: dict[str, tuple] = {}
    log_dir = f"evidence/{run_id}"
    if tsv.exists():
        with tsv.open() as f:
            for row in csv.reader(f, delimiter="\t"):
                if len(row) >= 4:
                    script_stem, verdict, label, detail = row[0], row[1], row[2], row[3]
                    out[label] = (verdict, detail, f"{log_dir}/{script_stem}.log")
    return out
