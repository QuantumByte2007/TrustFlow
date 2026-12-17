"""Validation: plan, run, evidence, graph update and findings.

A project directory holds graph.yaml, playbook.yaml, connections.yaml and team.yaml (fixtures/safeops is one).
The kit (the PoC scripts) lives elsewhere and keeps its own guard rails in config.env. TrustFlow chooses which
checks to run, enforces scope and roles, runs the kit, and turns the results file into evidence, a new graph and
findings.
"""
from __future__ import annotations

import csv
import os
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import yaml

from trustflow.governance.domain.scope import Action, check as scope_check
from trustflow.exposure.domain.analysis import Analysis, analyze
from trustflow.exposure.domain.model import Assumptions
from trustflow.contracts.connection import Connection
from trustflow.contracts.graph import GraphSnapshot
from trustflow.contracts.validation import Check, Playbook, RunRecord, StepResult, Team

KIT_RESULT_TO_VERDICT = {"PASS": "holds", "FAIL": "blocked", "ERROR": "error", "SKIP": None, "MISSING": None}


@dataclass
class Project:
    graph: GraphSnapshot
    playbook: Playbook
    connections: dict[str, Connection]
    team: Team
    root: Path

    @classmethod
    def load(cls, root: str | Path) -> "Project":
        from trustflow.cli import load_connections
        from trustflow.exposure.domain.model import load_snapshot

        root = Path(root)
        return cls(
            graph=load_snapshot(root / "graph.yaml"),
            playbook=Playbook.model_validate(yaml.safe_load((root / "playbook.yaml").read_text())),
            connections=load_connections(root / "connections.yaml"),
            team=Team.model_validate(yaml.safe_load((root / "team.yaml").read_text())),
            root=root,
        )


@dataclass
class PlannedCheck:
    check: Check
    edges: list[str]
    allowed: bool
    denies: list[str] = field(default_factory=list)
    needs_approval: bool = False


@dataclass
class Plan:
    path_id: str | None
    connection_id: str
    operator: str
    operator_kind: str
    live: bool
    checks: list[PlannedCheck]

    @property
    def runnable(self) -> list[PlannedCheck]:
        return [p for p in self.checks if p.allowed]


def _path_edges(res: Analysis, path_id: str) -> set[str]:
    """Edge ids on the labelled path (e.g. 'B'), taken from the analysis' own paths."""
    out: set[str] = set()
    for p in res.paths:
        if path_id in p.labels:
            out.update(f"{u}->{v}" for u, v in zip(p.nodes, p.nodes[1:]))
    return out


def plan(project: Project, *, operator: str, connection_id: str, path_id: str | None = None,
         check_ids: list[str] | None = None, live: bool = False, a: Assumptions | None = None) -> Plan:
    a = a or Assumptions()
    res = analyze(project.graph, a)
    member = project.team.get(operator)
    operator_kind = member.kind if member else "human"
    edge_index = {(e.from_.id, e.to.id): e.id for e in project.graph.edges}

    # which checks are in scope of this request
    chosen: list[Check] = []
    wanted_pairs = None
    if path_id:
        wanted_pairs = _path_edges(res, path_id)
    for c in project.playbook.checks:
        if check_ids is not None:
            if c.id in check_ids:
                chosen.append(c)
            continue
        if path_id is None:
            chosen.append(c)
            continue
        # a check belongs to the path if any of its mapped edges is on that path
        ce = {eid for r in c.results for eid in r.edges}
        on_path = any(f"{u}->{v}" in wanted_pairs for (u, v), eid in edge_index.items() if eid in ce)
        if on_path:
            chosen.append(c)

    planned: list[PlannedCheck] = []
    for c in chosen:
        denies: list[str] = []
        is_live = c.mode == "live"
        if is_live and not live:
            denies.append("live check: pass --live and an approval to run it")
        # role: only a validator (human or agent) may run
        if member is None:
            denies.append(f"unknown operator {operator} (add them to team.yaml)")
        elif "validator" not in member.roles:
            denies.append(f"{operator} does not hold the validator role")
        # scope: the kit's technique and namespaces must pass the connection policy.
        # a check with no namespace is cluster/app level: scope it to the connection's cluster so it is not "unscoped".
        conn = project.connections.get(connection_id)
        cluster = conn.scope.clusters[0] if conn and conn.scope.clusters else None
        namespaces = c.namespaces or [None]
        for ns in namespaces:
            d = scope_check(Action(connectionId=connection_id, operation="validate", technique=c.technique,
                                   namespace=ns, cluster=cluster if ns is None else None,
                                   dryRun=not (is_live and live),
                                   runApprovedBy="plan" if is_live else None), project.connections)
            if not d.allow:
                denies += [f"scope[{ns or '*'}]: {r}" for r in d.reasons]
        edges = sorted({eid for r in c.results for eid in r.edges})
        planned.append(PlannedCheck(check=c, edges=edges, allowed=not denies, denies=denies,
                                    needs_approval=is_live))
    return Plan(path_id=path_id, connection_id=connection_id, operator=operator, operator_kind=operator_kind,
                live=live, checks=planned)


def authorize_live(project: Project, operator: str, approved_by: str | None) -> list[str]:
    """Return the reasons a live run is refused (empty = allowed). Four-eyes, human approver, not the operator."""
    problems: list[str] = []
    if approved_by is None:
        return ["a live run needs --approved-by <member with the approver role>"]
    approver = project.team.get(approved_by)
    if approver is None:
        problems.append(f"approver {approved_by} is not in team.yaml")
    else:
        if "approver" not in approver.roles:
            problems.append(f"{approved_by} does not hold the approver role")
        if approver.kind != "human":
            problems.append(f"{approved_by} is not human: an agent cannot approve a live run")
    if approved_by == operator:
        problems.append("the operator cannot approve their own run (four-eyes)")
    return problems


def run(project: Project, p: Plan, kit_dir: str | Path, *, approved_by: str | None = None,
        run_id: str | None = None, env: dict | None = None,
        runner=None) -> RunRecord:
    """Run the planned, allowed checks via the kit and collect results. `runner` is injectable for tests."""
    run_id = run_id or datetime.now(timezone.utc).strftime("run-%Y%m%dT%H%M%SZ")
    live = p.live and any(pc.needs_approval for pc in p.runnable)
    rec = RunRecord(id=run_id, graph=project.graph.name, playbook=project.playbook.name,
                    connectionId=p.connection_id, operator=p.operator, operatorKind=p.operator_kind,
                    approvedBy=approved_by if live else None, live=live,
                    selection=p.path_id or "selected checks",
                    checks=[pc.check.id for pc in p.runnable],
                    denied={pc.check.id: pc.denies for pc in p.checks if not pc.allowed})
    label_map = {r.label: (c, r) for c in project.playbook.checks for r in c.results}
    results = (runner or _kit_runner)(project, p, kit_dir, run_id, approved_by if live else None, env or {})
    for label, (kit_result, detail, log) in results.items():
        c, r = label_map.get(label, (None, None))
        if r is None:
            continue
        rec.steps.append(StepResult(checkId=c.id, label=label, kitResult=kit_result,
                                    verdict=KIT_RESULT_TO_VERDICT.get(kit_result), edges=r.edges,
                                    strength=r.strength, detail=detail, log=log))
    rec.finished_at = datetime.now(timezone.utc)
    return rec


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


def _kit_runner(project: Project, p: Plan, kit_dir, run_id, approved_by, extra_env) -> dict[str, tuple]:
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
