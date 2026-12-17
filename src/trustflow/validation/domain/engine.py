"""Validation domain: which checks prove a path, what scope and roles allow, and the run record. No I/O:
checks run through a CheckRunner (validation/adapters/runners.py) and projects are loaded by bootstrap.py.

A project directory holds graph.yaml, playbook.yaml, connections.yaml and team.yaml (fixtures/safeops is one).
The kit (the PoC scripts) lives elsewhere and keeps its own guard rails in config.env. TrustFlow chooses which
checks to run, enforces scope and roles, runs the kit, and turns the results file into evidence, a new graph and
findings.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from trustflow.contracts.connection import Connection
from trustflow.contracts.graph import GraphSnapshot
from trustflow.contracts.validation import Check, Playbook, RunRecord, StepResult, Team
from trustflow.exposure.api import Analysis, Assumptions, analyze
from trustflow.governance.api import Action, check_scope as scope_check
from trustflow.validation.ports import CheckRunner

KIT_RESULT_TO_VERDICT = {"PASS": "holds", "FAIL": "blocked", "ERROR": "error", "SKIP": None, "MISSING": None}


@dataclass
class Project:
    graph: GraphSnapshot
    playbook: Playbook
    connections: dict[str, Connection]
    team: Team
    root: Path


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


def run(project: Project, p: Plan, kit_dir: str | Path, *, runner: CheckRunner, approved_by: str | None = None,
        run_id: str | None = None, env: dict | None = None) -> RunRecord:
    """Run the planned, allowed checks with `runner` (the kit, or the demo) and collect the results."""
    run_id = run_id or datetime.now(timezone.utc).strftime("run-%Y%m%dT%H%M%SZ")
    live = p.live and any(pc.needs_approval for pc in p.runnable)
    rec = RunRecord(id=run_id, graph=project.graph.name, playbook=project.playbook.name,
                    connectionId=p.connection_id, operator=p.operator, operatorKind=p.operator_kind,
                    approvedBy=approved_by if live else None, live=live,
                    selection=p.path_id or "selected checks",
                    checks=[pc.check.id for pc in p.runnable],
                    denied={pc.check.id: pc.denies for pc in p.checks if not pc.allowed})
    label_map = {r.label: (c, r) for c in project.playbook.checks for r in c.results}
    results = runner(project, p, kit_dir, run_id, approved_by if live else None, env or {})
    for label, (kit_result, detail, log) in results.items():
        c, r = label_map.get(label, (None, None))
        if r is None:
            continue
        rec.steps.append(StepResult(checkId=c.id, label=label, kitResult=kit_result,
                                    verdict=KIT_RESULT_TO_VERDICT.get(kit_result), edges=r.edges,
                                    strength=r.strength, detail=detail, log=log))
    rec.finished_at = datetime.now(timezone.utc)
    return rec


@dataclass(frozen=True)
class CheckCoverage:
    """Which edges a playbook check proves, and which named paths those edges are on."""

    check: Check
    edges: list[str]
    paths: list[str]


def playbook_coverage(playbook: Playbook, snapshot: GraphSnapshot, res: Analysis) -> list[CheckCoverage]:
    edge_pair = {(e.from_.id, e.to.id): e.id for e in snapshot.edges}
    path_of_edge: dict[str, list[str]] = {}
    for p in res.paths:
        for u, v in zip(p.nodes, p.nodes[1:]):
            eid = edge_pair.get((u, v))
            if eid:
                labels = path_of_edge.setdefault(eid, [])
                labels.extend(lab for lab in p.labels if lab not in labels)
    out = []
    for c in playbook.checks:
        edges = sorted({eid for r in c.results for eid in r.edges})
        out.append(CheckCoverage(check=c, edges=edges,
                                 paths=sorted({lab for eid in edges for lab in path_of_edge.get(eid, [])})))
    return out
