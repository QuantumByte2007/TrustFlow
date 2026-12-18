"""Domain objects -> response models (web/dto.py). The only code that knows both sides.

The CLI's `analyze --json` uses the same mappers, so the CLI and the API speak one format.
"""
from __future__ import annotations

from enum import Enum

from trustflow.exposure.api import Analysis, AttackPath, ChokePoint, CutPlan, FixRank, Sensitivity, views
from trustflow.validation.api import CheckCoverage, Plan
from trustflow.web import dto


def _text(value) -> str:
    return value.value if isinstance(value, Enum) else value


def attack_path(p: AttackPath) -> dto.AttackPathDto:
    return dto.AttackPathDto(nodes=p.nodes, likelihood=p.likelihood, entry=p.entry, jewel=p.jewel, tier=p.tier,
                             validated=p.validated, labels=p.labels)


def choke_point(c: ChokePoint) -> dto.ChokePointDto:
    return dto.ChokePointDto(node=c.node, name=c.name, paths_through=c.paths_through, pairs_cut=c.pairs_cut,
                             fix=c.fix, effort=c.effort)


def cut_plan(m: CutPlan) -> dto.CutPlanDto:
    return dto.CutPlanDto(cost=m.cost, nodes=m.nodes,
                          fixes=[dto.CutFixDto(node=f.node, fix=f.fix, effort=f.effort) for f in m.fixes],
                          fix_to_design=m.fix_to_design, uncuttable=[list(pair) for pair in m.uncuttable], note=m.note)


def fix_rank(r: FixRank) -> dto.FixRankDto:
    return dto.FixRankDto(node=r.node, name=r.name, fix=r.fix, effort=r.effort, delta_exposure=r.delta_exposure,
                          delta_per_day=r.delta_per_day, share=r.share)


def sensitivity(s: Sensitivity) -> dto.SensitivityDto:
    return dto.SensitivityDto(delta=s.delta, top=s.top, stable=s.stable, rankings=s.rankings)


def fixes(res: Analysis) -> dto.FixesDto:
    return dto.FixesDto(ranking=[fix_rank(r) for r in res.fix_ranking],
                        choke_points=[choke_point(c) for c in res.choke_points],
                        min_cut=cut_plan(res.min_cut), sensitivity=sensitivity(res.sensitivity))


def analysis(res: Analysis) -> dict:
    """The whole analysis, as `trustflow analyze --json` prints it."""
    return {"exposure": res.exposure, "paths": [attack_path(p).model_dump() for p in res.paths],
            "chokePoints": [choke_point(c).model_dump() for c in res.choke_points],
            "minCut": cut_plan(res.min_cut).model_dump(),
            "fixRanking": [fix_rank(r).model_dump() for r in res.fix_ranking],
            "sensitivity": sensitivity(res.sensitivity).model_dump()}


def path(p: AttackPath, names: dict[str, str], hops: list[views.Hop], label: str) -> dto.PathDto:
    return dto.PathDto(key=views.path_key(p), label=label, nodes=p.nodes, names=[names[n] for n in p.nodes], likelihood=round(p.likelihood, 4),
                       tier=p.tier, labels=p.labels, validated=p.validated,
                       hops=[dto.HopDto(edge=h.edge, from_=h.source, to=h.target, kind=h.kind, status=h.status, p=round(h.p, 3),
                                        attack=h.attack, evidence=h.evidence, precondition=h.precondition)
                             for h in hops])


def graph(nodes: list[views.GraphNodeView], edges: list[views.GraphEdgeView]) -> dto.GraphDto:
    return dto.GraphDto(
        nodes=[dto.GraphNodeDto(id=n.id, label=n.label, kind=n.kind, role=n.role, choke=n.choke, cut=n.cut)
               for n in nodes],
        edges=[dto.GraphEdgeDto(id=e.id, source=e.source, target=e.target, kind=e.kind, status=e.status,
                                paths=e.paths) for e in edges])


def playbook_check(cov: CheckCoverage) -> dto.PlaybookCheckDto:
    c = cov.check
    return dto.PlaybookCheckDto(
        id=c.id, title=c.title, mode=_text(c.mode), technique=c.technique, edges=cov.edges, paths=cov.paths,
        results=[dto.PlaybookResultDto(label=r.label, edges=r.edges, strength=_text(r.strength)) for r in c.results])


def plan(p: Plan) -> dto.PlanDto:
    return dto.PlanDto(path=p.path_id, operator=p.operator, operator_kind=_text(p.operator_kind), live=p.live,
                       checks=[dto.PlannedCheckDto(id=pc.check.id, title=pc.check.title, mode=_text(pc.check.mode),
                                                   edges=pc.edges, allowed=pc.allowed,
                                                   needs_approval=pc.needs_approval, denies=pc.denies)
                               for pc in p.checks])


def path_ref(r: views.PathRef) -> dto.PathRefDto:
    return dto.PathRefDto(key=r.key, label=r.label, tier=r.tier, likelihood=round(r.likelihood, 4), entry=r.entry,
                          jewel=r.jewel)


def end(e: views.End) -> dto.EndDto:
    return dto.EndDto(id=e.id, name=e.name, kind=e.kind)


def node_fix(f: views.NodeFix | None) -> dto.NodeFixDto | None:
    if f is None:
        return None
    return dto.NodeFixDto(node=f.node, name=f.name, fix=f.fix, effort=f.effort, in_cut=f.in_cut,
                          pairs_cut=f.pairs_cut,
                          delta_exposure=round(f.delta_exposure, 4) if f.delta_exposure is not None else None)


def edge_detail(d: views.EdgeDetail, verdicts: list[dto.VerdictDto], checks: list[dto.CheckRefDto]) -> dto.EdgeDetailDto:
    return dto.EdgeDetailDto(
        id=d.id, kind=d.kind, producer=d.producer, source=end(d.source), target=end(d.target), status=d.status,
        detected=d.detected, likelihood=round(d.likelihood, 4), difficulty=d.difficulty, precondition=d.precondition,
        precondition_likelihood=d.precondition_likelihood, attack=d.attack, controls=d.controls,
        evidence=d.evidence, first_seen=d.first_seen, intended=d.intended, parallel=d.parallel,
        paths=[path_ref(r) for r in d.paths], fixes=[node_fix(f) for f in d.fixes], verdicts=verdicts,
        checks=checks)


def node_detail(d: views.NodeDetail) -> dto.NodeDetailDto:
    ref = lambda r: dto.EdgeRefDto(id=r.id, kind=r.kind, status=r.status, likelihood=round(r.likelihood, 4),
                                   node=end(r.node))
    return dto.NodeDetailDto(
        id=d.id, kind=d.kind, name=d.name, role=d.role, entry=d.entry, crown_jewel=d.crown_jewel,
        evidence=d.evidence, fix=node_fix(d.fix), choke=choke_point(d.choke) if d.choke else None,
        incoming=[ref(r) for r in d.incoming], outgoing=[ref(r) for r in d.outgoing],
        paths=[path_ref(r) for r in d.paths])
