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


def path(p: AttackPath, names: dict[str, str], hops: list[views.Hop]) -> dto.PathDto:
    return dto.PathDto(nodes=p.nodes, names=[names[n] for n in p.nodes], likelihood=round(p.likelihood, 4),
                       tier=p.tier, labels=p.labels, validated=p.validated,
                       hops=[dto.HopDto(from_=h.source, to=h.target, kind=h.kind, status=h.status, p=round(h.p, 3),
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
