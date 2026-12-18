"""Exposure views: overview, SLA, history, charts, paths, graph, fixes, OpenGraph export."""
from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, Query

from trustflow.exposure.api import to_opengraph, views
from trustflow.web import dto, mappers
from trustflow.web.routers.deps import state
from trustflow.web.workspace import ProjectState

router = APIRouter(prefix="/api", tags=["exposure"])
State = Annotated[ProjectState, Depends(state)]


@router.get("/overview", response_model=dto.OverviewDto)
def overview(s: State):
    snap, res, g, a = s.snapshot, s.analysis, s.graph, s.assumptions
    prev = s.previous
    return dto.OverviewDto(
        snapshot=snap.name, taken_at=snap.taken_at, exposure=res.exposure, paths=len(res.paths),
        tiers=views.tier_counts(res), entries=sum(1 for n in snap.nodes if n.entry),
        jewels=sum(1 for n in snap.nodes if n.crown_jewel), edges=len(snap.edges), edge_status=res.edge_counts,
        detection=views.detection_counts(snap), min_cut=mappers.cut_plan(res.min_cut),
        top_choke=mappers.choke_point(res.choke_points[0]) if res.choke_points else None,
        sensitivity_stable=res.sensitivity.stable,
        projection=[dto.ProjectionPointDto(**p) for p in views.projection(snap, res.fix_ranking, a)],
        exposure_ceiling=views.exposure_ceiling(res, g, a),
        sla=dto.SlaSummaryDto(**{k: v for k, v in views.sla_points(snap, res, g, a).items() if k != "points"}),
        previous=dto.PreviousSnapshotDto(file=prev.file, taken_at=prev.taken_at, new_paths=prev.new_paths,
                                         removed_paths=prev.removed_paths, escalated=prev.escalated,
                                         exposure_before=prev.exposure_before) if prev else None)


@router.get("/sla")
def sla(s: State, days_ahead: int = Query(0, alias="daysAhead", ge=0, le=365)):
    return views.sla_points(s.snapshot, s.analysis, s.graph, s.assumptions, days_ahead)


@router.get("/history")
def history(s: State):
    return s.history


@router.get("/charts")
def charts(s: State):
    return {"owners": views.owners(s.analysis, s.graph), "flows": views.flows(s.analysis, s.graph),
            "names": views.node_names(s.graph)}


@router.get("/paths", response_model=list[dto.PathDto])
def paths(s: State):
    names, labels = views.node_names(s.graph), views.path_labels(s.analysis)
    return [mappers.path(p, names, views.path_hops(s.graph, p), labels[views.path_key(p)]) for p in s.analysis.paths]


@router.get("/graph", response_model=dto.GraphDto)
def graph(s: State):
    return mappers.graph(*views.graph_view(s.graph, s.analysis))


@router.get("/fixes", response_model=dto.FixesDto)
def fixes(s: State):
    return mappers.fixes(s.analysis)


@router.get("/export/opengraph")
def export_opengraph(s: State):
    return to_opengraph(s.snapshot, s.assumptions)
