"""TrustFlow API and web UI (read-only views of one snapshot, plus the scope checker).

Run:  trustflow serve --graph fixtures/safeops/graph.yaml --connections fixtures/safeops/connections.yaml
"""
from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, Query
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from trustflow.exposure.domain import views as dashboard
from trustflow.governance.adapters.auth import describe
from trustflow.governance.domain.scope import Action, Decision, check
from trustflow.exposure.adapters.opengraph import to_opengraph
from trustflow.exposure.domain.analysis import analyze, exposure_score
from trustflow.exposure.domain.model import Assumptions, load_snapshot, to_networkx
from trustflow.exposure.domain.rules import Tier

STATIC = Path(__file__).parent / "static"


def _projection(snap, ranking, a: Assumptions) -> list[dict]:
    """Exposure if the ranked fixes land one after another (what the trend chart shows today)."""
    g = to_networkx(snap, a)
    points = [{"step": "today", "exposure": exposure_score(g, a)}]
    for r in ranking:
        if points[-1]["exposure"] == 0:
            break
        if r["node"] in g:
            g.remove_node(r["node"])
            points.append({"step": r["node"], "exposure": exposure_score(g, a), "effort": r["effort"]})
    return points


def create_app(graph_path: str, connections_path: str, snapshots_dir: str | None = None) -> FastAPI:
    from trustflow.cli import load_connections

    snap = load_snapshot(graph_path)
    conns = load_connections(connections_path)
    a = Assumptions()
    res = analyze(snap, a)
    g = to_networkx(snap, a)
    app = FastAPI(title="TrustFlow", version="0.1.0.dev0")
    hist_dir = Path(snapshots_dir) if snapshots_dir else Path(graph_path).parent / "snapshots"
    hist = dashboard.history(hist_dir, a)
    previous = None
    earlier = [h for h in hist if h["takenAt"] < snap.taken_at]
    if earlier:
        from trustflow.exposure.domain.diff import diff
        base = load_snapshot(hist_dir / earlier[-1]["file"])
        d = diff(base, snap, a)
        previous = {"file": earlier[-1]["file"], "takenAt": earlier[-1]["takenAt"], "newPaths": len(d.new_paths),
                    "removedPaths": len(d.removed_paths), "escalated": len(d.escalated_paths),
                    "exposureBefore": d.exposure_before}

    @app.get("/api/overview")
    def overview():
        tiers = {t: sum(1 for p in res.paths if p.tier == t) for t in (x.value for x in Tier.most_urgent_first())}
        detected = {k: sum(1 for e in snap.edges if e.detected == k) for k in ("yes", "no", "untested")}
        return {
            "snapshot": snap.name, "takenAt": snap.taken_at,
            "exposure": res.exposure,
            "paths": len(res.paths), "tiers": tiers,
            "entries": sum(1 for n in snap.nodes if n.entry), "jewels": sum(1 for n in snap.nodes if n.crown_jewel),
            "edges": len(snap.edges), "edgeStatus": res.edge_counts, "detection": detected,
            "minCut": res.min_cut, "topChoke": res.choke_points[0] if res.choke_points else None,
            "sensitivityStable": res.sensitivity["stable"],
            "projection": _projection(snap, res.fix_ranking, a),
            "exposureCeiling": dashboard.exposure_ceiling(res, g, a),
            "sla": {k: v for k, v in dashboard.sla_points(snap, res, g, a).items() if k != "points"},
            "previous": previous,
        }

    @app.get("/api/sla")
    def sla(days_ahead: int = Query(0, alias="daysAhead", ge=0, le=365)):
        return dashboard.sla_points(snap, res, g, a, days_ahead)

    @app.get("/api/history")
    def history():
        return hist

    @app.get("/api/charts")
    def charts():
        return {"owners": dashboard.owners(res, g), "flows": dashboard.flows(res, g),
                "names": {n: d["name"] for n, d in g.nodes(data=True)}}

    @app.get("/api/paths")
    def paths():
        return [{"nodes": p.nodes, "names": [g.nodes[n]["name"] for n in p.nodes], "likelihood": round(p.likelihood, 4),
                 "tier": p.tier, "labels": p.labels, "validated": p.validated,
                 "hops": [{"from": u, "to": v, "kind": g[u][v]["kind"], "status": g[u][v]["status"],
                           "p": round(g[u][v]["p"], 3), "attack": g[u][v]["attack"], "evidence": g[u][v]["evidence"],
                           "precondition": g[u][v]["precondition"]} for u, v in zip(p.nodes, p.nodes[1:])]}
                for p in res.paths]

    @app.get("/api/graph")
    def graph():
        chokes = {c["node"] for c in res.choke_points if c["pairsCut"] >= 2}
        return {"nodes": [{"id": n, "label": d["name"], "kind": d["kind"],
                           "role": "entry" if d["entry"] else "jewel" if d["jewel"] else "pivot",
                           "choke": n in chokes, "cut": n in res.min_cut["nodes"]} for n, d in g.nodes(data=True)],
                "edges": [{"id": d["id"], "source": u, "target": v, "kind": d["kind"], "status": d["status"],
                           "paths": d["paths"]} for u, v, d in g.edges(data=True)]}

    @app.get("/api/fixes")
    def fixes():
        return {"ranking": res.fix_ranking, "chokePoints": res.choke_points, "minCut": res.min_cut,
                "sensitivity": res.sensitivity}

    @app.get("/api/connections")
    def connections():
        return [{**c.model_dump(by_alias=True, mode="json", exclude={"auth"}), "authMethod": c.auth.method,
                 "authDescription": describe(c)} for c in conns.values()]

    @app.post("/api/scope/check", response_model=Decision)
    def scope_check(action: Action):
        return check(action, conns)

    @app.get("/api/export/opengraph")
    def export_opengraph():
        return to_opengraph(snap, a)

    # ---- validation (actors, playbook coverage, plan, latest findings) ----
    project = None
    try:
        from trustflow.validation.domain.engine import Project
        proj_dir = Path(graph_path).parent
        if (proj_dir / "playbook.yaml").exists() and (proj_dir / "team.yaml").exists():
            project = Project.load(proj_dir)
    except Exception:
        project = None

    @app.get("/api/validation")
    def validation_available():
        return {"enabled": project is not None, "project": str(Path(graph_path).parent) if project else None}

    @app.get("/api/actors")
    def actors():
        if not project:
            return []
        return [m.model_dump(by_alias=True) for m in project.team.members]

    @app.get("/api/playbook")
    def playbook():
        if not project:
            return {"checks": []}
        edge_pair = {(e.from_.id, e.to.id): e.id for e in snap.edges}
        path_of_edge: dict[str, list[str]] = {}
        for p in res.paths:
            for u, v in zip(p.nodes, p.nodes[1:]):
                eid = edge_pair.get((u, v))
                if eid:
                    path_of_edge.setdefault(eid, [])
                    for lab in p.labels:
                        if lab not in path_of_edge[eid]:
                            path_of_edge[eid].append(lab)
        checks = []
        for c in project.playbook.checks:
            edges = sorted({eid for r in c.results for eid in r.edges})
            paths = sorted({lab for eid in edges for lab in path_of_edge.get(eid, [])})
            checks.append({"id": c.id, "title": c.title, "mode": c.mode, "technique": c.technique,
                           "edges": edges, "paths": paths,
                           "results": [{"label": r.label, "edges": r.edges, "strength": r.strength} for r in c.results]})
        return {"name": project.playbook.name, "checks": checks}

    @app.get("/api/validation/plan")
    def validation_plan(operator: str, connection: str, path: str | None = None, live: bool = False):
        from trustflow.validation.domain.engine import plan as make_plan
        if not project:
            return {"checks": []}
        p = make_plan(project, operator=operator, connection_id=connection, path_id=path, live=live, a=a)
        return {"path": p.path_id, "operator": p.operator, "operatorKind": p.operator_kind, "live": p.live,
                "checks": [{"id": pc.check.id, "title": pc.check.title, "mode": pc.check.mode, "edges": pc.edges,
                            "allowed": pc.allowed, "needsApproval": pc.needs_approval, "denies": pc.denies}
                           for pc in p.checks]}

    @app.get("/api/findings")
    def findings():
        """The newest run under <project>/runs/, if any."""
        if not project:
            return {"runs": [], "latest": None}
        runs_dir = project.root / "runs"
        runs = sorted((d.name for d in runs_dir.glob("*") if (d / "findings.json").exists()), reverse=True) if runs_dir.exists() else []
        latest = None
        if runs:
            import json as _json
            d = runs_dir / runs[0]
            latest = {"id": runs[0], "findings": _json.loads((d / "findings.json").read_text()),
                      "run": _json.loads((d / "run.json").read_text())}
        return {"runs": runs, "latest": latest}

    app.mount("/static", StaticFiles(directory=STATIC), name="static")

    @app.get("/")
    def index():
        return FileResponse(STATIC / "index.html")

    return app
