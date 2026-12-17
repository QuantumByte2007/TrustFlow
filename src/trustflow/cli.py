"""trustflow command line.

    trustflow analyze fixtures/safeops/graph.yaml          # paths, exposure, choke points, cut, ranking
    trustflow export-opengraph fixtures/safeops/graph.yaml -o out/safeops.opengraph.json
    trustflow check-scope fixtures/safeops/connections.yaml --connection sandbox-eks --operation validate \\
        --namespace demo --technique k8s.privilege-escalation.privileged-pod
    trustflow schemas -o schemas/                           # write JSON Schema files
    trustflow diff base.yaml head.yaml --fail-on track --format md   # CI gate, exit 1 on a new path
    trustflow adapt kubescape report.json -o out/kubescape.yaml      # Kubescape v2 JSON -> edges
    trustflow merge out/kubescape.yaml declarations.yaml -o out/graph.yaml
    trustflow serve --graph fixtures/safeops/graph.yaml --connections fixtures/safeops/connections.yaml
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import yaml

from trustflow.governance.domain.scope import Action, check
from trustflow.exposure.adapters.opengraph import to_opengraph
from trustflow.exposure.domain import analyze, load_snapshot
from trustflow.exposure.domain.rules import Tier
from trustflow.contracts import Connection, Evidence, GraphSnapshot, SecurityContract


def load_connections(path: str) -> dict[str, Connection]:
    items = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or []
    conns = [Connection.model_validate(c) for c in items]
    return {c.id: c for c in conns}


def cmd_analyze(args) -> int:
    res = analyze(load_snapshot(args.graph))
    if args.json:
        print(json.dumps({"exposure": res.exposure, "paths": [p.__dict__ for p in res.paths],
                          "chokePoints": res.choke_points, "minCut": res.min_cut, "fixRanking": res.fix_ranking,
                          "sensitivity": res.sensitivity}, indent=2, default=str))
        return 0
    print(f"Exposure score: {res.exposure}   paths: {len(res.paths)}   entry-to-jewel pairs: {len(res.pairs)}")
    print("\nPaths (most likely first)")
    for p in res.paths:
        print(f"  {p.likelihood:5.3f}  {p.tier:6}  {','.join(p.labels):3}  {' > '.join(p.nodes)}")
    print("\nChoke points")
    for c in res.choke_points[:6]:
        print(f"  {c['node']:14} paths {c['pathsThrough']}  pairs cut {c['pairsCut']}  [{c['effort']}] {c['fix']}")
    print(f"\nCheapest cut ({res.min_cut['cost']:g} person-days): {', '.join(res.min_cut['nodes'])}")
    print("\nFix ranking (exposure removed per person-day)")
    for r in res.fix_ranking[:6]:
        print(f"  {r['node']:14} -{r['share']:.0%} of exposure  {r['deltaPerDay']:.2f}/day  [{r['effort']}]")
    s = res.sensitivity
    print(f"\nSensitivity (likelihoods +/-{s['delta']}): top {s['top']} {'stable' if s['stable'] else 'CHANGES'}")
    return 0


def cmd_export(args) -> int:
    data = to_opengraph(load_snapshot(args.graph))
    out = Path(args.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(data, indent=2), encoding="utf-8")
    print(f"wrote {out} ({len(data['graph']['nodes'])} nodes, {len(data['graph']['edges'])} edges)")
    return 0


def cmd_check_scope(args) -> int:
    conns = load_connections(args.connections)
    raw = {k: v for k, v in vars(args).items()
           if k in ("operation", "account", "region", "cluster", "namespace", "ip", "repo", "technique") and v}
    action = Action(connectionId=args.connection, dryRun=not args.live, runApprovedBy=args.approved_by, **raw)
    d = check(action, conns)
    print(("ALLOW" if d.allow else "DENY") + ": " + "; ".join(d.reasons))
    return 0 if d.allow else 1


def cmd_schemas(args) -> int:
    out = Path(args.output)
    out.mkdir(parents=True, exist_ok=True)
    for name, model in (("graph-snapshot", GraphSnapshot), ("evidence", Evidence), ("connection", Connection),
                        ("security-contract", SecurityContract)):
        (out / f"{name}.schema.json").write_text(
            json.dumps(model.model_json_schema(by_alias=True), indent=2) + "\n", encoding="utf-8")
    print(f"wrote 4 schemas to {out}")
    return 0


def cmd_diff(args) -> int:
    from dataclasses import asdict

    from trustflow.exposure.domain.diff import diff, render_markdown

    d = diff(load_snapshot(args.base), load_snapshot(args.head))
    passed, reasons = d.gate(args.fail_on)
    if args.format == "json":
        print(json.dumps({**asdict(d), "passed": passed, "reasons": reasons}, indent=2))
    elif args.format == "md":
        print(render_markdown(d, args.fail_on), end="")
    else:
        print(f"exposure {d.exposure_before:.2f} -> {d.exposure_after:.2f}; "
              f"{len(d.new_paths)} new, {len(d.escalated_paths)} escalated, {len(d.removed_paths)} removed paths")
        for r in reasons:
            print("  FAIL " + r)
        print("gate: " + ("passed" if passed else "FAILED"))
    return 0 if passed else 1


def _write_snapshot(snap: GraphSnapshot, path: str) -> None:
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(yaml.safe_dump(snap.model_dump(by_alias=True, mode="json", exclude_none=True), sort_keys=False,
                                  width=120), encoding="utf-8")


def cmd_adapt(args) -> int:
    from trustflow.discovery.adapters import kubescape

    snap, summary = kubescape.load(args.report, args.name)
    _write_snapshot(snap, args.output)
    print(f"wrote {args.output}: {len(snap.nodes)} nodes, {len(snap.edges)} edges "
          f"({summary['mapped']} of {summary['failed']} failed controls mapped)")
    if summary["ignored_controls"]:
        print("not mapped to edges: " + ", ".join(f"{k} {v}" for k, v in sorted(summary["ignored_controls"].items())))
    return 0


def cmd_merge(args) -> int:
    from trustflow.exposure.domain.merge import merge

    snap = merge([load_snapshot(p) for p in args.inputs], args.name)
    _write_snapshot(snap, args.output)
    print(f"wrote {args.output}: {len(snap.nodes)} nodes, {len(snap.edges)} edges")
    return 0


def cmd_serve(args) -> int:
    import uvicorn

    from trustflow.web.app import create_app
    uvicorn.run(create_app(args.graph, args.connections, args.snapshots), host=args.host, port=args.port)
    return 0


def _validation_project(args):
    from trustflow.validation.domain.engine import Project
    return Project.load(args.project)


def cmd_validate_plan(args) -> int:
    from trustflow.validation.domain.engine import plan
    proj = _validation_project(args)
    p = plan(proj, operator=args.operator, connection_id=args.connection, path_id=args.path,
             check_ids=args.check or None, live=args.live)
    if args.json:
        print(json.dumps({"path": p.path_id, "operator": p.operator, "operatorKind": p.operator_kind,
                          "connection": p.connection_id, "live": p.live,
                          "checks": [{"id": pc.check.id, "title": pc.check.title, "mode": pc.check.mode,
                                      "edges": pc.edges, "allowed": pc.allowed, "needsApproval": pc.needs_approval,
                                      "denies": pc.denies} for pc in p.checks]}, indent=2, default=str))
        return 0
    if not p.checks:
        print(f"No checks match path '{args.path}'." if args.path else "No checks selected.")
        return 1
    print(f"Plan for {'path ' + args.path if args.path else 'selected checks'} as {p.operator} ({p.operator_kind}) "
          f"via {p.connection_id}:\n")
    for pc in p.checks:
        mark = "RUN " if pc.allowed else "SKIP"
        tag = " [live, needs approval]" if pc.needs_approval else " [read-only]"
        print(f"  [{mark}] {pc.check.id:9s} {pc.check.title}{tag}")
        print(f"           edges: {', '.join(pc.edges)}")
        for d in pc.denies:
            print(f"           - {d}")
    runnable = len(p.runnable)
    print(f"\n{runnable} of {len(p.checks)} checks runnable."
          + ("  Add --live and --approved-by to run live checks." if any(pc.needs_approval and pc.allowed for pc in p.checks) and not p.live else ""))
    return 0


def cmd_validate_run(args) -> int:
    from trustflow.validation.domain.engine import authorize_live, plan, run
    from trustflow.findings.domain.findings import apply_to_graph, evidence_of, findings_from
    from trustflow.findings.domain.report import findings_markdown, owner_notifications
    proj = _validation_project(args)
    p = plan(proj, operator=args.operator, connection_id=args.connection, path_id=args.path,
             check_ids=args.check or None, live=args.live)
    needs_live = any(pc.needs_approval and pc.allowed for pc in p.checks)
    if args.live and needs_live:
        problems = authorize_live(proj, args.operator, args.approved_by)
        if problems:
            print("Live run refused:\n  " + "\n  ".join(problems))
            return 3
    if not p.runnable:
        print("Nothing runnable in this plan. Run `validate plan` to see why.")
        return 1
    if args.demo:
        from trustflow.validation.domain.engine import demo_runner
        rec = run(proj, p, args.kit or ".", approved_by=args.approved_by, runner=demo_runner)
    else:
        rec = run(proj, p, args.kit, approved_by=args.approved_by)
    g_after, changes = apply_to_graph(proj.graph, rec)
    findings = findings_from(proj.graph, g_after, rec)
    outdir = Path(args.output or (proj.root / "runs" / rec.id))
    outdir.mkdir(parents=True, exist_ok=True)
    (outdir / "run.json").write_text(rec.model_dump_json(by_alias=True, indent=2))
    ev = evidence_of(rec, args.connection)
    (outdir / "evidence.json").write_text(json.dumps([e.model_dump(by_alias=True, mode="json") for e in ev], indent=2))
    (outdir / "graph.yaml").write_text(yaml.safe_dump(g_after.model_dump(by_alias=True, mode="json", exclude_none=True),
                                                      sort_keys=False, width=120))
    (outdir / "findings.json").write_text(json.dumps([f.__dict__ for f in findings], indent=2, default=str))
    md = findings_markdown(findings, rec, changes)
    (outdir / "findings.md").write_text(md)
    notes = owner_notifications(findings, rec)
    (outdir / "notifications.json").write_text(json.dumps(notes, indent=2))
    if args.json:
        print(json.dumps({"run": rec.id, "changes": changes, "findings": [f.__dict__ for f in findings],
                          "output": str(outdir)}, indent=2, default=str))
        return 0
    print(md)
    print(f"\nWritten to {outdir}/ : run.json, evidence.json, graph.yaml, findings.md, findings.json, notifications.json")
    if notes:
        print(f"Owners to notify: {', '.join(notes)}")
    return 0


def cmd_actors(args) -> int:
    proj = _validation_project(args)
    rows = [(m.id, m.kind, ",".join(r for r in m.roles), ",".join(m.owns)) for m in proj.team.members]
    if args.json:
        print(json.dumps([{"id": a, "kind": b, "roles": c.split(","), "owns": d.split(",") if d else []}
                          for a, b, c, d in rows], indent=2))
        return 0
    w = max(len(r[0]) for r in rows)
    print(f"{'member'.ljust(w)}  kind   roles")
    for a, b, c, d in rows:
        print(f"{a.ljust(w)}  {b:6s} {c}" + (f"  (owns {d})" if d else ""))
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="trustflow")
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("analyze"); a.add_argument("graph"); a.add_argument("--json", action="store_true"); a.set_defaults(f=cmd_analyze)
    e = sub.add_parser("export-opengraph"); e.add_argument("graph"); e.add_argument("-o", "--output", required=True); e.set_defaults(f=cmd_export)
    c = sub.add_parser("check-scope"); c.add_argument("connections"); c.add_argument("--connection", required=True)
    c.add_argument("--operation", required=True, choices=["collect", "validate"])
    for opt in ("account", "region", "cluster", "namespace", "ip", "repo", "technique"):
        c.add_argument(f"--{opt}")
    c.add_argument("--live", action="store_true"); c.add_argument("--approved-by"); c.set_defaults(f=cmd_check_scope)
    s = sub.add_parser("schemas"); s.add_argument("-o", "--output", default="schemas"); s.set_defaults(f=cmd_schemas)
    df = sub.add_parser("diff"); df.add_argument("base"); df.add_argument("head")
    df.add_argument("--fail-on", default="Track", type=str.title, choices=[t.value for t in Tier])
    df.add_argument("--format", default="text", choices=["text", "md", "json"]); df.set_defaults(f=cmd_diff)
    ad = sub.add_parser("adapt"); ad.add_argument("tool", choices=["kubescape"]); ad.add_argument("report")
    ad.add_argument("-o", "--output", required=True); ad.add_argument("--name"); ad.set_defaults(f=cmd_adapt)
    mg = sub.add_parser("merge"); mg.add_argument("inputs", nargs="+"); mg.add_argument("-o", "--output", required=True)
    mg.add_argument("--name", default="merged"); mg.set_defaults(f=cmd_merge)
    v = sub.add_parser("serve"); v.add_argument("--graph", required=True); v.add_argument("--connections", required=True)
    v.add_argument("--snapshots", help="folder of earlier snapshots for the history chart (default: <graph dir>/snapshots)")
    v.add_argument("--host", default="127.0.0.1"); v.add_argument("--port", type=int, default=8080); v.set_defaults(f=cmd_serve)

    # validation: plan -> run -> findings. A project dir holds graph.yaml, playbook.yaml, connections.yaml, team.yaml.
    val = sub.add_parser("validate", help="plan and run attack-path validation")
    vsub = val.add_subparsers(dest="vcmd", required=True)
    vp = vsub.add_parser("plan", help="which checks prove a path, and what is allowed")
    vp.add_argument("--project", required=True); vp.add_argument("--operator", required=True)
    vp.add_argument("--connection", required=True); vp.add_argument("--path", help="path label, e.g. G")
    vp.add_argument("--check", action="append", help="check id (repeatable); overrides --path")
    vp.add_argument("--live", action="store_true"); vp.add_argument("--json", action="store_true")
    vp.set_defaults(f=cmd_validate_plan)
    vr = vsub.add_parser("run", help="run the planned checks and write findings")
    vr.add_argument("--project", required=True); vr.add_argument("--operator", required=True)
    vr.add_argument("--connection", required=True); vr.add_argument("--path")
    vr.add_argument("--check", action="append"); vr.add_argument("--live", action="store_true")
    vr.add_argument("--approved-by"); vr.add_argument("--kit", help="path to the PoC kit directory")
    vr.add_argument("--demo", action="store_true", help="no cluster: simulate PASS to see the flow")
    vr.add_argument("--output", help="where to write the run (default: <project>/runs/<id>)")
    vr.add_argument("--json", action="store_true"); vr.set_defaults(f=cmd_validate_run)

    ac = sub.add_parser("actors", help="list the team and their roles")
    ac.add_argument("--project", required=True); ac.add_argument("--json", action="store_true")
    ac.set_defaults(f=cmd_actors)

    args = ap.parse_args(argv)
    return args.f(args)


if __name__ == "__main__":
    sys.exit(main())
