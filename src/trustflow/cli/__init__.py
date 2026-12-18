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

from trustflow import bootstrap
from trustflow.contracts import Connection, Evidence, GraphSnapshot, SecurityContract, SignedPolicy, ToolEvent
from trustflow.discovery import api as discovery
from trustflow.exposure.api import Tier, analyze, diff, merge, render_markdown, to_opengraph
from trustflow.contracts import SessionMode
from trustflow.governance.api import (Action, PolicyRefused, check_scope as check, generate_keypair, issue_policy,
                                      sign_policy)
from trustflow.validation import api as validation

load_snapshot = bootstrap.load_snapshot
load_connections = bootstrap.load_connections


def cmd_analyze(args) -> int:
    res = analyze(load_snapshot(args.graph))
    if args.json:
        from trustflow.web import mappers
        print(json.dumps(mappers.analysis(res), indent=2, default=str))
        return 0
    print(f"Exposure score: {res.exposure}   paths: {len(res.paths)}   entry-to-jewel pairs: {len(res.pairs)}")
    print("\nPaths (most likely first)")
    for p in res.paths:
        print(f"  {p.likelihood:5.3f}  {p.tier:6}  {','.join(p.labels):3}  {' > '.join(p.nodes)}")
    print("\nChoke points")
    for c in res.choke_points[:6]:
        print(f"  {c.node:14} paths {c.paths_through}  pairs cut {c.pairs_cut}  [{c.effort or '?'}] {c.fix or 'no fix designed yet'}")
    cut = res.min_cut
    cost = "no cut possible" if cut.cost is None else f"{cut.cost:g} person-days"
    print(f"\nCheapest cut ({cost}): {', '.join(cut.nodes)}" + (f"  [{cut.note}]" if cut.note else ""))
    print("\nFix ranking (exposure removed per person-day)")
    for r in res.fix_ranking[:6]:
        print(f"  {r.node:14} -{r.share:.0%} of exposure  {r.delta_per_day:.2f}/day  [{r.effort}]")
    s = res.sensitivity
    print(f"\nSensitivity (likelihoods +/-{s.delta}): top {s.top} {'stable' if s.stable else 'CHANGES'}")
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
    models = (("graph-snapshot", GraphSnapshot), ("evidence", Evidence), ("connection", Connection),
              ("security-contract", SecurityContract), ("session-policy", SignedPolicy), ("tool-event", ToolEvent))
    for name, model in models:
        (out / f"{name}.schema.json").write_text(
            json.dumps(model.model_json_schema(by_alias=True), indent=2) + "\n", encoding="utf-8")
    print(f"wrote {len(models)} schemas to {out}")
    return 0


def cmd_diff(args) -> int:
    from dataclasses import asdict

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


def cmd_adapt(args) -> int:
    snap, summary = discovery.ingest(args.tool, args.report, args.name)
    bootstrap.save_snapshot(snap, args.output)
    print(f"wrote {args.output}: {len(snap.nodes)} nodes, {len(snap.edges)} edges "
          f"({summary['mapped']} of {summary['failed']} failed controls mapped)")
    if summary["ignored_controls"]:
        print("not mapped to edges: " + ", ".join(f"{k} {v}" for k, v in sorted(summary["ignored_controls"].items())))
    return 0


def cmd_merge(args) -> int:
    snap = merge([load_snapshot(p) for p in args.inputs], args.name)
    bootstrap.save_snapshot(snap, args.output)
    print(f"wrote {args.output}: {len(snap.nodes)} nodes, {len(snap.edges)} edges")
    return 0


def cmd_serve(args) -> int:
    import uvicorn

    from trustflow.web.app import create_app, create_workspace_app

    if args.workspace:
        if args.graph or any((args.team, args.users, args.state, args.key, args.sandbox)):
            print("--workspace takes everything from the workspace: drop --graph and the session options",
                  file=sys.stderr)
            return 1
        uvicorn.run(create_workspace_app(args.workspace), host=args.host, port=args.port)
        return 0
    if not (args.graph and args.connections):
        print("serve needs --workspace DIR, or --graph and --connections", file=sys.stderr)
        return 1
    services = None
    session_opts = (args.team, args.users, args.state, args.key, args.sandbox)
    if any(session_opts):
        if not all(session_opts):
            print("validation sessions need all of --team, --users, --state, --key and --sandbox", file=sys.stderr)
            return 1
        services = bootstrap.validation_services(connections_path=args.connections, team_path=args.team,
                                                 users_path=args.users, state_dir=args.state, key_path=args.key,
                                                 sandbox_path=args.sandbox)
    uvicorn.run(create_app(args.graph, args.connections, args.snapshots, validation_services=services),
                host=args.host, port=args.port)
    return 0


def cmd_user_set(args) -> int:
    """Set a member's password for the web login. Read from stdin, never from the command line (shell history)."""
    import getpass

    if args.workspace:
        ws = bootstrap.load_workspace(args.workspace)
        args.team, args.users = ws.team, ws.users
    if not (args.team and args.users):
        print("user-set needs --workspace, or --team and --users", file=sys.stderr)
        return 1
    if bootstrap.load_team(args.team).get(args.member) is None:
        print(f"{args.member} is not in {args.team}", file=sys.stderr)
        return 1
    password = getpass.getpass("password: ") if sys.stdin.isatty() else sys.stdin.readline().rstrip("\r\n")
    try:
        bootstrap.set_password(args.users, args.member, password)
    except ValueError as exc:
        print(exc, file=sys.stderr)
        return 1
    print(f"password set for {args.member} in {args.users}")
    return 0


def _validation_project(args):
    return bootstrap.load_project(args.project)


def cmd_validate_plan(args) -> int:
    proj = _validation_project(args)
    p = validation.plan(proj, operator=args.operator, connection_id=args.connection, path_id=args.path,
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
    from trustflow.exposure.api import apply_evidence
    from trustflow.findings.api import findings_from, findings_markdown, owner_notifications
    from trustflow.governance.api import authorize_live
    proj = _validation_project(args)
    p = validation.plan(proj, operator=args.operator, connection_id=args.connection, path_id=args.path,
             check_ids=args.check or None, live=args.live)
    needs_live = any(pc.needs_approval and pc.allowed for pc in p.checks)
    if args.live and needs_live:
        problems = authorize_live(proj.team, args.operator, args.approved_by)
        if problems:
            print("Live run refused:\n  " + "\n  ".join(problems))
            return 3
    if not p.runnable:
        print("Nothing runnable in this plan. Run `validate plan` to see why.")
        return 1
    runner = validation.demo_runner if args.demo else validation.kit_runner
    rec = validation.run(proj, p, args.kit or ".", approved_by=args.approved_by, runner=runner)
    g_after, changes = apply_evidence(proj.graph, rec)
    findings = findings_from(proj.graph, g_after, rec)
    md = findings_markdown(findings, rec, changes)
    notes = owner_notifications(findings, rec)
    outdir = bootstrap.write_run(args.output or (proj.root / "runs" / rec.id), rec,
                                 validation.evidence_of(rec, args.connection), g_after, findings, md, notes)
    if args.json:
        print(json.dumps({"run": rec.id, "changes": changes, "findings": [f.__dict__ for f in findings],
                          "output": str(outdir)}, indent=2, default=str))
        return 0
    print(md)
    print(f"\nWritten to {outdir}/ : run.json, evidence.json, graph.yaml, findings.md, findings.json, notifications.json")
    if notes:
        print(f"Owners to notify: {', '.join(notes)}")
    return 0


def cmd_keygen(args) -> int:
    out = Path(args.output)
    private, public = out / "policy-signing.key", out / "policy-signing.pub"
    if private.exists() and not args.force:
        print(f"{private} exists: keep it, or pass --force to replace it", file=sys.stderr)
        return 1
    kid = generate_keypair(private, public)
    print(f"key {kid}\n  private: {private}  (core only, never into a sandbox)\n  public:  {public}  (mount into sandboxes)")
    return 0


def _duration(text: str):
    from datetime import timedelta
    units = {"s": "seconds", "m": "minutes", "h": "hours"}
    if not text or text[-1] not in units or not text[:-1].isdigit():
        raise argparse.ArgumentTypeError("use a number and s, m or h, e.g. 45m")
    return timedelta(**{units[text[-1]]: int(text[:-1])})


def cmd_session_policy(args) -> int:
    import secrets
    from datetime import datetime, timezone
    session_id = args.session or f"s-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}-{secrets.token_hex(3)}"
    try:
        policy = issue_policy(bootstrap.load_connections(args.connections), bootstrap.load_team(args.team),
                              connection_id=args.connection, session_id=session_id, campaign_id=args.campaign,
                              mode=SessionMode(args.mode), operator=args.operator, live=args.live,
                              approved_by=args.approved_by, techniques=args.technique or None, ttl=args.ttl)
    except PolicyRefused as exc:
        print("REFUSED:\n" + "\n".join(f"  - {r}" for r in exc.reasons), file=sys.stderr)
        return 1
    signed = sign_policy(policy, args.key)
    Path(args.output).write_text(signed.model_dump_json(by_alias=True, indent=2) + "\n", encoding="utf-8")
    print(f"session {policy.session_id}: {policy.mode}, live={policy.live}, {len(policy.techniques)} technique(s), "
          f"expires {policy.expires_at.isoformat()}\nsigned with {signed.key_id} -> {args.output}")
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
    # Windows consoles and pipes default to cp1252, which cannot print the reports' arrows and badges.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="replace")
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
    ad = sub.add_parser("adapt"); ad.add_argument("tool", choices=discovery.supported_tools()); ad.add_argument("report")
    ad.add_argument("-o", "--output", required=True); ad.add_argument("--name"); ad.set_defaults(f=cmd_adapt)
    mg = sub.add_parser("merge"); mg.add_argument("inputs", nargs="+"); mg.add_argument("-o", "--output", required=True)
    mg.add_argument("--name", default="merged"); mg.set_defaults(f=cmd_merge)
    v = sub.add_parser("serve"); v.add_argument("--workspace", help="serve every project of a workspace (ADR 0007)")
    v.add_argument("--graph"); v.add_argument("--connections")
    v.add_argument("--snapshots", help="folder of earlier snapshots for the history chart (default: <graph dir>/snapshots)")
    v.add_argument("--host", default="127.0.0.1"); v.add_argument("--port", type=int, default=8080); v.set_defaults(f=cmd_serve)
    g = v.add_argument_group("validation sessions (login, campaigns, sandboxes; all five or none)")
    g.add_argument("--team", help="team.yaml: who may log in, request, approve"); g.add_argument("--users", help="password hashes (trustflow user-set)")
    g.add_argument("--state", help="folder for campaigns, sessions and the cookie key")
    g.add_argument("--key", help="core's Ed25519 private key (trustflow keygen)"); g.add_argument("--sandbox", help="sandbox.yaml")
    from trustflow.cli import workspace as workspace_cli
    workspace_cli.register(sub)
    us = sub.add_parser("user-set", help="set a team member's web password (read from stdin)")
    us.add_argument("member"); us.add_argument("--workspace", help="the workspace's team and logins")
    us.add_argument("--team"); us.add_argument("--users")
    us.set_defaults(f=cmd_user_set)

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

    kg = sub.add_parser("keygen", help="create the key pair that signs session policies")
    kg.add_argument("-o", "--output", required=True, help="folder for policy-signing.key and .pub")
    kg.add_argument("--force", action="store_true"); kg.set_defaults(f=cmd_keygen)
    sp = sub.add_parser("session-policy", help="issue and sign the policy of one sandbox session (ADR 0006)")
    sp.add_argument("--connections", required=True); sp.add_argument("--team", required=True)
    sp.add_argument("--connection", required=True); sp.add_argument("--operator", required=True)
    sp.add_argument("--approved-by"); sp.add_argument("--live", action="store_true")
    sp.add_argument("--mode", default="manual", choices=[m.value for m in SessionMode])
    sp.add_argument("--technique", action="append", help="limit to these techniques (repeat); default: the connection's")
    sp.add_argument("--campaign", default="adhoc"); sp.add_argument("--session")
    sp.add_argument("--ttl", type=_duration, default="60m"); sp.add_argument("--key", required=True)
    sp.add_argument("-o", "--output", required=True); sp.set_defaults(f=cmd_session_policy)
    ac = sub.add_parser("actors", help="list the team and their roles")
    ac.add_argument("--project", required=True); ac.add_argument("--json", action="store_true")
    ac.set_defaults(f=cmd_actors)

    args = ap.parse_args(argv)
    return args.f(args)


if __name__ == "__main__":
    sys.exit(main())
