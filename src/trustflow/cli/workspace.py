"""trustflow workspace ... / trustflow project ...: an analyst's labs side by side (ADR 0007).

    trustflow workspace init WS                         a folder with the team, logins, signing key, projects/
    trustflow project add WS --context CTX              any kubectl context becomes a project
    trustflow project link WS FOLDER                    a project folder kept elsewhere (fixtures/safeops)
    trustflow project scan WS PROJECT                   Kubescape (+ KubeHound) -> graph.yaml, the old one to snapshots/
    trustflow workspace show WS                         the projects, scanned or not
    trustflow serve --workspace WS                      all of them in the web UI
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from trustflow import bootstrap
from trustflow.discovery import api as discovery
from trustflow.contracts.attack import attack_map
from trustflow.exposure.api import merge
from trustflow.governance.api import generate_keypair
from trustflow.workspace.api import ProjectSpec, project_id

RBAC = Path(__file__).resolve().parent.parent / "workspace" / "validator-rbac.yaml"


def cmd_workspace_init(args) -> int:
    try:
        root = bootstrap.workspace_files.init_workspace(args.workspace, args.name or Path(args.workspace).name,
                                                        agents_url=args.agents_url, agents_token=args.agents_token)
    except FileExistsError as exc:
        print(exc, file=sys.stderr)
        return 1
    kid = generate_keypair(root / "keys" / "policy-signing.key", root / "keys" / "policy-signing.pub")
    print(f"workspace {root}\n  team.yaml       edit: who may log in, request, approve\n"
          f"  keys/           session-policy signing key {kid}\n"
          f"next:\n  trustflow user-set technician --workspace {args.workspace}\n"
          f"  trustflow project add {args.workspace} --context <kubectl context>")
    return 0


def cmd_workspace_show(args) -> int:
    ws = bootstrap.load_workspace(args.workspace)
    print(f"workspace {ws.name} ({ws.root})")
    if not ws.projects:
        print("  no project yet: trustflow project add")
    for p in ws.projects:
        ctx = p.cluster.context if p.cluster else "-"
        state = "scanned" if p.scanned else "not scanned"
        sessions = "sessions" if p.sandbox.is_file() else "no sandbox"
        print(f"  {p.id:20} {p.name[:34]:34} context {ctx:24} {state:12} {sessions}")
    return 0


def _approver(ws, given: str | None) -> str:
    if given:
        return given
    try:
        team = bootstrap.load_team(ws.team)
        return next(m.id for m in team.members if "approver" in m.roles and m.kind == "human")
    except (StopIteration, FileNotFoundError, AttributeError):
        raise SystemExit("no approver in the workspace's team.yaml: pass --approved-by")


def cmd_project_add(args) -> int:
    ws = bootstrap.load_workspace(args.workspace)
    info = bootstrap.kube.context_info(args.context, args.kubeconfig)
    pid = project_id(args.id or args.context)
    folder = ws.projects_dir / pid
    if (folder / "project.yaml").exists() or pid in ws.ids:
        print(f"project {pid} exists ({folder})", file=sys.stderr)
        return 1
    reach = bootstrap.kube.reach(info)
    network, api_server = args.network or reach.network, args.api_server or reach.api_server
    sa_ns, sa = args.validator.split("/", 1)
    techniques = args.techniques or sorted(attack_map())
    connection = {
        "id": pid, "name": args.name or f"{info.cluster} ({args.context})", "type": "kubernetes",
        "mode": "validation" if not args.read_only else "read_only", "sandbox": not args.read_only,
        "owner": args.owner, "approvedBy": _approver(ws, args.approved_by),
        "expiresAt": (datetime.now(timezone.utc) + timedelta(days=args.days)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "auth": {"method": "kube_exec", "clusterEndpoint": info.server,
                 # {ttl} = the session's length: one token per session (the sandbox provisioner fills it in)
                 "execCommand": ["kubectl", "--context", args.context, *(["--kubeconfig", args.kubeconfig]
                                                                         if args.kubeconfig else []),
                                 "-n", sa_ns, "create", "token", sa, "--duration", "{ttl}"]},
        "scope": {"clusters": [info.cluster], "namespaces": ["*"],
                  "excludeNamespaces": args.exclude_namespaces, "cidrs": args.cidrs,
                  "techniques": [] if args.read_only else techniques},
    }
    sandbox = None if args.read_only else {
        "image": args.image,
        "targets": {pid: {"network": network, "apiServer": api_server, "caFromContext": args.context,
                          **({"kubeconfig": args.kubeconfig} if args.kubeconfig else {})}},
        "limits": {"memory": "1g", "cpus": "1", "pids": 256},
    }
    bootstrap.workspace_files.write_project(folder, pid=pid, name=args.name or args.context,
                                            description=args.description or "", context=args.context,
                                            kubeconfig=args.kubeconfig, connections=[connection], sandbox=sandbox)
    print(f"project {pid} in {folder}\n  cluster   {info.cluster} at {info.server}\n"
          f"  sandbox   network {network}, API {api_server}" + (f"  ({reach.note})" if reach.note else ""))
    if args.read_only:
        print("  read-only: scans and analysis, no validation sessions")
    elif args.apply_rbac:
        argv = ["kubectl", "--context", args.context, *(["--kubeconfig", args.kubeconfig] if args.kubeconfig else []),
                "apply", "-f", str(RBAC)]
        r = subprocess.run(argv, capture_output=True, text=True, timeout=120)
        print(("  validator  " + r.stdout.strip().replace("\n", "\n             ")) if r.returncode == 0
              else f"  validator RBAC not applied: {r.stderr.strip()}")
    else:
        print(f"  validator {args.validator}: apply its RBAC when you are ready to validate:\n"
              f"    kubectl --context {args.context} apply -f {RBAC}")
    print(f"next: review {folder / 'connections.yaml'} (scope, techniques) and {folder / 'declarations.yaml'},\n"
          f"      then: trustflow project scan {args.workspace} {pid}")
    return 0


def cmd_project_link(args) -> int:
    ws = bootstrap.load_workspace(args.workspace)
    spec = bootstrap.workspace_files.load_project(args.folder)
    if spec.id in ws.ids:
        print(f"the workspace has a project {spec.id} already", file=sys.stderr)
        return 1
    if not spec.graph.is_file():
        print(f"{args.folder} has no graph.yaml", file=sys.stderr)
        return 1
    bootstrap.workspace_files.add_external_project(ws, args.folder)
    print(f"project {spec.id} linked: {spec.root}")
    return 0


def _archive(p: ProjectSpec) -> Path | None:
    """The current graph.yaml into snapshots/, named by when it was taken, so history and diffs keep it."""
    if not p.graph.is_file():
        return None
    snap = bootstrap.load_snapshot(p.graph)
    p.snapshots.mkdir(exist_ok=True)
    dest = p.snapshots / f"{snap.taken_at.strftime('%Y-%m-%dT%H%M%SZ')}.yaml"
    if not dest.exists():
        shutil.copyfile(p.graph, dest)
    return dest


def build_graph(p: ProjectSpec, reports: list[tuple[str, Path]], name: str | None = None) -> tuple[object, list]:
    """Each collector's report as a snapshot, merged with the project's declarations."""
    parts, summaries = [], []
    for tool, report in reports:
        snap, summary = discovery.ingest(tool, report, f"{p.id}-{tool}")
        parts.append(snap)
        summaries.append((tool, report, snap, summary))
    if p.declarations.is_file():
        parts.append(bootstrap.load_snapshot(p.declarations))
    return merge(parts, name or p.id), summaries


def _kubehound_binary(ws, given: str | None) -> str | None:
    if given:
        return given
    if "kubehound" in ws.tools:
        return str(ws.tools["kubehound"])
    return shutil.which("kubehound")


def _scan_kubescape(p: ProjectSpec, args) -> Path:
    cfg = bootstrap.sandbox_config(p.sandbox) if p.sandbox.is_file() else None
    target = next(iter(cfg.targets.values())) if cfg and cfg.targets else None
    info = bootstrap.kube.context_info(p.cluster.context, p.cluster.kubeconfig)
    reach = bootstrap.kube.reach(info)
    network = args.network or (target.network if target else reach.network)
    api_server = args.api_server or (target.api_server if target else reach.api_server)
    image = args.image or (cfg.image if cfg else None)
    if not image:
        raise ValueError("no scanner image: pass --image (the sandbox image carries Kubescape offline)")
    kubeconfig = bootstrap.kube.scanner_kubeconfig(p.cluster.context, p.cluster.kubeconfig, api_server)
    return discovery.scan_kubescape(image=image, kubeconfig=kubeconfig, network=network, out_dir=p.scans,
                                    exclude_namespaces=args.exclude_namespaces)


def cmd_project_scan(args) -> int:
    ws = bootstrap.load_workspace(args.workspace)
    try:
        p = ws.project(args.project)
    except KeyError as exc:
        print(exc.args[0], file=sys.stderr)
        return 1
    collectors = args.collectors or ["kubescape"]
    given = {"kubescape": args.report, "kubehound": args.kubehound_report}
    if any(not given[c] for c in collectors) and p.cluster is None:
        print(f"project {p.id} names no cluster (project.yaml: cluster.context)", file=sys.stderr)
        return 1
    reports: list[tuple[str, Path]] = []
    try:
        for tool in collectors:
            if given[tool]:
                reports.append((tool, Path(given[tool])))
            elif tool == "kubescape":
                reports.append((tool, _scan_kubescape(p, args)))
            else:
                binary = _kubehound_binary(ws, args.kubehound)
                if not binary:
                    print("no kubehound binary: pass --kubehound PATH, or set tools.kubehound in workspace.yaml",
                          file=sys.stderr)
                    return 1
                reports.append((tool, discovery.scan_kubehound(
                    kubehound=binary, context=p.cluster.context,
                    kubeconfig=str(p.cluster.kubeconfig) if p.cluster.kubeconfig else None, out_dir=p.scans)))
    except (ValueError, RuntimeError) as exc:
        print(exc, file=sys.stderr)
        return 1
    snap, summaries = build_graph(p, reports)
    archived = _archive(p)
    bootstrap.save_snapshot(snap, p.graph)
    for tool, report, part, s in summaries:
        print(f"  {tool:10} {report.name}: {len(part.nodes)} nodes, {len(part.edges)} edges "
              f"({s['mapped']} edges from {s['failed']} findings)")
    print(f"{p.id}: graph.yaml, {len(snap.nodes)} nodes, {len(snap.edges)} edges"
          + (f"; previous graph kept as snapshots/{archived.name}" if archived else ""))
    if args.permission_check and p.cluster is not None:
        _check(p, snap, by=args.by)       # a failed check leaves the new graph in place; scan still succeeded
    return 0


def _check(p, snap, by: str) -> int:
    """Run a permission check and print its summary; 1 when the cluster could not be asked."""
    try:
        check = bootstrap.check_permissions(p, snap, by=by)
    except (ValueError, RuntimeError, OSError) as exc:
        print(f"permission check: {exc}", file=sys.stderr)
        return 1
    c = check.counts()
    print(f"permission check {check.id}: {c['allowed']} edges allowed (validated), {c['denied']} denied (refuted), "
          f"{c['unknown']} unknown")
    for v in check.verdicts:
        if v.verdict == "denied":
            print(f"  refuted  {v.source} -{v.kind}-> {v.target}: {v.reason}")
    if check.skipped:
        print("  not decided by a permission (need a live test): "
              + ", ".join(f"{k} {n}" for k, n in check.skipped.items()))
    return 0


def cmd_project_check(args) -> int:
    ws = bootstrap.load_workspace(args.workspace)
    try:
        p = ws.project(args.project)
    except KeyError as exc:
        print(exc.args[0], file=sys.stderr)
        return 1
    if not p.graph.is_file():
        print(f"project {p.id} has no graph yet: trustflow project scan {args.workspace} {p.id}", file=sys.stderr)
        return 1
    return _check(p, bootstrap.load_snapshot(p.graph), by=args.by)


def register(sub) -> None:
    w = sub.add_parser("workspace", help="a folder of projects: one analyst's labs (ADR 0007)")
    wsub = w.add_subparsers(dest="wcmd", required=True)
    wi = wsub.add_parser("init", help="create a workspace: team, logins, signing key, projects/")
    wi.add_argument("workspace"); wi.add_argument("--name")
    wi.add_argument("--agents-url", help="the agent runtime for agentic sessions, e.g. http://127.0.0.1:5100")
    wi.add_argument("--agents-token", help="its token file (default keys/agents.token in the workspace)")
    wi.set_defaults(f=cmd_workspace_init)
    wsh = wsub.add_parser("show", help="list the projects"); wsh.add_argument("workspace")
    wsh.set_defaults(f=cmd_workspace_show)

    pr = sub.add_parser("project", help="add, link and scan a workspace's projects")
    psub = pr.add_subparsers(dest="pcmd", required=True)
    pa = psub.add_parser("add", help="a kubectl context becomes a project")
    pa.add_argument("workspace"); pa.add_argument("--context", required=True)
    pa.add_argument("--kubeconfig", help="kubeconfig holding the context (default: kubectl's)")
    pa.add_argument("--id", help="project id (default: from the context)"); pa.add_argument("--name")
    pa.add_argument("--description")
    pa.add_argument("--validator", default="trustflow/trustflow-validator",
                    help="namespace/serviceaccount sessions mint tokens for (default %(default)s)")
    pa.add_argument("--apply-rbac", action="store_true", help="kubectl apply the validator's RBAC now")
    pa.add_argument("--read-only", action="store_true", help="scans only: no validation sessions")
    pa.add_argument("--approved-by", help="who approved this connection (default: the team's first approver)")
    pa.add_argument("--owner", default="analyst"); pa.add_argument("--days", type=int, default=90,
                                                                  help="connection expiry (default %(default)s days)")
    pa.add_argument("--exclude-namespaces", nargs="*", default=["kube-system", "kube-public", "kube-node-lease"])
    pa.add_argument("--cidrs", nargs="*", default=[])
    pa.add_argument("--techniques", nargs="*", help="allowlisted Stratus techniques (default: every mapped one)")
    pa.add_argument("--image", default="trustflow-sandbox:dev", help="sandbox image (default %(default)s)")
    pa.add_argument("--network", help="docker network sandboxes join (default: detected)")
    pa.add_argument("--api-server", help="the API as a container sees it (default: detected)")
    pa.set_defaults(f=cmd_project_add)
    pl = psub.add_parser("link", help="add a project folder that lives outside the workspace")
    pl.add_argument("workspace"); pl.add_argument("folder"); pl.set_defaults(f=cmd_project_link)
    ps = psub.add_parser("scan", help="scan the project's cluster (Kubescape, KubeHound) into graph.yaml")
    ps.add_argument("workspace"); ps.add_argument("project")
    ps.add_argument("--collectors", nargs="+", choices=["kubescape", "kubehound"],
                    help="which collectors run (default: kubescape)")
    ps.add_argument("--report", help="use this Kubescape JSON report instead of scanning")
    ps.add_argument("--kubehound-report", help="use this KubeHound report (from an earlier scan) instead of scanning")
    ps.add_argument("--kubehound", help="the kubehound binary (default: tools.kubehound in workspace.yaml, or PATH)")
    ps.add_argument("--image", help="scanner image (default: the project's sandbox image)")
    ps.add_argument("--network"); ps.add_argument("--api-server")
    ps.add_argument("--exclude-namespaces", nargs="*", default=None)
    ps.add_argument("--no-permission-check", dest="permission_check", action="store_false",
                    help="skip asking the cluster whether the permission edges hold (read-only, on by default)")
    ps.add_argument("--by", default="analyst", help="who ran the scan, for the permission check's record")
    ps.set_defaults(f=cmd_project_scan)
    pc = psub.add_parser("check", help="ask the cluster whether each permission edge holds (read-only)")
    pc.add_argument("workspace"); pc.add_argument("project")
    pc.add_argument("--by", default="analyst", help="who ran it (default %(default)s)")
    pc.set_defaults(f=cmd_project_check)
