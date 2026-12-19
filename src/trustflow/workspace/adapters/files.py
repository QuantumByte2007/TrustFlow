"""The workspace on disk.

    <workspace>/
      workspace.yaml            name; team, users, key (paths); agents (optional); projects (extra folders);
                                tools (optional): collector binaries, e.g. {kubehound: tools/kubehound.exe}
      team.yaml  users.yaml  keys/policy-signing.key  state/cookie.key
      projects/<id>/
        project.yaml            name, description, cluster: {context, kubeconfig}
        connections.yaml        what TrustFlow may touch in that cluster
        sandbox.yaml            how validation sandboxes reach it (optional: no file, no sessions)
        declarations.yaml       what a scanner cannot know: crown jewels, entry points (optional)
        graph.yaml  snapshots/  scans/  state/{campaigns,sessions}

A project folder without project.yaml (fixtures/safeops) is a project too: its id is the folder's name.
Relative paths in workspace.yaml are relative to the workspace folder.
"""
from __future__ import annotations

from pathlib import Path

import yaml

from trustflow.workspace.domain.model import Cluster, ProjectSpec, WorkspaceSpec, project_id

WORKSPACE_FILE, PROJECT_FILE = "workspace.yaml", "project.yaml"


def _read(path: Path) -> dict:
    data = yaml.safe_load(path.read_text(encoding="utf-8")) if path.is_file() else None
    return data or {}


def _path(root: Path, value: str | None, default: str) -> Path:
    p = Path(value or default).expanduser()
    return p if p.is_absolute() else (root / p).resolve()


def load_project(folder: str | Path) -> ProjectSpec:
    root = Path(folder).resolve()
    d = _read(root / PROJECT_FILE)
    c = d.get("cluster") or {}
    cluster = Cluster(context=c["context"], kubeconfig=_path(root, c["kubeconfig"], "") if c.get("kubeconfig")
                      else None) if c.get("context") else None
    pid = d.get("id") or project_id(root.name)
    return ProjectSpec(id=project_id(pid), name=d.get("name") or root.name, root=root,
                       description=d.get("description") or "", cluster=cluster)


def is_workspace(folder: str | Path) -> bool:
    return (Path(folder) / WORKSPACE_FILE).is_file()


def load_workspace(folder: str | Path) -> WorkspaceSpec:
    root = Path(folder).resolve()
    if not is_workspace(root):
        raise FileNotFoundError(f"{root} is not a workspace (no {WORKSPACE_FILE}): trustflow workspace init {folder}")
    d = _read(root / WORKSPACE_FILE)
    folders = sorted(p for p in (root / "projects").glob("*") if p.is_dir()) if (root / "projects").is_dir() else []
    folders += [_path(root, extra, "") for extra in d.get("projects") or []]
    projects, seen = [], set()
    for f in folders:
        p = load_project(f)
        if p.id in seen:
            raise ValueError(f"two projects have the id {p.id!r} ({f}): set `id:` in one project.yaml")
        seen.add(p.id)
        projects.append(p)
    agents = d.get("agents")
    if agents and agents.get("tokenFile"):
        agents = {**agents, "tokenFile": str(_path(root, agents["tokenFile"], ""))}
    tools = {str(k): _path(root, str(v), "") for k, v in (d.get("tools") or {}).items() if v}
    return WorkspaceSpec(root=root, name=d.get("name") or root.name, team=_path(root, d.get("team"), "team.yaml"),
                         users=_path(root, d.get("users"), "users.yaml"),
                         key=_path(root, d.get("key"), "keys/policy-signing.key"), agents=agents, projects=projects,
                         tools=tools)


TEAM_TEMPLATE = """\
# The people (and agents) of this workspace, shared by all its projects. Logins: trustflow user-set.
# Roles: validator (requests campaigns, runs sessions), approver (approves another person's campaign),
# analyst (reads). An approver never approves their own campaign (four-eyes).
members:
  - id: technician
    name: Technician
    kind: human
    roles: [validator, analyst]
  - id: lab-owner
    name: Lab owner
    kind: human
    roles: [approver, analyst]
  - id: validator-agent
    name: Validator agent
    kind: agent
    roles: [validator]
"""


def init_workspace(folder: str | Path, name: str, agents_url: str | None = None,
                   agents_token: str | None = None) -> Path:
    root = Path(folder)
    if is_workspace(root):
        raise FileExistsError(f"{root} is already a workspace")
    (root / "projects").mkdir(parents=True, exist_ok=True)
    (root / "keys").mkdir(exist_ok=True)
    (root / "state").mkdir(exist_ok=True)
    doc: dict = {"name": name, "team": "team.yaml", "users": "users.yaml", "key": "keys/policy-signing.key"}
    if agents_url:
        doc["agents"] = {"url": agents_url, "tokenFile": agents_token or "keys/agents.token",
                         "budget": {"maxSteps": 24, "maxSeconds": 900}}
    doc["projects"] = []
    (root / WORKSPACE_FILE).write_text(
        "# A TrustFlow workspace (ADR 0007). Keep it out of git: it holds logins and the signing key.\n"
        + yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    if not (root / "team.yaml").exists():
        (root / "team.yaml").write_text(TEAM_TEMPLATE, encoding="utf-8")
    return root


def add_external_project(workspace: WorkspaceSpec, folder: str | Path) -> None:
    """List a project folder that lives outside projects/ (a fixture, a shared folder)."""
    path = workspace.root / WORKSPACE_FILE
    d = _read(path)
    entry = str(Path(folder).resolve())
    if entry not in (d.get("projects") or []):
        d["projects"] = [*(d.get("projects") or []), entry]
        path.write_text(yaml.safe_dump(d, sort_keys=False), encoding="utf-8")


def write_project(folder: Path, *, pid: str, name: str, description: str, context: str | None,
                  kubeconfig: str | None, connections: list[dict], sandbox: dict | None) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    for sub in ("snapshots", "scans", "state"):
        (folder / sub).mkdir(exist_ok=True)
    doc: dict = {"id": pid, "name": name, "description": description}
    if context:
        doc["cluster"] = {"context": context, **({"kubeconfig": kubeconfig} if kubeconfig else {})}
    (folder / PROJECT_FILE).write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
    (folder / "connections.yaml").write_text(
        "# What TrustFlow may touch in this project's cluster. Review scope and techniques before any campaign.\n"
        + yaml.safe_dump(connections, sort_keys=False), encoding="utf-8")
    if sandbox is not None:
        (folder / "sandbox.yaml").write_text(
            "# Where validation sandboxes run and how they reach this project's cluster.\n"
            + yaml.safe_dump(sandbox, sort_keys=False), encoding="utf-8")
    decl = folder / "declarations.yaml"
    if not decl.exists():
        decl.write_text(DECLARATIONS_TEMPLATE.format(name=pid), encoding="utf-8")


DECLARATIONS_TEMPLATE = """\
# What a scanner cannot know about this cluster: what is valuable (crown jewels) and where attackers start.
# `trustflow project scan` merges this file with every scan. Ids may use * for any namespace or name.
schemaVersion: trustflow.io/v1alpha1
name: {name}-declarations
nodes:
  - id: k8s/Secret/*/*
    kind: Secret
    name: Any Secret in the cluster
    crownJewel: {{value: high, owner: platform}}
  - id: k8s/Node/*
    kind: Node
    name: Root on a cluster node
    crownJewel: {{value: high, owner: platform}}
edges: []
"""
