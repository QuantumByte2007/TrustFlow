"""Composition root: the only place that knows which adapter implements which port.

The CLI and the web layer get their repositories and loaders from here; modules never import each other's
adapters (ADR 0005). Swapping YAML files for Postgres (ADR 0002) changes this file, not the modules.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from trustflow.contracts.connection import Connection
from trustflow.contracts.validation import Team
from trustflow.exposure.adapters.yaml_snapshots import YamlSnapshotRepository, load_snapshot, save_snapshot
from trustflow.findings.adapters.run_files import list_runs, read_run, write_run
from trustflow.governance.adapters.yaml_repository import load_connections, load_team
from trustflow.validation.adapters.yaml_repository import load_playbook
from trustflow.validation.api import Project
from trustflow.workspace.adapters import files as workspace_files
from trustflow.workspace.adapters import kubeconfig as kube

snapshots = YamlSnapshotRepository()


@dataclass
class ValidationServices:
    """What the web layer needs to run sessions: governance (campaigns, approvals, policies), the session service,
    and the account store for login. Built here from real adapters, or by a test from fakes."""

    team: Team
    connections: dict[str, Connection]
    governance: object          # trustflow.governance.api.Governance
    sessions: object            # trustflow.validation.api.SessionService
    accounts: object            # trustflow.governance.api.AccountStore
    cookie_secret: bytes


def _cookie_secret(state_dir: Path) -> bytes:
    import secrets

    secret_file = state_dir / "cookie.key"
    if not secret_file.exists():
        state_dir.mkdir(parents=True, exist_ok=True)
        secret_file.write_bytes(secrets.token_bytes(32))
        secret_file.chmod(0o600)
    return secret_file.read_bytes()


def _home_volume(setting: str | None, project_id: str) -> str | None:
    """sandbox.yaml `box.home`: auto = one docker volume per project; null = a fresh home every session."""
    import re
    if not setting:
        return None
    if setting == "auto":
        return "trustflow-home-" + (re.sub(r"[^a-zA-Z0-9_.-]", "-", project_id) or "default")
    return setting


def _project_sessions(*, connections_path: Path, team: Team, signer, state_dir: Path, sandbox_path: Path,
                      default_agents: dict | None = None, project_id: str = "default"):
    """One project's governance (campaigns, approvals) and session service, over its own state folder."""
    from trustflow.contracts.attack import attack_map
    from trustflow.governance.adapters.json_campaigns import JsonCampaignRepository
    from trustflow.governance.api import Governance
    from trustflow.validation.adapters.docker_sandbox import DockerProvisioner
    from trustflow.validation.adapters.json_sessions import JsonSessionRepository
    from trustflow.validation.adapters.kube_credentials import KubeExecCredentials
    from trustflow.validation.adapters.sandbox_config import load_sandbox_config
    from trustflow.validation.api import SessionService

    conns = load_connections(connections_path)
    config = load_sandbox_config(sandbox_path, default_agents)
    gov = Governance(conns, team, JsonCampaignRepository(state_dir / "campaigns"), signer)
    agents, budget = None, None
    if config.agents:
        from trustflow.validation.adapters.http_agents import HttpAgentLauncher
        agents = HttpAgentLauncher(config.agents.url, config.agents.token_file)
        budget = config.agents.budget
    sessions = SessionService(team, gov, KubeExecCredentials(conns, config),
                              DockerProvisioner(config, state_dir / "sessions", signer.public_pem,
                                                _home_volume(config.box.home, project_id)),
                              JsonSessionRepository(state_dir / "sessions"), agents=agents, agent_budget=budget,
                              attack_map=attack_map())
    return conns, gov, sessions


def validation_services(*, connections_path: str | Path, team_path: str | Path, users_path: str | Path,
                        state_dir: str | Path, key_path: str | Path, sandbox_path: str | Path) -> ValidationServices:
    """Sessions run for real: campaigns as JSON, Ed25519 key, local accounts, Docker sandboxes, kube_exec tokens."""
    from trustflow.governance.adapters.accounts import LocalAccounts
    from trustflow.governance.adapters.signing import Ed25519FileSigner

    state, team = Path(state_dir), load_team(team_path)
    conns, gov, sessions = _project_sessions(connections_path=Path(connections_path), team=team,
                                             signer=Ed25519FileSigner(key_path), state_dir=state,
                                             sandbox_path=Path(sandbox_path))
    return ValidationServices(team=team, connections=conns, governance=gov, sessions=sessions,
                              accounts=LocalAccounts(users_path), cookie_secret=_cookie_secret(state))


# ---- workspaces (ADR 0007) ---------------------------------------------------------------------------------------

@dataclass(frozen=True)
class WorkspaceAuth:
    """What every project of a workspace shares: the people, their logins, the login cookie's key."""

    team: Team
    accounts: object            # trustflow.governance.api.AccountStore
    cookie_secret: bytes


def sandbox_config(path: str | Path):
    """A project's sandbox.yaml: image, targets (how its cluster is reached), limits, agents."""
    from trustflow.validation.adapters.sandbox_config import load_sandbox_config
    return load_sandbox_config(path)


def load_workspace(root: str | Path):
    return workspace_files.load_workspace(root)


def workspace_auth(ws) -> WorkspaceAuth | None:
    """None when the workspace has no team or no logins yet: its projects are then read-only views."""
    from trustflow.governance.adapters.accounts import LocalAccounts

    if not (ws.team.is_file() and ws.users.is_file()):
        return None
    return WorkspaceAuth(team=load_team(ws.team), accounts=LocalAccounts(ws.users),
                         cookie_secret=_cookie_secret(ws.state))


def project_services(ws, project, auth: WorkspaceAuth | None) -> ValidationServices | None:
    """A project's campaigns and sessions, or None when it cannot run any (no sandbox.yaml, no logins, no key)."""
    from trustflow.governance.adapters.signing import Ed25519FileSigner

    if auth is None or not (project.sandbox.is_file() and project.connections.is_file() and ws.key.is_file()):
        return None
    conns, gov, sessions = _project_sessions(connections_path=project.connections, team=auth.team,
                                             signer=Ed25519FileSigner(ws.key), state_dir=project.state,
                                             sandbox_path=project.sandbox, default_agents=ws.agents,
                                             project_id=project.id)
    return ValidationServices(team=auth.team, connections=conns, governance=gov, sessions=sessions,
                              accounts=auth.accounts, cookie_secret=auth.cookie_secret)


def set_password(users_path: str | Path, member: str, password: str) -> None:
    """Store a member's web-login password (scrypt hash). Raises ValueError if it is too short."""
    from trustflow.governance.adapters.accounts import LocalAccounts
    LocalAccounts(users_path).set_password(member, password)


def is_validation_project(root: str | Path) -> bool:
    """A project folder can be validated when it has a playbook and a team next to its graph."""
    root = Path(root)
    return (root / "playbook.yaml").exists() and (root / "team.yaml").exists()


def load_project(root: str | Path) -> Project:
    """A project folder: graph.yaml, playbook.yaml, connections.yaml, team.yaml (fixtures/safeops is one)."""
    root = Path(root)
    return Project(graph=snapshots.load(root / "graph.yaml"), playbook=load_playbook(root / "playbook.yaml"),
                   connections=load_connections(root / "connections.yaml"), team=load_team(root / "team.yaml"),
                   root=root)


__all__ = ["ValidationServices", "WorkspaceAuth", "load_workspace", "project_services", "workspace_auth",
           "validation_services", "is_validation_project", "list_runs", "load_connections", "load_playbook", "load_project",
           "load_snapshot", "load_team", "kube", "read_run", "sandbox_config", "save_snapshot", "snapshots", "workspace_files",
           "write_run", "permission_checks", "check_permissions"]


# ---- permission checks (validation/domain/permissions.py) -----------------------------------------------------------

def permission_checks(project):
    """A project's saved permission checks: <project>/state/permission-checks/."""
    from trustflow.validation.adapters.json_permission_checks import JsonPermissionChecks
    return JsonPermissionChecks(Path(project.state) / "permission-checks")


def check_permissions(project, snapshot, by: str):
    """Ask the project's cluster about every permission edge of the snapshot, save the answers and return them.
    Read-only: SubjectAccessReviews sent with the project's own kubectl context. Raises ValueError for a project
    that names no cluster, RuntimeError when the cluster does not answer."""
    from datetime import datetime, timezone

    from trustflow.validation.adapters.kubectl_access_review import KubectlAccessReview
    from trustflow.validation.api import run_check

    if project.cluster is None:
        raise ValueError(f"project {project.id} names no cluster (project.yaml: cluster.context)")
    c = project.cluster
    reviewer = KubectlAccessReview(c.context, str(c.kubeconfig) if c.kubeconfig else None)
    now = datetime.now(timezone.utc)
    check = run_check(snapshot, reviewer, check_id=f"pc-{now:%Y%m%dT%H%M%S%f}Z", by=by, context=c.context, now=now)
    permission_checks(project).save(check)
    return check
