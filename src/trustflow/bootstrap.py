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


def validation_services(*, connections_path: str | Path, team_path: str | Path, users_path: str | Path,
                        state_dir: str | Path, key_path: str | Path, sandbox_path: str | Path) -> ValidationServices:
    """Sessions run for real: campaigns as JSON, Ed25519 key, local accounts, Docker sandboxes, kube_exec tokens."""
    import secrets

    from trustflow.governance.adapters.accounts import LocalAccounts
    from trustflow.governance.adapters.json_campaigns import JsonCampaignRepository
    from trustflow.governance.adapters.signing import Ed25519FileSigner
    from trustflow.governance.api import Governance
    from trustflow.validation.adapters.docker_sandbox import DockerProvisioner
    from trustflow.validation.adapters.json_sessions import JsonSessionRepository
    from trustflow.validation.adapters.kube_credentials import KubeExecCredentials
    from trustflow.contracts.attack import attack_map
    from trustflow.validation.adapters.sandbox_config import load_sandbox_config
    from trustflow.validation.api import SessionService

    state = Path(state_dir)
    conns, team = load_connections(connections_path), load_team(team_path)
    signer = Ed25519FileSigner(key_path)
    config = load_sandbox_config(sandbox_path)
    gov = Governance(conns, team, JsonCampaignRepository(state / "campaigns"), signer)
    agents, budget = None, None
    if config.agents:
        from trustflow.validation.adapters.http_agents import HttpAgentLauncher
        agents = HttpAgentLauncher(config.agents.url, config.agents.token_file)
        budget = config.agents.budget
    sessions = SessionService(team, gov, KubeExecCredentials(conns, config),
                              DockerProvisioner(config, state / "sessions", signer.public_pem),
                              JsonSessionRepository(state / "sessions"), agents=agents, agent_budget=budget,
                              attack_map=attack_map())
    secret_file = state / "cookie.key"
    if not secret_file.exists():
        state.mkdir(parents=True, exist_ok=True)
        secret_file.write_bytes(secrets.token_bytes(32))
        secret_file.chmod(0o600)
    return ValidationServices(team=team, connections=conns, governance=gov, sessions=sessions,
                              accounts=LocalAccounts(users_path), cookie_secret=secret_file.read_bytes())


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


__all__ = ["ValidationServices", "validation_services", "is_validation_project", "list_runs", "load_connections", "load_playbook", "load_project",
           "load_snapshot", "load_team", "read_run", "save_snapshot", "snapshots", "write_run"]
