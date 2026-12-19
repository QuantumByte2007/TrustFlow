"""What the validation module needs from outside (ADR 0005). Adapters in adapters/, wired in bootstrap.py."""
from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol

from trustflow.contracts.agent import AgentRun, AgentStatus
from trustflow.contracts.campaign import Campaign
from trustflow.contracts.session import SignedPolicy

if TYPE_CHECKING:
    from trustflow.validation.domain.engine import Plan, Project
    from trustflow.validation.domain.permissions import Answer, PermissionCheck, Question
    from trustflow.validation.domain.sessions import Session


class CheckRunner(Protocol):
    """Runs a plan's allowed checks; returns {result label: (kit result, detail, log path)}."""

    def __call__(self, project: "Project", p: "Plan", kit_dir, run_id: str, approved_by: str | None,
                 extra_env: dict) -> dict[str, tuple]: ...


# ---- sessions (ADR 0006) -----------------------------------------------------------------------------------------

class PolicySource(Protocol):
    """Governance, as validation sees it: the campaign, and the signed policy for one of its sessions."""

    def campaign(self, campaign_id: str) -> Campaign: ...

    def session_policy(self, campaign_id: str, *, session_id: str, operator: str) -> SignedPolicy: ...


class CredentialIssuer(Protocol):
    """A short-lived kubeconfig for the campaign's connection, as the sandbox will reach the cluster."""

    def kubeconfig(self, connection_id: str, ttl_seconds: int) -> str: ...


@dataclass(frozen=True)
class Sandbox:
    container: str
    mcp_url: str | None = None      # agentic mode: where the agent reaches the MCP server (host side)


@dataclass(frozen=True)
class CleanupReport:
    ok: bool
    cleaned: list[str]
    failed: list[str]
    detail: str = ""


class Stream(Protocol):
    """A stream to a process in the sandbox (the console, or the event log being followed). Blocking."""

    def read(self) -> str: ...                      # the next chunk of output; "" at end of stream

    def write(self, line: str) -> None: ...

    def close(self) -> None: ...


class SandboxProvisioner(Protocol):
    def create(self, session_id: str, policy: SignedPolicy, kubeconfig: str, *, agentic: bool,
               mcp_token: str | None) -> Sandbox: ...

    def stop(self, container: str) -> None: ...                     # from now on only cleanup and status run

    def cleanup(self, container: str) -> CleanupReport: ...

    def collect_events(self, container: str) -> str: ...           # the session's events.jsonl

    def remove(self, container: str) -> None: ...

    def open_console(self, container: str) -> Stream: ...

    def follow_events(self, container: str) -> Stream: ...


class SessionRepository(Protocol):
    def get(self, session_id: str) -> "Session | None": ...

    def list(self) -> list["Session"]: ...

    def save(self, session: "Session") -> None: ...

    def save_events(self, session_id: str, jsonl: str) -> None: ...

    def events(self, session_id: str) -> str: ...

    def stamp(self) -> tuple: ...                                  # changes when any saved log changes

    def add_manual(self, session_id: str, record: dict) -> None: ...   # a finding recorded from the web

    def manual(self, session_id: str) -> str: ...

    def save_evidence(self, session_id: str, name: str, data: bytes) -> str: ...   # -> its path in the session

    def file(self, session_id: str, relative: str): ...            # a recording or evidence file, or None

    def files(self, session_id: str) -> list[str]: ...

    def save_secret(self, session_id: str, name: str, value: str) -> None: ...


class AgentLauncher(Protocol):
    """The agent runtime, as sessions see it (docs/design/modules/agents.md)."""

    def start(self, run: AgentRun) -> AgentStatus: ...

    def cancel(self, session_id: str) -> AgentStatus | None: ...

    def status(self, session_id: str) -> AgentStatus | None: ...


# ---- permission checks (validation/domain/permissions.py) ------------------------------------------------------------

class AccessReviewer(Protocol):
    """The cluster's own authorizer: one answer per question, in order. Read-only (SubjectAccessReview)."""

    def review(self, questions: list["Question"]) -> list["Answer"]: ...


class PermissionCheckRepository(Protocol):
    def save(self, check: "PermissionCheck") -> None: ...

    def latest(self) -> "PermissionCheck | None": ...

    def stamp(self) -> tuple: ...                                  # changes when a check is saved
