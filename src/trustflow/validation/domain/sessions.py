"""Validation sessions (docs/design/03-validation-sandbox.md, sections 6 and 7): one approved campaign, run in one
disposable sandbox, watched live, stoppable at any time.

The service only orchestrates its ports. It runs no tool: the sandbox does, under the signed policy.
"""
from __future__ import annotations

import secrets
from collections.abc import Callable
from datetime import datetime, timezone
from enum import Enum

from pydantic import BaseModel, ConfigDict, Field

from trustflow.contracts.agent import AgentBudget, AgentRun, AgentStatus
from trustflow.contracts.session import SessionMode
from trustflow.contracts.validation import Role, Team
from trustflow.governance.api import PolicyRefused
from trustflow.validation.ports import (AgentLauncher, CredentialIssuer, PolicySource, SandboxProvisioner,
                                        SessionRepository)


class SessionState(str, Enum):
    provisioning = "provisioning"
    ready = "ready"
    stopping = "stopping"
    cleaning_up = "cleaning_up"
    closed = "closed"
    failed = "failed"
    needs_attention = "needs_attention"    # something created in the cluster could not be removed


ACTIVE = {SessionState.provisioning.value, SessionState.ready.value}
_NEXT = {
    "provisioning": {"ready", "failed"},
    "ready": {"stopping"},
    "stopping": {"cleaning_up"},
    "cleaning_up": {"closed", "needs_attention"},
}


class Transition(BaseModel):
    model_config = ConfigDict(populate_by_name=True)
    to: str
    at: datetime
    by: str
    note: str = ""


class Session(BaseModel):
    model_config = ConfigDict(populate_by_name=True, use_enum_values=True)
    id: str
    campaign_id: str = Field(alias="campaignId")
    mode: SessionMode
    operator: str = Field(description="who drives it: the technician (manual) or the agent (agentic)")
    started_by: str = Field(alias="startedBy")
    state: SessionState = SessionState.provisioning
    container: str | None = None
    mcp_url: str | None = Field(default=None, alias="mcpUrl")
    expires_at: datetime | None = Field(default=None, alias="expiresAt")
    leftovers: list[str] = Field(default_factory=list)
    error: str | None = None
    agent: AgentStatus | None = Field(default=None, description="agentic mode: the agent's progress")
    history: list[Transition] = Field(default_factory=list)

    @property
    def active(self) -> bool:
        return self.state in ACTIVE

    def move(self, to: SessionState, by: str, now: datetime, note: str = "") -> None:
        if to.value not in _NEXT.get(self.state, set()):
            raise InvalidTransition(f"session {self.id} cannot go from {self.state} to {to.value}")
        self.state = to.value
        self.history.append(Transition(to=to.value, at=now, by=by, note=note))


class InvalidTransition(RuntimeError):
    pass


class NotAllowed(PermissionError):
    pass


class SessionService:
    def __init__(self, team: Team, policies: PolicySource, credentials: CredentialIssuer,
                 provisioner: SandboxProvisioner, sessions: SessionRepository,
                 now: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
                 agents: AgentLauncher | None = None, agent_budget: AgentBudget | None = None,
                 attack_map: dict[str, list[str]] | None = None):
        self.team, self.policies, self.credentials = team, policies, credentials
        self.provisioner, self.repo, self.now = provisioner, sessions, now
        self.agents, self.agent_budget = agents, agent_budget or AgentBudget()
        self.attack_map = attack_map or {}

    # ---- reading ----
    def sessions(self) -> list[Session]:
        return sorted(self.repo.list(), key=lambda s: s.history[0].at if s.history else self.now(), reverse=True)

    def session(self, session_id: str) -> Session:
        s = self.repo.get(session_id)
        if s is None:
            raise LookupError(f"no session {session_id}")
        return s

    def with_agent(self, s: Session) -> Session:
        """A running agentic session, with its agent's live progress (not saved: the runtime holds it)."""
        if not (self.agents and s.mode == SessionMode.agentic.value and s.state == SessionState.ready.value):
            return s
        try:
            status = self.agents.status(s.id)
        except Exception:
            return s                                   # the runtime is down: show what was last known
        if status is None and s.agent and s.agent.state == "running":
            # the runtime restarted and forgot this session: the agent is not coming back
            status = s.agent.model_copy(update={"state": "lost", "detail": "the agent runtime no longer runs this "
                                                "session (restarted?): stop the session to clean up"})
        if status is not None and status != s.agent:
            s.agent = status
            if status.state != "running":
                self.repo.save(s)                      # keep the final word once the runtime forgets it
        return s

    def _roles(self, member_id: str) -> set[str]:
        m = self.team.get(member_id)
        return set(m.roles) if m else set()

    # ---- starting ----
    def _agent(self) -> str:
        agent = next((m.id for m in self.team.members if m.kind == "agent" and Role.validator.value in m.roles), None)
        if agent is None:
            raise PolicyRefused(["agentic mode needs a team member of kind agent with the validator role"])
        return agent

    def start(self, campaign_id: str, started_by: str) -> Session:
        """Approved campaign -> signed policy -> short-lived credentials -> sandbox container."""
        if Role.validator.value not in self._roles(started_by):
            raise NotAllowed(f"{started_by} does not hold the validator role")
        campaign = self.policies.campaign(campaign_id)
        if any(s.campaign_id == campaign_id and s.active for s in self.repo.list()):
            raise PolicyRefused([f"campaign {campaign_id} already has a session running"])
        agentic = campaign.mode == SessionMode.agentic.value
        operator = self._agent() if agentic else started_by
        now = self.now()
        sid = f"s-{now.strftime('%Y%m%dt%H%M%S')}-{secrets.token_hex(3)}"
        signed = self.policies.session_policy(campaign_id, session_id=sid, operator=operator)  # refuses if not approved
        s = Session(id=sid, campaign_id=campaign_id, mode=campaign.mode, operator=operator, started_by=started_by,
                    expires_at=signed.policy.expires_at,
                    history=[Transition(to=SessionState.provisioning.value, at=now, by=started_by)])
        self.repo.save(s)
        try:
            ttl = int((signed.policy.expires_at - now).total_seconds())
            kubeconfig = self.credentials.kubeconfig(campaign.connection_id, ttl)
            token = secrets.token_urlsafe(32) if agentic else None
            box = self.provisioner.create(sid, signed, kubeconfig, agentic=agentic, mcp_token=token)
            if token:
                self.repo.save_secret(sid, "mcp-token", token)      # for the agent runtime; never in the record
            s.container, s.mcp_url = box.container, box.mcp_url
            s.move(SessionState.ready, "core", self.now())
        except Exception as exc:
            s.error = f"{type(exc).__name__}: {exc}"
            s.move(SessionState.failed, "core", self.now(), note=s.error)
        if agentic and s.state == SessionState.ready.value:
            self._start_agent(s, campaign, signed.policy.techniques, token)
        self.repo.save(s)
        return s

    def _start_agent(self, s: Session, campaign, techniques: list[str], token: str | None) -> None:
        """The sandbox is up: hand it to the agent. If no agent can start, the session stays up so the
        technician sees why and presses Stop; nothing has touched the cluster yet."""
        if self.agents is None:
            s.error = "no agent runtime is configured (sandbox.yaml, agents): stop this session"
            return
        run = AgentRun(session_id=s.id, campaign_id=campaign.id, title=campaign.title, live=campaign.live,
                       techniques=techniques, paths=campaign.paths, mcp_url=s.mcp_url, mcp_token=token,
                       budget=self.agent_budget)
        try:
            s.agent = self.agents.start(run)
        except Exception as exc:
            s.error = f"the agent did not start: {exc}"

    # ---- stopping (7.3: does not rely on anyone inside the sandbox cooperating) ----
    def can_stop(self, s: Session, by: str) -> bool:
        return by in (s.started_by, s.operator) or bool(self._roles(by) & {Role.approver.value, Role.admin.value})

    def stop(self, session_id: str, by: str, note: str = "") -> Session:
        s = self.session(session_id)
        if by != "core" and not self.can_stop(s, by):
            raise NotAllowed(f"{by} may not stop session {session_id}")
        if s.state != SessionState.ready.value:
            return s                                   # already stopping, stopped or never started
        s.move(SessionState.stopping, by, self.now(), note)
        self.repo.save(s)
        if self.agents and s.mode == SessionMode.agentic.value:
            try:                                       # best effort: the sandbox refuses the agent from now on anyway
                s.agent = self.agents.cancel(s.id) or s.agent
            except Exception as exc:
                s.error = f"agent not cancelled: {exc}"
        try:
            self.provisioner.stop(s.container)         # the sandbox now refuses everything but cleanup
        except Exception as exc:
            s.error = f"stop: {exc}"
        s.move(SessionState.cleaning_up, "core", self.now())
        self.repo.save(s)
        try:
            report = self.provisioner.cleanup(s.container)
        except Exception as exc:
            from trustflow.validation.ports import CleanupReport
            report = CleanupReport(ok=False, cleaned=[], failed=["unknown: cleanup did not run"], detail=str(exc))
        try:
            events = self.provisioner.collect_events(s.container)
            if events and len(events) >= len(self.repo.events(s.id)):   # never replace a longer copy with less
                self.repo.save_events(s.id, events)
        except Exception as exc:
            s.error = (s.error + "; " if s.error else "") + f"events not collected: {exc}"
        try:
            self.provisioner.remove(s.container)
        except Exception as exc:
            s.error = (s.error + "; " if s.error else "") + f"container not removed: {exc}"
        s.leftovers = report.failed
        s.move(SessionState.closed if report.ok else SessionState.needs_attention, "core", self.now(),
               note=report.detail or ("cleaned: " + ", ".join(report.cleaned) if report.cleaned else ""))
        self.repo.save(s)
        return s

    def record_events(self) -> int:
        """Copy each running session's event log out of its sandbox, so a container that dies loses nothing that
        happened before. Call it periodically. Returns how many logs were copied."""
        copied = 0
        for s in self.repo.list():
            if s.state != SessionState.ready.value or not s.container:
                continue
            try:
                events = self.provisioner.collect_events(s.container)
            except Exception:
                continue
            if events and len(events) >= len(self.repo.events(s.id)):
                self.repo.save_events(s.id, events)
                copied += 1
        return copied

    def log_stamp(self) -> tuple:
        return self.repo.stamp()

    def results(self, session_id: str):
        """What the session found so far: its saved event log (see record_events and stop), tool verdicts and the
        shell's `tf finding add`, then the findings recorded from the web."""
        from trustflow.validation.domain.session_results import technique_results
        log = self.repo.events(session_id) + "\n" + self.repo.manual(session_id)
        return technique_results(session_id, log, self.attack_map)

    MAX_EVIDENCE_BYTES = 10 * 1024 * 1024

    def record_finding(self, session_id: str, by: str, *, title: str, verdict: str, attack: list[str],
                       edges: list[str], note: str = "", evidence_text: str = "",
                       files: list[tuple[str, bytes]] = ()) -> None:
        """A finding the operator records from the web (the Record finding panel): what they tried, whether it
        worked, the ATT&CK ids and graph edges it is about, and evidence (terminal lines, pasted text, files).
        Only the session's operator records, while the session runs or after it closed."""
        from trustflow.validation.domain.session_results import manual_finding_event
        s = self.session(session_id)
        if by != s.operator:
            raise NotAllowed(f"only the operator ({s.operator}) records this session's findings")
        if not title.strip():
            raise ValueError("a finding needs a title")
        if any(len(data) > self.MAX_EVIDENCE_BYTES for _, data in files):
            raise ValueError("an evidence file is over 10 MB")
        saved = []
        if evidence_text.strip():
            saved.append(self.repo.save_evidence(session_id, "terminal.txt", evidence_text.encode("utf-8")))
        saved += [self.repo.save_evidence(session_id, name, data) for name, data in files]
        seq = 1_000_000 + len(self.repo.manual(session_id).splitlines())   # after the box's own events
        self.repo.add_manual(session_id, manual_finding_event(
            title=title, verdict=verdict, attack=[a.strip().upper() for a in attack if a.strip()],
            edges=[e.strip() for e in edges if e.strip()], note=note, evidence=saved, operator=by,
            at=self.now(), seq=seq))

    def files(self, session_id: str) -> list[str]:
        """The session's recordings and evidence files (copied from the box when it closes, or recorded here)."""
        self.session(session_id)
        return self.repo.files(session_id)

    def file(self, session_id: str, relative: str):
        self.session(session_id)
        return self.repo.file(session_id, relative)

    def reset_box(self, by: str) -> bool:
        """Wipe the project's persistent home ("Reset box"). Validators only, and only while no session runs."""
        if Role.validator.value not in self._roles(by):
            raise NotAllowed(f"{by} does not hold the validator role")
        if any(s.state in ACTIVE for s in self.repo.list()):
            raise NotAllowed("a session is running: stop it first")
        reset = getattr(self.provisioner, "reset_home", None)
        return bool(reset()) if reset else True

    def expire(self) -> list[Session]:
        """Stop every running session past its expiry (the campaign's hard stop). Call it periodically."""
        now = self.now()
        return [self.stop(s.id, "core", note="expired") for s in self.repo.list()
                if s.state == SessionState.ready.value and s.expires_at and s.expires_at <= now]

    # ---- the terminal's two feeds ----
    def open_console(self, session_id: str, by: str):
        s = self.session(session_id)
        if s.mode != SessionMode.manual.value:
            raise NotAllowed("an agentic session has no console: watch its events")
        if by != s.operator:
            raise NotAllowed(f"only the operator ({s.operator}) types in this session's console")
        if s.state != SessionState.ready.value:
            raise NotAllowed(f"session {session_id} is {s.state}")
        return self.provisioner.open_console(s.container)

    def follow_events(self, session_id: str):
        s = self.session(session_id)
        if s.state != SessionState.ready.value:
            raise NotAllowed(f"session {session_id} is {s.state}")
        return self.provisioner.follow_events(s.container)
