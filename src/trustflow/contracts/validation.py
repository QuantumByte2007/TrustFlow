"""Validation playbooks (which check proves which edge), team roles, runs and findings."""
from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum

from pydantic import BaseModel, ConfigDict, Field, model_validator

SCHEMA = "trustflow.io/v1alpha1"


class _M(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="forbid", use_enum_values=True)


# ---------- team ----------
class Role(str, Enum):
    governance = "governance"
    approver = "approver"
    analyst = "analyst"
    validator = "validator"
    remediation_owner = "remediation-owner"
    admin = "admin"


class Member(_M):
    id: str = Field(pattern=r"^[a-z0-9][a-z0-9._-]*$")
    name: str
    kind: str = Field(default="human", pattern="^(human|agent)$")
    roles: list[Role]
    owns: list[str] = Field(default_factory=list, description="crown-jewel owners (teams) this member answers for")
    contact: str | None = None

    @model_validator(mode="after")
    def _agents_never_approve(self):
        if self.kind == "agent" and (Role.approver.value in self.roles or Role.governance.value in self.roles):
            raise ValueError(f"{self.id}: an agent cannot hold the approver or governance role")
        return self


class Team(_M):
    schema_version: str = Field(default=SCHEMA, alias="schemaVersion")
    members: list[Member]

    def get(self, member_id: str) -> Member | None:
        return next((m for m in self.members if m.id == member_id), None)


# ---------- playbook ----------
class CheckMode(str, Enum):
    read = "read"    # reads only; runs without any kit gate
    live = "live"    # changes the sandbox for minutes (pods, canary users); needs an approved run


class Strength(str, Enum):
    exercised = "exercised"    # the check performs the step: holds -> validated, blocked -> refuted
    supporting = "supporting"  # the check confirms a configuration fact: evidence only, status unchanged


class ResultMap(_M):
    label: str = Field(description="exact edge label the kit writes in results.tsv")
    edges: list[str] = Field(min_length=1)
    strength: Strength = Strength.exercised
    pass_condition: str = Field(alias="passCondition")


class Check(_M):
    id: str
    script: str
    title: str
    mode: CheckMode
    technique: str
    namespaces: list[str] = Field(default_factory=list, description="namespaces the check touches, checked against scope")
    gates: dict[str, str] = Field(default_factory=dict, description="kit gates turned on for an approved live run")
    dry_run_safe: bool = Field(alias="dryRunSafe", description="true if the script only reads when its gates are off")
    timeout_seconds: int = Field(default=600, alias="timeoutSeconds", ge=10, le=3600)
    results: list[ResultMap]


class Playbook(_M):
    schema_version: str = Field(default=SCHEMA, alias="schemaVersion")
    name: str
    graph: str = Field(description="graph snapshot name this playbook was written for")
    kit: str = Field(description="kit name, for the record; the path is given at run time")
    checks: list[Check]

    @model_validator(mode="after")
    def _unique(self):
        ids = [c.id for c in self.checks]
        if len(ids) != len(set(ids)):
            raise ValueError("check ids must be unique")
        labels = [r.label for c in self.checks for r in c.results]
        if len(labels) != len(set(labels)):
            raise ValueError("result labels must be unique across the playbook")
        return self


# ---------- run records ----------
class StepResult(_M):
    check_id: str = Field(alias="checkId")
    label: str
    kit_result: str = Field(alias="kitResult", description="PASS | FAIL | SKIP | ERROR | MISSING")
    verdict: str | None = Field(description="holds | blocked | error; None when skipped")
    edges: list[str]
    strength: Strength
    detail: str = ""
    log: str | None = None


class RunRecord(_M):
    schema_version: str = Field(default=SCHEMA, alias="schemaVersion")
    id: str
    graph: str
    playbook: str
    connection_id: str = Field(alias="connectionId")
    operator: str
    operator_kind: str = Field(alias="operatorKind")
    approved_by: str | None = Field(default=None, alias="approvedBy")
    live: bool
    selection: str
    checks: list[str]
    denied: dict[str, list[str]] = Field(default_factory=dict)
    steps: list[StepResult] = Field(default_factory=list)
    started_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc), alias="startedAt")
    finished_at: datetime | None = Field(default=None, alias="finishedAt")
