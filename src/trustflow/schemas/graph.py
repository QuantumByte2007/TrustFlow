"""Graph schemas: Node, Edge and GraphSnapshot (ADR 0001).

An Edge is one fact about reachability: "from can reach / become / read to". Collectors and the
policy compiler produce edges; the graph engine only consumes them.
"""
from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

SCHEMA_VERSION = "trustflow.io/v1alpha1"


class _Model(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="forbid", use_enum_values=True)


class EdgeStatus(str, Enum):
    """How much we know about an edge. Only validation moves an edge to validated/refuted."""

    conditional = "conditional"  # holds only if `precondition` is met
    static = "static"            # proven from configuration or code
    validated = "validated"      # proven by a live test in the sandbox
    refuted = "refuted"          # a live test showed it does not hold


class Detection(str, Enum):
    yes = "yes"            # a detection fired when the edge was exercised
    no = "no"              # exercised, nothing fired
    untested = "untested"  # never exercised


class Value(str, Enum):
    high = "high"
    medium = "medium"
    low = "low"


class NodeRef(_Model):
    kind: str = Field(description="Node kind, e.g. Pod, ServiceAccount, IAMRole, Secret")
    id: str


class CrownJewel(_Model):
    value: Value
    owner: str | None = Field(default=None, description="Team that receives remediations and SLAs")


class EntryPoint(_Model):
    profile: str = Field(description="Attacker profile, e.g. internet, any-pod, repo-write, insider")
    weight: float = Field(ge=0, le=1, description="How likely this starting position is (1 = anyone)")


class Node(_Model):
    id: str
    kind: str
    name: str
    crown_jewel: CrownJewel | None = Field(default=None, alias="crownJewel")
    entry: EntryPoint | None = None
    fix_effort: Literal["S", "M", "L"] | None = Field(
        default=None, alias="fixEffort",
        description="Effort to remove this node as a pivot (S=1, M=3, L=8 person-days)")
    fix: str | None = Field(default=None, description="The control that removes this pivot")
    evidence: list[str] = Field(default_factory=list, description="file:line or object references")

    @model_validator(mode="after")
    def _not_both(self) -> "Node":
        if self.crown_jewel and self.entry:
            raise ValueError(f"node {self.id}: a node cannot be both an entry point and a crown jewel")
        return self


class Edge(_Model):
    id: str
    from_: NodeRef = Field(alias="from")
    to: NodeRef
    kind: str = Field(description="Edge kind in KubeHound/BloodHound style, e.g. CE_PRIV_MOUNT")
    source: str = Field(description="Producer, e.g. collector/kubehound@1.6.7 or manual/review-2026-12-14")
    intended: bool = Field(default=False, description="True when a SecurityContract declares this edge")
    status: EdgeStatus = EdgeStatus.static
    detected: Detection = Detection.untested
    precondition: str | None = None
    precondition_likelihood: float | None = Field(
        default=None, alias="preconditionLikelihood", ge=0, le=1,
        description="Chance the precondition holds; required for conditional edges")
    difficulty: float = Field(default=1.0, ge=0, le=1,
                              description="Chance an attacker succeeds at the step once it exists (1 = trivial)")
    attack: list[str] = Field(default_factory=list, description="MITRE ATT&CK technique ids")
    controls: list[str] = Field(default_factory=list, description="Framework controls, e.g. 'CIS 5.2.2'")
    evidence: list[str] = Field(default_factory=list, description="Evidence ids or file:line references")
    paths: list[str] = Field(default_factory=list, description="Optional labels of named paths (reports)")
    first_seen: datetime = Field(default_factory=lambda: datetime.now(timezone.utc), alias="firstSeen")

    @model_validator(mode="after")
    def _conditional_needs_precondition(self) -> "Edge":
        if self.status == EdgeStatus.conditional.value:
            if not self.precondition or self.precondition_likelihood is None:
                raise ValueError(f"edge {self.id}: a conditional edge needs precondition and preconditionLikelihood")
        return self


class GraphSnapshot(_Model):
    schema_version: Literal["trustflow.io/v1alpha1"] = Field(default=SCHEMA_VERSION, alias="schemaVersion")
    name: str
    taken_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc), alias="takenAt")
    nodes: list[Node]
    edges: list[Edge]

    @field_validator("nodes")
    @classmethod
    def _unique_nodes(cls, nodes: list[Node]) -> list[Node]:
        seen: set[str] = set()
        for n in nodes:
            if n.id in seen:
                raise ValueError(f"duplicate node id {n.id}")
            seen.add(n.id)
        return nodes

    @model_validator(mode="after")
    def _edges_reference_nodes(self) -> "GraphSnapshot":
        ids = {n.id for n in self.nodes}
        edge_ids: set[str] = set()
        for e in self.edges:
            if e.id in edge_ids:
                raise ValueError(f"duplicate edge id {e.id}")
            edge_ids.add(e.id)
            for end in (e.from_, e.to):
                if end.id not in ids:
                    raise ValueError(f"edge {e.id} references unknown node {end.id}")
        return self
