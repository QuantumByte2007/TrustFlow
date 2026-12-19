"""Permission checks: ask the cluster whether an edge's identity really holds the permission the edge stands for.

A collector reads roles and bindings and says "this service account can list secrets". The cluster's own
authorizer can answer the same question for that exact identity, in that exact namespace, without anyone doing
it: a SubjectAccessReview. It is read-only, needs no campaign and no sandbox, and its answer names the binding
that grants the permission ("RBAC: allowed by RoleBinding ...").

    allowed                      -> the edge is validated, with the authorizer's reason as evidence
    denied, scope known          -> the edge is refuted: this identity may not, where the edge says it may
    denied, scope not known      -> no change: the permission may be granted in a namespace nobody asked about
    no check for this edge kind  -> no change: escapes, token theft and exploits need a live test (a session)

A check is about the cluster as it was when it ran. It applies to a graph collected before it, not after: a new
scan may have found a new binding, so a refutation must not outlive it (web/check_evidence.py).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from trustflow.contracts.graph import Edge, GraphSnapshot

ALL = ""                                    # a review without a namespace asks about every namespace
UNSCOPED = {"_cluster", "*", ""}


@dataclass(frozen=True)
class Subject:
    """Who the cluster is asked about. A service account's groups are added as the API server adds them."""

    kind: str                               # ServiceAccount | User | Group
    name: str
    namespace: str = ""

    @property
    def user(self) -> str:
        if self.kind == "ServiceAccount":
            return f"system:serviceaccount:{self.namespace}:{self.name}"
        return self.name if self.kind == "User" else "trustflow:permission-check"

    @property
    def groups(self) -> tuple[str, ...]:
        if self.kind == "ServiceAccount":
            return ("system:serviceaccounts", f"system:serviceaccounts:{self.namespace}", "system:authenticated")
        if self.kind == "Group":
            return (self.name, "system:authenticated")
        return ("system:authenticated",)

    def label(self) -> str:
        return f"{self.kind} {self.namespace + '/' if self.namespace else ''}{self.name}"


@dataclass(frozen=True)
class Question:
    subject: Subject
    verb: str
    resource: str
    namespace: str = ALL
    subresource: str = ""
    group: str = ""
    name: str = ""

    def text(self) -> str:
        what = self.resource + (f"/{self.subresource}" if self.subresource else "")
        where = f"in {self.namespace}" if self.namespace else "in every namespace"
        return f"{self.verb} {what}{' ' + self.name if self.name else ''} {where}"


@dataclass(frozen=True)
class Answer:
    allowed: bool
    reason: str = ""
    error: str = ""


@dataclass(frozen=True)
class EdgeQuestions:
    """What to ask for one edge. The edge holds if any question is allowed."""

    source: str
    target: str
    kind: str
    subject: Subject
    questions: tuple[Question, ...]
    scope_known: bool                       # a denial refutes only when we asked where the edge says it applies


@dataclass(frozen=True)
class EdgeVerdict:
    source: str
    target: str
    kind: str
    verdict: str                            # allowed | denied | unknown
    subject: str
    asked: tuple[str, ...]
    reason: str = ""

    @property
    def status(self) -> str | None:
        """The edge status this verdict proves, if any."""
        return {"allowed": "validated", "denied": "refuted"}.get(self.verdict)


@dataclass
class PermissionCheck:
    id: str
    at: datetime
    by: str
    context: str
    verdicts: list[EdgeVerdict] = field(default_factory=list)
    skipped: dict[str, int] = field(default_factory=dict)      # edge kind -> edges with no permission to ask about

    def counts(self) -> dict[str, int]:
        out = {"allowed": 0, "denied": 0, "unknown": 0}
        for v in self.verdicts:
            out[v.verdict] += 1
        return out


# ---- which edges, which questions ----------------------------------------------------------------------------------

def subject_of(node_id: str) -> Subject | None:
    """k8s/ServiceAccount/<ns>/<name>, k8s/User/<name>, k8s/Group/<name>; None for anything else, and for a
    service account whose namespace is not known (no review can name it)."""
    parts = node_id.split("/")
    if len(parts) < 3 or parts[0] != "k8s":
        return None
    kind = parts[1]
    if kind == "ServiceAccount" and len(parts) == 4 and parts[2] not in UNSCOPED:
        return Subject("ServiceAccount", parts[3], parts[2])
    if kind in ("User", "Group"):
        return Subject(kind, parts[-1])
    return None


def _namespace_of(node_id: str) -> str | None:
    """The namespace in a k8s/<Kind>/<ns>/<name> id; None when it names none."""
    parts = node_id.split("/")
    return parts[2] if len(parts) == 4 and parts[0] == "k8s" and parts[2] not in UNSCOPED else None


def _secret_scopes(e: Edge) -> list[str] | None:
    """Where a secrets edge says the permission applies: from the collectors' 'reads secrets in X' evidence, else
    from the target (k8s/Secret/<ns>/*). ALL for every namespace; None when nothing says."""
    scopes = []
    for ev in e.evidence:
        if ev.startswith("reads secrets in "):
            s = ev.removeprefix("reads secrets in ").strip()
            scopes.append(ALL if s in ("every namespace", "*") else s)
    if not scopes and (ns := _namespace_of(e.to.id)):
        scopes.append(ns)
    return list(dict.fromkeys(scopes)) or None


# edge kind -> (verbs, resource, subresource, api group); the namespace is the target's
ON_TARGET: dict[str, tuple[tuple[str, ...], str, str, str]] = {
    "POD_EXEC": (("create",), "pods", "exec", ""),
    "POD_ATTACH": (("create",), "pods", "attach", ""),
    "CONTAINER_ATTACH": (("create",), "pods", "attach", ""),
    "POD_PATCH": (("patch",), "pods", "", ""),
    "TOKEN_LIST": (("list",), "secrets", "", ""),
    "TOKEN_BRUTEFORCE": (("get",), "secrets", "", ""),
}
CHECKED = {"CAN_LIST_SECRETS", "IDENTITY_IMPERSONATE", *ON_TARGET}


def questions_for(e: Edge) -> EdgeQuestions | None:
    """The questions that decide an edge, or None when no permission decides it."""
    subj = subject_of(e.from_.id)
    if subj is None or e.kind not in CHECKED:
        return None
    if e.kind == "CAN_LIST_SECRETS":
        scopes = _secret_scopes(e)
        where = scopes if scopes is not None else [ALL]
        qs = tuple(Question(subj, v, "secrets", ns) for ns in where for v in ("list", "get"))
        return EdgeQuestions(e.from_.id, e.to.id, e.kind, subj, qs, scope_known=scopes is not None)
    if e.kind == "IDENTITY_IMPERSONATE":
        target = subject_of(e.to.id)
        if target is None:
            return None
        resource = {"ServiceAccount": "serviceaccounts", "User": "users", "Group": "groups"}[target.kind]
        q = Question(subj, "impersonate", resource, target.namespace, name=target.name)
        return EdgeQuestions(e.from_.id, e.to.id, e.kind, subj, (q,), scope_known=True)
    verbs, resource, sub, group = ON_TARGET[e.kind]
    ns = _namespace_of(e.to.id)
    qs = tuple(Question(subj, v, resource, ns or ALL, sub, group) for v in verbs)
    return EdgeQuestions(e.from_.id, e.to.id, e.kind, subj, qs, scope_known=ns is not None)


def plan(snap: GraphSnapshot) -> tuple[list[EdgeQuestions], dict[str, int]]:
    """Every edge a permission decides, and per kind the identity edges that none does."""
    out, skipped = [], {}
    for e in snap.edges:
        q = questions_for(e)
        if q is not None:
            out.append(q)
        elif subject_of(e.from_.id) is not None:
            skipped[e.kind] = skipped.get(e.kind, 0) + 1
    return out, dict(sorted(skipped.items()))


def unique_questions(edges: list[EdgeQuestions]) -> list[Question]:
    """Many edges ask the same thing (one account, one namespace): each question goes to the cluster once."""
    return list(dict.fromkeys(q for e in edges for q in e.questions))


def decide(e: EdgeQuestions, answers: dict[Question, Answer]) -> EdgeVerdict:
    got = [(q, answers.get(q)) for q in e.questions]
    asked = tuple(q.text() for q in e.questions)
    for q, a in got:
        if a is not None and a.allowed:
            return EdgeVerdict(e.source, e.target, e.kind, "allowed", e.subject.label(), asked,
                               a.reason or f"allowed: {q.text()}")
    errors = [a.error for _q, a in got if a is None or a.error]
    if errors:
        return EdgeVerdict(e.source, e.target, e.kind, "unknown", e.subject.label(), asked,
                           "the cluster gave no answer: " + (errors[0] or "missing"))
    if not e.scope_known:
        return EdgeVerdict(e.source, e.target, e.kind, "unknown", e.subject.label(), asked,
                           "denied in every namespace, but the edge does not say where it applies")
    return EdgeVerdict(e.source, e.target, e.kind, "denied", e.subject.label(), asked,
                       "denied: " + "; ".join(asked))


def run_check(snap: GraphSnapshot, reviewer, *, check_id: str, by: str, context: str, now: datetime) -> PermissionCheck:
    """Ask the cluster about every permission edge of the graph (reviewer: ports.AccessReviewer)."""
    edges, skipped = plan(snap)
    qs = unique_questions(edges)
    answers = dict(zip(qs, reviewer.review(qs))) if qs else {}
    return PermissionCheck(id=check_id, at=now, by=by, context=context, skipped=skipped,
                           verdicts=[decide(e, answers) for e in edges])
