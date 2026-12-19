"""Kubescape adapter: posture report (JSON, format version v2) -> GraphSnapshot edges.

Input:  `kubescape scan --format json --format-version v2 --output report.json`
Schema: kubescape/opa-utils reporthandling/v2 PostureReport (checked against commit dccce26, 2026-11-27):
        results[] = {resourceID, controls[] = {controlID, name, status: {status, subStatus}, rules[] = {paths[]}}}
        resources[] = {resourceID, object, source}
        status values: "passed" | "failed" | "skipped"

Kubescape reports posture failures, not attack edges. This adapter turns the failures that open a
step for an attacker into edges. Control ids and names were checked against kubescape/regolibrary.
Only `failed` controls produce edges; every other control is counted and ignored.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from trustflow.contracts.graph import Edge, EntryPoint, GraphSnapshot, Node, NodeRef

SOURCE = "collector/kubescape"
INTERNET = "INTERNET"
ANY_POD = "ANY_POD"
ANY_NODE = "k8s/Node/*"


@dataclass(frozen=True)
class Rule:
    kind: str                       # edge kind
    target: str                     # node, serviceaccount, credential, secrets, from-internet, from-any-pod
    attack: tuple[str, ...]
    precondition: str | None = None
    likelihood: float | None = None


# controlID -> how a failure becomes an edge
RULES: dict[str, Rule] = {
    "C-0057": Rule("CE_PRIVILEGED", "node", ("T1611",)),
    "C-0045": Rule("CE_WRITABLE_HOSTPATH", "node", ("T1611",)),
    "C-0048": Rule("CE_HOSTPATH", "node", ("T1611",),
                   "the hostPath is writable or exposes a sensitive host path", 0.5),
    "C-0038": Rule("CE_HOST_PID_IPC", "node", ("T1611",),
                   "the container can act on host processes (root or CAP_SYS_PTRACE)", 0.4),
    "C-0046": Rule("CE_CAPABILITY", "node", ("T1611",),
                   "the added capability is usable for escape (e.g. SYS_ADMIN, SYS_MODULE)", 0.5),
    "C-0041": Rule("HOST_NETWORK", "node", (),
                   "host-only services (kubelet, metadata endpoint) are reachable from the host network", 0.5),
    "C-0034": Rule("TOKEN_STEAL", "serviceaccount", ("T1528",)),
    "C-0012": Rule("CREDENTIALS_IN_CONFIG", "credential", ("T1552",)),
    "C-0015": Rule("CAN_LIST_SECRETS", "secrets", ("T1552.007",)),
    "C-0256": Rule("EXPOSED_TO_INTERNET", "from-internet", ("T1190",)),
    "C-0260": Rule("NO_NETWORK_POLICY", "from-any-pod", ()),
}


@dataclass
class Workload:
    kind: str
    namespace: str
    name: str
    service_account: str | None

    scope: str | None = None        # an RBAC subject: where its binding applies ("*" for a ClusterRoleBinding)

    @property
    def node_id(self) -> str:
        if self.kind in IDENTITIES:      # cluster-wide names, as KubeHound writes them, so the two merge
            return f"k8s/{self.kind}/{self.name}"
        return f"k8s/{self.kind}/{self.namespace or '_cluster'}/{self.name}"


IDENTITIES = ("User", "Group")


def _binding_scope(rid: str) -> str | None:
    """An RBAC result's id chains subject, role and binding: '.../<ns>/RoleBinding/<name>' or '.../ClusterRoleBinding/
    <name>'. Returns the namespace the binding grants in, "*" for every namespace, None for a plain resource."""
    parts = rid.split("/")
    if "ClusterRoleBinding" in parts:
        return "*"
    if "RoleBinding" in parts:
        i = parts.index("RoleBinding")
        return parts[i - 1] or None
    return None


def _parse_resource_id(rid: str) -> tuple[str, str, str]:
    """'<group>/<version>/<namespace>/<kind>/<name>' (namespace empty for cluster-scoped) -> (ns, kind, name)."""
    parts = rid.split("/")
    if len(parts) < 3:
        return "", "Unknown", rid
    return parts[-3], parts[-2], parts[-1]


def _workload(rid: str, obj: dict | None) -> Workload:
    ns, kind, name = _parse_resource_id(rid)
    sa = None
    if obj:
        md = obj.get("metadata") or {}
        # an RBAC subject has no metadata: kind, name and namespace sit at the top of the object
        kind = obj.get("kind", kind)
        name = md.get("name") or obj.get("name") or name
        ns = md.get("namespace") or obj.get("namespace") or ("" if "metadata" not in obj else ns)
        spec = obj.get("spec", {}) or {}
        pod_spec = spec.get("template", {}).get("spec", {}) if "template" in spec else spec
        if kind == "CronJob":
            pod_spec = spec.get("jobTemplate", {}).get("spec", {}).get("template", {}).get("spec", {})
        sa = pod_spec.get("serviceAccountName") or pod_spec.get("serviceAccount")
        if kind in ("Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob") and not sa:
            sa = "default"
    return Workload(kind=kind, namespace=ns or "", name=name, service_account=sa, scope=_binding_scope(rid))


def _paths(control: dict) -> list[str]:
    out = []
    for rule in control.get("rules") or []:
        for p in rule.get("paths") or []:
            for key in ("failedPath", "reviewPath", "deletePath"):
                if p.get(key):
                    out.append(f"{key}={p[key]}")
            fix = p.get("fixPath") or {}
            if fix.get("path"):
                out.append(f"fixPath={fix['path']}={fix.get('value', '')}")
    return out


def convert(report: dict, name: str | None = None) -> tuple[GraphSnapshot, dict]:
    """Return the snapshot and a summary {failed, mapped, ignored_controls}."""
    objects = {r.get("resourceID"): r.get("object") for r in report.get("resources") or []}
    nodes: dict[str, Node] = {}
    edges: dict[tuple, Edge] = {}
    summary = {"failed": 0, "mapped": 0, "ignored_controls": {}}
    now = datetime.now(timezone.utc)

    def node(nid: str, kind: str, label: str, entry: EntryPoint | None = None) -> NodeRef:
        if nid not in nodes:
            nodes[nid] = Node(id=nid, kind=kind, name=label, entry=entry)
        return NodeRef(kind=kind, id=nid)

    for result in report.get("results") or []:
        rid = result.get("resourceID", "")
        wl = _workload(rid, objects.get(rid))
        for control in result.get("controls") or []:
            if (control.get("status") or {}).get("status") != "failed":
                continue
            summary["failed"] += 1
            cid = control.get("controlID", "")
            rule = RULES.get(cid)
            if rule is None:
                summary["ignored_controls"][cid] = control.get("name", "")
                continue
            summary["mapped"] += 1
            me = node(wl.node_id, wl.kind, f"{wl.kind} {wl.namespace + '/' if wl.namespace else ''}{wl.name}")
            if rule.target == "node":
                src, dst = me, node(ANY_NODE, "Node", "Any node running the workload")
            elif rule.target == "serviceaccount":
                sa = wl.service_account or "default"
                src, dst = me, node(f"k8s/ServiceAccount/{wl.namespace}/{sa}", "ServiceAccount", f"ServiceAccount {wl.namespace}/{sa}")
            elif rule.target == "credential":
                src, dst = me, node(f"k8s/Credential/{wl.namespace}/{wl.name}", "Credential", f"Credentials in {wl.kind} {wl.name}")
            elif rule.target == "secrets":
                scope = wl.scope or wl.namespace or "*"
                src, dst = me, node(f"k8s/Secret/{scope}/*", "Secret",
                                    "Any Secret in the cluster" if scope == "*" else f"Secrets in namespace {scope}")
            elif rule.target == "from-internet":
                src = node(INTERNET, "External", "Internet (anonymous)", EntryPoint(profile="internet", weight=1.0))
                dst = me
            else:  # from-any-pod
                src = node(ANY_POD, "Pod", "Any compromised pod (any namespace)", EntryPoint(profile="any-pod", weight=0.6))
                dst = me
            key = (src.id, dst.id, rule.kind)
            evidence = [f"kubescape:{cid}:{rid}"] + _paths(control)
            if rule.target == "secrets":     # the scope the permission check asks about (validation/permissions)
                evidence.append(f"reads secrets in {'every namespace' if scope == '*' else scope}")
            if key in edges:
                edges[key].evidence.extend(e for e in evidence if e not in edges[key].evidence)
                continue
            edges[key] = Edge.model_validate({
                "id": f"ks-{len(edges) + 1:04d}", "from": src.model_dump(), "to": dst.model_dump(),
                "kind": rule.kind, "source": SOURCE,
                "status": "conditional" if rule.precondition else "static",
                "precondition": rule.precondition, "preconditionLikelihood": rule.likelihood,
                "attack": list(rule.attack), "controls": [f"Kubescape {cid} {control.get('name', '')}".strip()],
                "evidence": evidence, "firstSeen": now,
            })
    snap = GraphSnapshot.model_validate({
        "name": name or f"kubescape-{report.get('clusterName') or 'scan'}",
        "nodes": [n.model_dump(by_alias=True) for n in nodes.values()],
        "edges": [e.model_dump(by_alias=True) for e in edges.values()],
    })
    return snap, summary


def load(path: str | Path, name: str | None = None) -> tuple[GraphSnapshot, dict]:
    return convert(json.loads(Path(path).read_text(encoding="utf-8")), name)
