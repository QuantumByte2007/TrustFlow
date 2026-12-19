"""KubeHound adapter: a KubeHound run (its graph, exported by kubehound_graph.py) -> GraphSnapshot.

KubeHound computes attack edges between containers, pods, nodes, identities, permission sets, volumes and
endpoints (https://kubehound.io/reference/attacks/). TrustFlow's graph is coarser, and shared with Kubescape's
adapter, so the two merge on the same node ids:

- a container or a pod  -> its workload, `k8s/<Kind>/<ns>/<name>` (the pod's owner chain, read with kubectl at
  scan time: Pod -> ReplicaSet -> Deployment, Pod -> Job -> CronJob, ...); a pod without an owner stays a Pod
- a node                -> `k8s/Node/*`, the same "any node" crown jewel as Kubescape's escapes. What an attacker
                           does after rooting a node is not modelled: edges out of a node are dropped
- an identity           -> `k8s/ServiceAccount/<ns>/<name>`, `k8s/User/<name>`, `k8s/Group/<name>`
- an endpoint behind a Service -> not a node: ENDPOINT_EXPLOIT becomes an edge from ANY_POD (Kubescape's "any
  compromised pod" entry) to the workload serving it. Internet exposure is Kubescape's (EXPOSED_TO_INTERNET)
- a permission set, a volume: not nodes. The edge through it becomes one edge, with the chain as evidence:
  ServiceAccount -PERMISSION_DISCOVER-> Role -POD_EXEC-> Pod  =>  ServiceAccount -POD_EXEC-> workload
- a permission set that reads secrets -> CAN_LIST_SECRETS to `k8s/Secret/*/*` (Kubescape's edge kind, so the two
  agree; the namespace it covers is in the evidence)

ATT&CK ids: each KubeHound edge carries its own (attckTechniqueID); the table below is the fallback, from the
names in KubeHound's attack reference.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path

from trustflow.contracts.graph import Edge, EntryPoint, GraphSnapshot, Node, NodeRef

SOURCE = "collector/kubehound"
ANY_NODE = "k8s/Node/*"
ANY_SECRET = "k8s/Secret/*/*"
ANY_POD = "ANY_POD"
SERVED = 3                       # EndpointExposureType 3: behind a Service (1, 2: a container or host port only)
INTERMEDIATE = {"PermissionSet", "Volume"}
MAX_CHAIN = 4

ESCAPE, ADMIN, DEPLOY, VALID = ("T1611",), ("T1609",), ("T1610",), ("T1078",)
ATTACK: dict[str, tuple[str, ...]] = {
    **{k: ESCAPE for k in ("CE_MODULE_LOAD", "CE_NSENTER", "CE_PRIV_MOUNT", "CE_SYS_PTRACE", "CE_UMH_CORE_PATTERN",
                           "CE_VAR_LOG_SYMLINK", "EXPLOIT_HOST_READ", "EXPLOIT_HOST_WRITE")},
    **{k: ADMIN for k in ("CONTAINER_ATTACH", "POD_ATTACH", "POD_EXEC", "POD_PATCH")},
    "POD_CREATE": DEPLOY, "EXPLOIT_CONTAINERD_SOCK": DEPLOY,
    "ENDPOINT_EXPLOIT": ("T1210",),                     # Exploitation of Remote Services
    "IDENTITY_ASSUME": VALID, "IDENTITY_IMPERSONATE": VALID, "ROLE_BIND": VALID,
    "PERMISSION_DISCOVER": ("T1069",),                  # Permission Groups Discovery
    "SHARE_PS_NAMESPACE": ("T1080",),                   # Taint Shared Content
    "TOKEN_BRUTEFORCE": ("T1528",), "TOKEN_LIST": ("T1528",),
    "TOKEN_STEAL": ("T1552",), "EXPLOIT_HOST_TRAVERSE": ("T1552",),
    "VOLUME_ACCESS": ("T1613",), "VOLUME_DISCOVER": ("T1613",),
    "CAN_LIST_SECRETS": ("T1552.007",),
}
CONDITIONAL = {"ENDPOINT_EXPLOIT": ("the service behind the endpoint has an exploitable flaw", 0.5)}


def _cls(v: dict) -> str:
    return str(v.get("class") or v.get("label") or "")


def _split(text: str) -> set[str]:
    return {x.strip() for x in re.split(r"[,; ]+", text) if x.strip()}


RULE = re.compile(r"API\(([^)]*)\)::R\(([^)]*)\)::N\(([^)]*)\)::V\(([^)]*)\)", re.IGNORECASE)


def _rules_read_secrets(rules) -> bool:
    """A permission set whose rules let its holder get or list secrets. KubeHound (1.6.7) writes the rules as one
    string, `[API(group)::R(resources)::N(names)::V(verbs), ...]`; a list of such strings is read the same way."""
    text = " ".join(rules) if isinstance(rules, list) else str(rules or "")
    for api, resources, names, verbs in RULE.findall(text):
        if (_split(api) <= {"", "*"} and _split(resources) & {"secrets", "*"}
                and _split(verbs) & {"get", "list", "*"}):
            return True
    return False


class _Builder:
    def __init__(self, export: dict, workloads: dict):
        self.v = {str(x.get("id")): x for x in export.get("vertices") or []}
        self.workloads = workloads or {}
        self.nodes: dict[str, Node] = {}
        self.edges: dict[tuple, Edge] = {}
        self.dropped: dict[str, int] = {}
        self.now = datetime.now(timezone.utc)

    def node(self, nid: str, kind: str, label: str, entry: EntryPoint | None = None) -> NodeRef:
        if nid not in self.nodes:
            self.nodes[nid] = Node(id=nid, kind=kind, name=label, entry=entry)
        return NodeRef(kind=kind, id=nid)

    def workload(self, ns: str, pod: str) -> NodeRef:
        w = self.workloads.get(f"{ns}/{pod}")
        kind, name = (w["kind"], w["name"]) if w else ("Pod", pod)
        return self.node(f"k8s/{kind}/{ns or '_cluster'}/{name}", kind, f"{kind} {ns + '/' if ns else ''}{name}")

    def ref(self, vid: str) -> NodeRef | None:
        """The TrustFlow node for a KubeHound vertex; None for vertices the graph leaves out."""
        v = self.v.get(vid) or {}
        cls, ns, name = _cls(v), str(v.get("namespace") or ""), str(v.get("name") or vid)
        if cls == "Container":
            return self.workload(ns, str(v.get("pod") or name))
        if cls == "Pod":
            return self.workload(ns, name)
        if cls == "Node":
            return self.node(ANY_NODE, "Node", "Any node running the workload")
        if cls == "Identity":
            kind = {"serviceaccount": "ServiceAccount", "user": "User", "group": "Group"}.get(
                str(v.get("type") or "").lower().replace("_", ""), "Identity")
            nid = f"k8s/ServiceAccount/{ns or '_cluster'}/{name}" if kind == "ServiceAccount" else f"k8s/{kind}/{name}"
            return self.node(nid, kind, f"{kind} {ns + '/' if ns and kind == 'ServiceAccount' else ''}{name}")
        if cls == "Endpoint":
            try:
                served = int(v.get("exposure") or 0) >= SERVED
            except (TypeError, ValueError):
                served = False
            if not served:
                return None
            return self.node(ANY_POD, "Pod", "Any compromised pod (any namespace)",
                             EntryPoint(profile="any-pod", weight=0.6))
        return None

    def add(self, src: NodeRef, dst: NodeRef, kind: str, evidence: list[str], attack: list[str] | None = None) -> None:
        if src.id == dst.id or src.id == ANY_NODE:
            self.dropped[kind] = self.dropped.get(kind, 0) + 1
            return
        key = (src.id, dst.id, kind)
        if key in self.edges:
            ev = self.edges[key].evidence
            ev.extend(e for e in evidence if e not in ev)
            return
        pre = CONDITIONAL.get(kind)
        self.edges[key] = Edge.model_validate({
            "id": f"kh-{len(self.edges) + 1:04d}", "from": src.model_dump(), "to": dst.model_dump(), "kind": kind,
            "source": SOURCE, "status": "conditional" if pre else "static",
            "precondition": pre[0] if pre else None, "preconditionLikelihood": pre[1] if pre else None,
            "attack": attack or list(ATTACK.get(kind, ())), "evidence": evidence[:8], "firstSeen": self.now,
        })

    def describe(self, vid: str) -> str:
        v = self.v.get(vid) or {}
        ns = v.get("namespace")
        return f"{_cls(v)}:{ns + '/' if ns else ''}{v.get('name') or vid}"


def convert(export: dict, workloads: dict | None = None, name: str | None = None) -> tuple[GraphSnapshot, dict]:
    """Return the snapshot and a summary {failed: KubeHound edges, mapped: TrustFlow edges, ignored_controls}."""
    b = _Builder(export, workloads or {})
    out: dict[str, list[tuple[str, str, list[str]]]] = {}
    for e in export.get("edges") or []:
        tid = (e.get("props") or {}).get("attckTechniqueID")
        out.setdefault(str(e["out"]), []).append((str(e["label"]), str(e["in"]), [str(tid)] if tid else []))

    def walk(start: str, src_ref: NodeRef, vid: str, chain: list[str], seen: set[str]) -> None:
        for label, to, attack in out.get(vid, []):
            if to in seen:
                continue
            step = chain + [f"{label} {b.describe(to)}"]
            if _cls(b.v.get(to) or {}) in INTERMEDIATE:
                pv = b.v.get(to) or {}
                if _cls(pv) == "PermissionSet" and _rules_read_secrets(pv.get("rules")):
                    scope = pv.get("namespace") or "every namespace"
                    b.add(src_ref, b.node(ANY_SECRET, "Secret", "Any Secret in the cluster"), "CAN_LIST_SECRETS",
                          [f"kubehound:{' -> '.join(step)}", f"reads secrets in {scope}"])
                if len(step) < MAX_CHAIN:
                    walk(start, src_ref, to, step, seen | {to})
                continue
            dst = b.ref(to)
            if dst is None:
                b.dropped[label] = b.dropped.get(label, 0) + 1
                continue
            b.add(src_ref, dst, label, [f"kubehound:{' -> '.join([b.describe(start)] + step)}"], attack)

    for start in list(out):
        if _cls(b.v.get(start) or {}) in INTERMEDIATE:
            continue
        src = b.ref(start)
        if src is not None:
            walk(start, src, start, [], {start})

    raw = len(export.get("edges") or [])
    snap = GraphSnapshot.model_validate({
        "name": name or f"kubehound-{export.get('cluster') or 'scan'}",
        "nodes": [n.model_dump(by_alias=True) for n in b.nodes.values()],
        "edges": [e.model_dump(by_alias=True) for e in b.edges.values()],
    })
    return snap, {"failed": raw, "mapped": len(b.edges), "ignored_controls": dict(sorted(b.dropped.items()))}


def load(path: str | Path, name: str | None = None) -> tuple[GraphSnapshot, dict]:
    """A scan report as `trustflow project scan` writes it: {runID, cluster, vertices, edges, workloads}."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return convert(data, data.get("workloads") or {}, name)
