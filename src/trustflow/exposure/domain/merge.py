"""Merge snapshots from several collectors and declarations into one graph.

- Nodes with the same id are one node. Entry and crown-jewel declarations are kept from whichever
  snapshot declares them (a declaration file usually only carries those).
- Edges with the same (from, to, kind) are one edge: evidence and controls are united, and the
  strongest status wins (validated > static > conditional), except that a refuted edge stays refuted.
"""
from __future__ import annotations

from datetime import datetime, timezone

from trustflow.exposure.domain.rules import merge_takes_other
from trustflow.contracts.graph import GraphSnapshot



def merge(snapshots: list[GraphSnapshot], name: str) -> GraphSnapshot:
    nodes: dict[str, dict] = {}
    edges: dict[tuple, dict] = {}
    seen_at: dict[tuple, datetime] = {}  # time of the snapshot each edge's status came from
    for s in snapshots:
        for n in s.nodes:
            d = n.model_dump(by_alias=True)
            cur = nodes.setdefault(n.id, d)
            for k in ("crownJewel", "entry", "fixEffort", "fix"):
                if d.get(k) is not None:
                    cur[k] = d[k]
            cur["evidence"] = sorted(set(cur.get("evidence", [])) | set(d.get("evidence", [])))
        for e in s.edges:
            d = e.model_dump(by_alias=True)
            key = (e.from_.id, e.to.id, e.kind)
            cur = edges.get(key)
            if cur is None:
                edges[key] = d
                seen_at[key] = s.taken_at
                continue
            cur["evidence"] = list(dict.fromkeys(cur["evidence"] + d["evidence"]))
            cur["controls"] = list(dict.fromkeys(cur["controls"] + d["controls"]))
            cur["attack"] = list(dict.fromkeys(cur["attack"] + d["attack"]))
            if merge_takes_other(cur["status"], seen_at[key], d["status"], s.taken_at):
                cur.update(status=d["status"], precondition=d.get("precondition"),
                           preconditionLikelihood=d.get("preconditionLikelihood"))
                seen_at[key] = s.taken_at
            cur["firstSeen"] = min(cur["firstSeen"], d["firstSeen"])
    # entry and jewel on the same node would be invalid: keep the jewel (a declaration outranks a guess)
    for d in nodes.values():
        if d.get("entry") and d.get("crownJewel"):
            d["entry"] = None
    for i, d in enumerate(edges.values(), 1):
        d["id"] = f"m{i:04d}"
    return GraphSnapshot.model_validate({"name": name, "takenAt": datetime.now(timezone.utc),
                                         "nodes": list(nodes.values()), "edges": list(edges.values())})
