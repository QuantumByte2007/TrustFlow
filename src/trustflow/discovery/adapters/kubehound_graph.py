"""Read a KubeHound graph out of its JanusGraph backend, over the Gremlin Server WebSocket protocol.

No Gremlin client library: one request per query, GraphSON 3 in and out, decoded here. The result is a plain dict
(`export`), saved as the scan's report and turned into a GraphSnapshot by kubehound.py.
"""
from __future__ import annotations

import asyncio
import json
import re
import uuid

MIME = "application/vnd.gremlin-v3.0+json"
RUN_ID = re.compile(r"^[0-9A-Za-z]{10,40}$")


def decode(v):
    """GraphSON 3 (typed) -> plain Python."""
    if isinstance(v, list):
        return [decode(x) for x in v]
    if not isinstance(v, dict):
        return v
    if "@type" not in v:
        return {k: decode(x) for k, x in v.items()}
    t, val = v["@type"], v.get("@value")
    if t == "g:Map":
        it = iter(val or [])
        return {_key(decode(k)): decode(x) for k, x in zip(it, it)}
    if t in ("g:List", "g:Set", "g:BulkSet"):
        if t == "g:BulkSet":                       # [value, count, value, count, ...]
            it = iter(val or [])
            return [decode(x) for x, n in zip(it, it) for _ in range(decode(n))]
        return [decode(x) for x in val or []]
    if t in ("g:T", "g:Direction"):
        return str(val)
    if t == "janusgraph:RelationIdentifier":
        return str((val or {}).get("relationId", val))
    if t in ("g:Vertex", "g:Edge"):
        return {k: decode(x) for k, x in (val or {}).items()}
    return decode(val)                              # g:Int32, g:Int64, g:Double, g:UUID, g:Date, ...


def _key(k):
    return k if isinstance(k, (str, int, float, bool)) or k is None else json.dumps(k)


async def _query(url: str, script: str, timeout: float) -> list:
    import websockets

    request = {"requestId": {"@type": "g:UUID", "@value": str(uuid.uuid4())}, "op": "eval", "processor": "",
               "args": {"gremlin": script, "language": "gremlin-groovy"}}
    payload = bytes([len(MIME)]) + MIME.encode() + json.dumps(request).encode()
    out: list = []
    async with websockets.connect(url, max_size=None, open_timeout=timeout) as ws:
        await ws.send(payload)
        while True:
            msg = json.loads(await asyncio.wait_for(ws.recv(), timeout))
            code = msg["status"]["code"]
            if code >= 400:
                raise RuntimeError(f"gremlin {code}: {msg['status'].get('message')}")
            data = decode((msg.get("result") or {}).get("data"))
            if data is not None:
                out.extend(data if isinstance(data, list) else [data])
            if code in (200, 204):
                return out


def query(url: str, script: str, timeout: float = 300) -> list:
    return asyncio.run(_query(url, script, timeout))


def export(url: str = "ws://127.0.0.1:8182/gremlin", run_id: str | None = None) -> dict:
    """The vertices and edges of one KubeHound run (default: the newest; run ids are ULIDs, so they sort by time)."""
    if run_id is None:
        runs = sorted(str(r) for r in query(url, "g.V().values('runID').dedup()"))
        if not runs:
            raise RuntimeError("the KubeHound graph is empty: run kubehound ingest first")
        run_id = runs[-1]
    if not RUN_ID.match(run_id):
        raise ValueError(f"not a KubeHound run id: {run_id!r}")
    vertices = query(url, f"g.V().has('runID', '{run_id}').elementMap()")
    edges = query(url, f"g.V().has('runID', '{run_id}').outE()"
                       ".project('label', 'out', 'in', 'props')"
                       ".by(T.label).by(outV().id()).by(inV().id()).by(valueMap())")
    cluster = next((v.get("cluster") for v in vertices if v.get("cluster")), None)
    return {"runID": run_id, "cluster": cluster, "vertices": vertices, "edges": edges}
