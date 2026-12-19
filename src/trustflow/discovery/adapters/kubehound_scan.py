"""Run KubeHound against one kubectl context and keep its graph as a report.

    kubehound backend up      the graph backend (JanusGraph, MongoDB, a notebook UI) in docker compose; KubeHound
                              binds every port to 127.0.0.1 (checked with v1.6.7)
    kubehound dump local      the cluster's objects, read with that context's own credentials (uncompressed)
    kubehound ingest local    the attack graph, computed by KubeHound from that folder
    export (Gremlin)          the run's vertices and edges          -> kubehound-<time>.json
    kubectl get pods,...      each pod's owning workload, so pods merge with Kubescape's workloads

The context is written to a kubeconfig for this scan only and removed after it; the user's current context is
not changed. The backend keeps running for the next scan (`kubehound backend down` stops it).
"""
from __future__ import annotations

import json
import os
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path

from trustflow.discovery.adapters import kubehound_graph

GREMLIN = "ws://127.0.0.1:8182/gremlin"

def _run(argv: list[str], env: dict, echo, timeout: int) -> str:
    echo("$ " + " ".join(Path(argv[0]).name if i == 0 else a for i, a in enumerate(argv)))
    r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, env=env)
    if r.returncode != 0:
        tail = "\n".join((r.stderr or r.stdout).strip().splitlines()[-10:])
        raise RuntimeError(f"{Path(argv[0]).name} {argv[1]} failed (exit {r.returncode}):\n{tail}")
    return r.stdout


BACKEND = ("kubehound-release-mongodb-1", "kubehound-release-kubegraph-1")   # KubeHound's compose project


def _answers(gremlin: str) -> bool:
    try:
        kubehound_graph.query(gremlin, "g.V().limit(1).count()", timeout=20)
        return True
    except Exception:
        return False


def _ensure_backend(kubehound: str, env: dict, echo, gremlin: str, timeout: int) -> None:
    """The backend, up and answering. `kubehound backend up` recreates the stack and then waits on a health check
    that starts a Java console with a 30 s limit, which slow machines miss although the graph is up. So: use a
    backend that already answers; else bring it up, and if only the health check failed, start the containers and
    wait for Gremlin itself."""
    if _answers(gremlin):
        subprocess.run(["docker", "start", *BACKEND], capture_output=True, text=True, timeout=120)
        return
    try:
        _run([kubehound, "backend", "up"], env, echo, timeout)
        return
    except RuntimeError as exc:
        if "unhealthy" not in str(exc):
            raise
        echo("the graph's health check timed out: starting the backend and waiting for Gremlin")
    subprocess.run(["docker", "start", *BACKEND], capture_output=True, text=True, timeout=120)
    for _ in range(60):
        if _answers(gremlin):
            return
        time.sleep(10)
    raise RuntimeError("the KubeHound graph did not answer on " + gremlin)


def _kubectl(context: str, kubeconfig: str | None) -> list[str]:
    return ["kubectl", "--context", context] + (["--kubeconfig", kubeconfig] if kubeconfig else [])


def workloads(context: str, kubeconfig: str | None = None) -> dict[str, dict]:
    """'<ns>/<pod>' -> {kind, name}: the top owner (Deployment, StatefulSet, DaemonSet, CronJob, Job, ...)."""
    def get(kind: str) -> list[dict]:
        r = subprocess.run(_kubectl(context, kubeconfig) + ["get", kind, "-A", "-o", "json"], capture_output=True,
                           text=True, timeout=120)
        return json.loads(r.stdout).get("items", []) if r.returncode == 0 else []

    owners: dict[tuple[str, str, str], tuple[str, str]] = {}
    for kind, items in (("ReplicaSet", get("replicasets")), ("Job", get("jobs"))):
        for o in items:
            md = o["metadata"]
            ref = next(iter(md.get("ownerReferences") or []), None)
            if ref:
                owners[(kind, md.get("namespace", ""), md["name"])] = (ref["kind"], ref["name"])
    out = {}
    for pod in get("pods"):
        md = pod["metadata"]
        ns, kind, name = md.get("namespace", ""), "Pod", md["name"]
        ref = next(iter(md.get("ownerReferences") or []), None)
        if ref and ref["kind"] != "Node":                  # a static pod's owner is its node: keep the pod
            kind, name = ref["kind"], ref["name"]
            kind, name = owners.get((kind, ns, name), (kind, name))
        out[f"{ns}/{md['name']}"] = {"kind": kind, "name": name}
    return out


def scan(*, kubehound: str, context: str, kubeconfig: str | None, out_dir: Path, gremlin: str = GREMLIN,
         echo=print, timeout: int = 3600) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    with tempfile.TemporaryDirectory(prefix="tf-kubehound-") as tmp:
        kc = Path(tmp) / "config"
        view = subprocess.run(_kubectl(context, kubeconfig) + ["config", "view", "--raw", "--minify", "--flatten"],
                              capture_output=True, text=True, timeout=30)
        if view.returncode != 0:
            raise RuntimeError(f"kubectl context {context}: {view.stderr.strip()}")
        kc.write_text(view.stdout, encoding="utf-8")
        env = {**os.environ, "KUBECONFIG": str(kc)}
        _ensure_backend(kubehound, env, echo, gremlin, timeout)
        # an uncompressed dump, ingested as a folder: KubeHound's archive path extracts to a hard-coded /tmp/,
        # which Windows has not (1.6.7)
        dump = Path(tmp) / "dump"
        _run([kubehound, "dump", "local", str(dump), "--no-compress", "-y"], env, echo, timeout)
        _run([kubehound, "ingest", "local", str(dump)], env, echo, timeout)
        echo("exporting the graph (gremlin)")
        export = kubehound_graph.export(gremlin)
        export["workloads"] = workloads(context, kubeconfig)
        export["context"] = context
    report = out_dir / f"kubehound-{stamp}.json"
    report.write_text(json.dumps(export), encoding="utf-8")
    return report
