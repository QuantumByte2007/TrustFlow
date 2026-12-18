"""A kubectl context, read through kubectl itself (so exec plugins, merged KUBECONFIG paths and every cluster
flavour work the same): its API server, its CA, its cluster name."""
from __future__ import annotations

import base64
import json
import subprocess
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class ContextInfo:
    context: str
    cluster: str
    server: str
    ca_data: str | None         # base64 PEM, as in a kubeconfig; None when the context trusts a CA file instead


def _kubectl(context: str, kubeconfig: str | Path | None, *args: str) -> list[str]:
    argv = ["kubectl", "--context", context]
    if kubeconfig:
        argv += ["--kubeconfig", str(kubeconfig)]
    return argv + list(args)


def context_info(context: str, kubeconfig: str | Path | None = None) -> ContextInfo:
    out = subprocess.run(_kubectl(context, kubeconfig, "config", "view", "--raw", "--minify", "--flatten",
                                  "-o", "json"), capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        raise ValueError(f"kubectl context {context!r}: {out.stderr.strip() or 'not found'}")
    cfg = json.loads(out.stdout)
    cluster = cfg["clusters"][0]
    c = cluster["cluster"]
    ca = c.get("certificate-authority-data")
    if not ca and c.get("certificate-authority"):
        ca = base64.b64encode(Path(c["certificate-authority"]).read_bytes()).decode()
    return ContextInfo(context=context, cluster=cluster["name"], server=c["server"], ca_data=ca)


def ca_data(context: str, kubeconfig: str | Path | None = None) -> str:
    info = context_info(context, kubeconfig)
    if not info.ca_data:
        raise ValueError(f"kubectl context {context!r} has no certificate authority")
    return info.ca_data


def namespaces(context: str, kubeconfig: str | Path | None = None) -> list[str]:
    out = subprocess.run(_kubectl(context, kubeconfig, "get", "ns", "-o", "jsonpath={.items[*].metadata.name}"),
                         capture_output=True, text=True, timeout=60)
    if out.returncode != 0:
        raise ValueError(f"kubectl context {context!r}: {out.stderr.strip()}")
    return out.stdout.split()


def _flat(context: str, kubeconfig: str | Path | None) -> dict:
    out = subprocess.run(_kubectl(context, kubeconfig, "config", "view", "--raw", "--minify", "--flatten",
                                  "-o", "json"), capture_output=True, text=True, timeout=30)
    if out.returncode != 0:
        raise ValueError(f"kubectl context {context!r}: {out.stderr.strip() or 'not found'}")
    return json.loads(out.stdout)


def scanner_kubeconfig(context: str, kubeconfig: str | Path | None, server: str) -> str:
    """The context's own credentials, self-contained, pointed at `server` (the API as a container sees it).
    Credentials that run a program on this machine (exec, auth-provider) cannot work inside a container."""
    cfg = _flat(context, kubeconfig)
    user = (cfg.get("users") or [{}])[0].get("user") or {}
    if "exec" in user or "auth-provider" in user:
        how = "exec" if "exec" in user else "auth-provider"
        raise ValueError(f"context {context!r} signs in through a local program ({how}); a scan container cannot "
                         "run it. Use a context with a token or a client certificate (e.g. a read-only service "
                         "account)")
    cfg["clusters"][0]["cluster"]["server"] = server
    return json.dumps(cfg)


@dataclass(frozen=True)
class Reach:
    """How a container on this machine reaches the cluster's API."""

    network: str
    api_server: str
    note: str = ""


def reach(info: ContextInfo) -> Reach:
    """kind clusters: their own docker network and the control plane's name. A server on this machine's loopback:
    host.docker.internal (TLS may then need that name in the API certificate). Anything else: as kubectl sees it."""
    from urllib.parse import urlsplit

    if info.cluster.startswith("kind-") or info.context.startswith("kind-"):
        name = (info.cluster if info.cluster.startswith("kind-") else info.context)[5:]
        node = f"{name}-control-plane"
        r = subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", node], capture_output=True, text=True,
                           timeout=30)
        if r.returncode == 0 and r.stdout.strip() == "true":
            return Reach(network="kind", api_server=f"https://{node}:6443", note=f"kind cluster {name}")
    u = urlsplit(info.server)
    if u.hostname in ("127.0.0.1", "localhost", "0.0.0.0", "::1"):
        port = f":{u.port}" if u.port else ""
        return Reach(network="bridge", api_server=f"{u.scheme}://host.docker.internal{port}",
                     note="the API listens on this machine's loopback: check its certificate names "
                          "host.docker.internal, or pass --api-server and --network")
    return Reach(network="bridge", api_server=info.server)
