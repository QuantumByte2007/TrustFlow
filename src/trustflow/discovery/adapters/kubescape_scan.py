"""Run Kubescape against a cluster, in a container, and keep its JSON report.

The container joins the docker network the cluster is reached from (the project's sandbox target), with a
kubeconfig written for this scan only and removed after it. The image is the sandbox image, which carries
Kubescape and its frameworks offline, so a scan needs no internet and gives the report format the adapter reads.
"""
from __future__ import annotations

import os
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path

ARTIFACTS = "/opt/kubescape-artifacts"


def scan(*, image: str, kubeconfig: str, network: str, out_dir: Path, exclude_namespaces: list[str] | None = None,
         timeout: int = 1800, echo=print) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    name = f"kubescape-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}.json"
    with tempfile.TemporaryDirectory(prefix="tf-scan-") as tmp:
        kc = Path(tmp) / "config"
        kc.write_text(kubeconfig, encoding="utf-8")
        argv = ["docker", "run", "--rm", "--network", network, "--entrypoint", "kubescape",
                "-e", "KS_SKIP_UPDATE_CHECK=true", "-e", "KUBECONFIG=/kube/config", "-e", "HOME=/tmp",
                "-v", f"{kc.resolve()}:/kube/config:ro", "-v", f"{out_dir.resolve()}:/out",
                # root only so it can write the bind-mounted report folder on Linux hosts; nothing else is granted
                "--user", "0", "--read-only", "--tmpfs", "/tmp:rw,exec", "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges", "--pids-limit", "512", "--memory", "2g", image, "scan", "framework", "allcontrols", "--format", "json",
                "--format-version", "v2", "--output", f"/out/{name}", "--use-artifacts-from", ARTIFACTS]
        if exclude_namespaces:
            argv += ["--exclude-namespaces", ",".join(exclude_namespaces)]
        env = {**os.environ, "MSYS_NO_PATHCONV": "1"}       # Git Bash on Windows would rewrite /kube/config
        echo(f"kubescape: scanning through docker network {network} (a few minutes)")
        r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, env=env)
    report = out_dir / name
    if r.returncode != 0 or not report.is_file():
        tail = "\n".join((r.stderr or r.stdout).strip().splitlines()[-8:])
        raise RuntimeError(f"kubescape failed (exit {r.returncode}):\n{tail}")
    return report
