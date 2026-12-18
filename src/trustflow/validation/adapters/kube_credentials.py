"""CredentialIssuer over a connection's kube_exec command: one short-lived token per session, never stored."""
from __future__ import annotations

import subprocess
from pathlib import Path

import yaml

from trustflow.contracts.connection import Connection
from trustflow.validation.adapters.sandbox_config import SandboxConfig


class KubeExecCredentials:
    def __init__(self, connections: dict[str, Connection], config: SandboxConfig):
        self.connections, self.config = connections, config

    def _ca(self, connection_id: str) -> str:
        t = self.config.targets[connection_id]
        if t.ca_file:
            import base64
            return base64.b64encode(Path(t.ca_file).read_bytes()).decode()
        if t.ca_from_context:
            argv = ["kubectl", "--context", t.ca_from_context, "config", "view", "--raw", "--minify", "--flatten",
                    "-o", "jsonpath={.clusters[0].cluster.certificate-authority-data}"]
            if t.kubeconfig:
                argv[1:1] = ["--kubeconfig", t.kubeconfig]
            ca = subprocess.run(argv, capture_output=True, text=True, check=True, timeout=30).stdout.strip()
            if not ca:
                raise ValueError(f"target {connection_id}: context {t.ca_from_context} has no embedded CA")
            return ca
        if t.ca_from_kind:
            out = subprocess.run(["kind", "get", "kubeconfig", "--name", t.ca_from_kind, "--internal"],
                                 capture_output=True, text=True, check=True, timeout=30).stdout
            return yaml.safe_load(out)["clusters"][0]["cluster"]["certificate-authority-data"]
        raise ValueError(f"target {connection_id}: give caFile, caFromContext or caFromKind")

    def kubeconfig(self, connection_id: str, ttl_seconds: int) -> str:
        conn = self.connections[connection_id]
        if conn.auth.method != "kube_exec":
            raise ValueError(f"connection {connection_id}: sandboxes need kube_exec auth, not {conn.auth.method}")
        if connection_id not in self.config.targets:
            raise ValueError(f"sandbox.yaml has no target for connection {connection_id}")
        minutes = max(10, -(-ttl_seconds // 60))          # the token outlives the session by less than a minute
        argv = [a.replace("{ttl}", f"{minutes}m") for a in conn.auth.exec_command]
        token = subprocess.run(argv, capture_output=True, text=True, check=True, timeout=60).stdout.strip()
        if not token or " " in token:
            raise ValueError("the connection's execCommand did not print a token")
        t = self.config.targets[connection_id]
        return yaml.safe_dump({
            "apiVersion": "v1", "kind": "Config", "current-context": "sandbox",
            "clusters": [{"name": "target", "cluster": {"server": t.api_server,
                                                        "certificate-authority-data": self._ca(connection_id)}}],
            "users": [{"name": "session", "user": {"token": token}}],
            "contexts": [{"name": "sandbox", "context": {"cluster": "target", "user": "session"}}]})
