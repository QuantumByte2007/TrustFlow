"""SandboxProvisioner over the Docker CLI: the container ADR 0006 describes, one per session.

Hardening: read-only root, /work and /tmp on tmpfs (they die with the container), all capabilities dropped,
no-new-privileges, CPU, memory and PID limits, one network (the target cluster's), no Docker socket. The policy,
the public key, the kubeconfig and the MCP token are mounted read-only from the session's folder.
"""
from __future__ import annotations

import codecs
import json
import os
import socket
import subprocess
import time
from pathlib import Path

from trustflow.contracts.session import SignedPolicy
from trustflow.validation.adapters.sandbox_config import SandboxConfig
from trustflow.validation.ports import CleanupReport, Sandbox

DOCKER = "docker"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _run(argv: list[str], timeout: int = 120) -> subprocess.CompletedProcess:
    return subprocess.run(argv, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout)


class ProcessStream:
    """Stream port over a child process (docker exec). Reads raw chunks so prompts without a newline show."""

    def __init__(self, argv: list[str], interactive: bool):
        self._p = subprocess.Popen(argv, stdin=subprocess.PIPE if interactive else subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        self._decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")

    def read(self) -> str:
        assert self._p.stdout is not None
        while True:
            chunk = os.read(self._p.stdout.fileno(), 4096)
            if not chunk:
                return self._decoder.decode(b"", final=True)
            text = self._decoder.decode(chunk)
            if text:
                return text

    def write(self, line: str) -> None:
        if self._p.stdin is None:
            raise PermissionError("this stream is read-only")
        self._p.stdin.write(line.encode("utf-8"))
        self._p.stdin.flush()

    def close(self) -> None:
        """Closing the console's input is `exit` to it: it cleans up and ends. Then make sure the process is gone."""
        try:
            if self._p.stdin:
                self._p.stdin.close()
            self._p.wait(timeout=600 if self._p.stdin else 5)
        except (subprocess.TimeoutExpired, OSError):
            self._p.kill()


class DockerProvisioner:
    def __init__(self, config: SandboxConfig, sessions_dir: str | Path, public_key: bytes):
        self.config, self.dir, self.public_key = config, Path(sessions_dir).resolve(), public_key  # docker -v needs absolute paths

    def _files(self, session_id: str) -> Path:
        d = self.dir / session_id / "mount"
        d.mkdir(parents=True, exist_ok=True)
        return d

    def create(self, session_id: str, policy: SignedPolicy, kubeconfig: str, *, agentic: bool,
               mcp_token: str | None) -> Sandbox:
        target = self.config.targets[policy.policy.connection_id]
        files = self._files(session_id)
        (files / "policy.json").write_text(policy.model_dump_json(by_alias=True), encoding="utf-8")
        (files / "policy.pub").write_bytes(self.public_key)
        (files / "kubeconfig").write_text(kubeconfig, encoding="utf-8")
        name = f"trustflow-{session_id}"
        lim = self.config.limits
        argv = [DOCKER, "run", "-d", "--name", name, "--label", f"trustflow.session={session_id}",
                "--network", target.network, "--read-only",
                "--tmpfs", "/tmp:rw,exec,size=128m", "--tmpfs", "/work:rw,exec,size=1g,uid=10001,gid=10001,mode=0700",
                "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                "--memory", lim.memory, "--cpus", lim.cpus, "--pids-limit", str(lim.pids),
                "-e", f"TRUSTFLOW_IMAGE={self.config.image}",
                "-v", f"{files / 'policy.json'}:/etc/trustflow/policy.json:ro",
                "-v", f"{files / 'policy.pub'}:/etc/trustflow/policy.pub:ro",
                "-v", f"{files / 'kubeconfig'}:/etc/trustflow/kubeconfig:ro"]
        mcp_url = None
        if agentic:
            (files / "mcp-token").write_text(mcp_token or "", encoding="utf-8")
            port = _free_port()
            argv += ["-v", f"{files / 'mcp-token'}:/etc/trustflow/mcp-token:ro",
                     "-e", "TRUSTFLOW_SESSION_TOKEN_FILE=/etc/trustflow/mcp-token",
                     "-p", f"127.0.0.1:{port}:8811", self.config.image, "mcp", "--http"]
            mcp_url = f"http://127.0.0.1:{port}/mcp"
        else:
            argv += [self.config.image, "hold"]
        r = _run(argv)
        if r.returncode != 0:
            raise RuntimeError(f"docker run failed: {r.stderr.strip()[-500:]}")
        try:
            self._wait_ready(name)
        except Exception:
            self.remove(name)
            raise
        return Sandbox(container=name, mcp_url=mcp_url)

    def _wait_ready(self, name: str, seconds: int = 60) -> None:
        deadline, last = time.monotonic() + seconds, ""
        while time.monotonic() < deadline:
            r = _run([DOCKER, "exec", name, "trustflow-sandbox", "selfcheck"], timeout=30)
            if r.returncode == 0:
                return
            last = (r.stdout + r.stderr).strip()
            if "refusing to start" in last:
                break
            time.sleep(1)
        logs = _run([DOCKER, "logs", "--tail", "20", name]).stdout
        raise RuntimeError(f"sandbox not ready: {last[-300:]} {logs[-300:]}")

    def stop(self, container: str) -> None:
        r = _run([DOCKER, "exec", container, "trustflow-sandbox", "stop"])
        if r.returncode != 0:
            raise RuntimeError(r.stderr.strip()[-300:])

    def cleanup(self, container: str) -> CleanupReport:
        r = _run([DOCKER, "exec", container, "trustflow-sandbox", "cleanup"], timeout=900)
        try:
            d = json.loads(r.stdout.strip().splitlines()[-1])
            return CleanupReport(ok=d["ok"], cleaned=d["cleaned"], failed=d["failed"], detail=d.get("detail", ""))
        except (IndexError, ValueError, KeyError):
            return CleanupReport(ok=False, cleaned=[], failed=["unknown: cleanup gave no report"],
                                 detail=(r.stdout + r.stderr).strip()[-300:])

    def collect_events(self, container: str) -> str:
        r = _run([DOCKER, "exec", container, "sh", "-c", "cat /work/events.jsonl 2>/dev/null || true"])
        return r.stdout

    def remove(self, container: str) -> None:
        """Remove the container, then the files that held credentials (the token, the MCP token)."""
        _run([DOCKER, "rm", "-f", container])
        files = self.dir / container.removeprefix("trustflow-") / "mount"
        for name in ("kubeconfig", "mcp-token"):
            (files / name).unlink(missing_ok=True)

    def open_console(self, container: str) -> ProcessStream:
        return ProcessStream([DOCKER, "exec", "-i", container, "trustflow-sandbox", "console"], interactive=True)

    def follow_events(self, container: str) -> ProcessStream:
        return ProcessStream([DOCKER, "exec", container, "sh", "-c",
                              "touch /work/events.jsonl && exec tail -n +1 -F /work/events.jsonl"], interactive=False)
