"""SandboxProvisioner over the Docker CLI: the container ADR 0006 describes, one per session (the attack box).

Hardening: read-only root, /work and /tmp on tmpfs (they die with the container), all capabilities dropped,
no-new-privileges, CPU, memory and PID limits, no Docker socket. The policy, the public key, the kubeconfig and
the MCP token are mounted read-only from the session's folder.

The operator's home (/work/home) is a docker volume per project when sandbox.yaml says `box.home: auto`: notes,
scripts and tools installed there outlive the session; the session's credentials and attack state do not.

Network (`box.network`): `api-only` puts the box on a private network of its own with a gateway container that
relays only the cluster's API (and, in agentic mode, the MCP port from the host); `full` joins the target
network as it is, which reaches the internet and every container on that network.
"""
from __future__ import annotations

import codecs
import json
import os
import shutil
import socket
import subprocess
import time
from pathlib import Path
from urllib.parse import urlparse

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
    def __init__(self, config: SandboxConfig, sessions_dir: str | Path, public_key: bytes,
                 home_volume: str | None = None):
        self.config, self.dir, self.public_key = config, Path(sessions_dir).resolve(), public_key  # docker -v needs absolute paths
        self.home_volume = home_volume      # the project's persistent home; None: a fresh one each session

    def _ensure_home(self) -> None:
        """Create the home volume once, owned by the box's user (uid 10001)."""
        if _run([DOCKER, "volume", "inspect", self.home_volume]).returncode == 0:
            return
        r = _run([DOCKER, "volume", "create", "--label", "trustflow.home=1", self.home_volume])
        if r.returncode != 0:
            raise RuntimeError(f"docker volume create failed: {r.stderr.strip()[-300:]}")
        _run([DOCKER, "run", "--rm", "--network", "none", "--user", "0", "--entrypoint", "chown",
              "-v", f"{self.home_volume}:/h", self.config.image, "10001:10001", "/h"])

    def reset_home(self) -> bool:
        """Delete the project's home volume ("Reset box"). False when a running box still uses it."""
        if not self.home_volume:
            return True
        r = _run([DOCKER, "volume", "rm", self.home_volume])
        return r.returncode == 0 or "no such volume" in (r.stderr or "").lower()

    def _gateway(self, session_id: str, target, mcp_port: int | None) -> str:
        """network: api-only. A private network for the box, and a gateway on both that relays the API only."""
        private, gw = f"trustflow-box-{session_id}", f"trustflow-gw-{session_id}"
        api = urlparse(target.api_server)
        host, port = api.hostname, api.port or 443
        r = _run([DOCKER, "network", "create", "--internal", "--label", f"trustflow.session={session_id}", private])
        if r.returncode != 0:
            raise RuntimeError(f"docker network create failed: {r.stderr.strip()[-300:]}")
        argv = [DOCKER, "run", "-d", "--name", gw, "--label", f"trustflow.session={session_id}",
                "--network", target.network, "--read-only", "--cap-drop", "ALL",
                "--security-opt", "no-new-privileges", "--memory", "128m", "--pids-limit", "64"]
        if mcp_port:
            argv += ["-p", f"127.0.0.1:{mcp_port}:8811"]
        argv += ["--entrypoint", "trustflow-sandbox", self.config.image, "forward", "--api", f"{host}:{port}"]
        if mcp_port:
            argv += ["--mcp", f"trustflow-{session_id}:8811"]
        r = _run(argv)
        if r.returncode != 0:
            raise RuntimeError(f"gateway failed: {r.stderr.strip()[-300:]}")
        deadline = time.monotonic() + 30
        while "gateway ready" not in _run([DOCKER, "logs", gw]).stdout:     # it pinned the API's address
            if time.monotonic() > deadline:
                raise RuntimeError("gateway not ready: " + _run([DOCKER, "logs", "--tail", "5", gw]).stderr[-300:])
            time.sleep(0.5)
        r = _run([DOCKER, "network", "connect", "--alias", host, private, gw])
        if r.returncode != 0:
            raise RuntimeError(f"gateway could not join the box's network: {r.stderr.strip()[-300:]}")
        return private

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
        lim, box = self.config.limits, self.config.box
        mcp_port = _free_port() if agentic else None
        try:
            network = self._gateway(session_id, target, mcp_port) if box.network == "api-only" else target.network
            if self.home_volume:
                self._ensure_home()
        except Exception:
            self._remove_network(session_id)
            raise
        argv = [DOCKER, "run", "-d", "--name", name, "--label", f"trustflow.session={session_id}",
                "--network", network, "--read-only",
                "--tmpfs", "/tmp:rw,exec,size=128m", "--tmpfs", "/work:rw,exec,size=1g,uid=10001,gid=10001,mode=0700",
                "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                "--memory", lim.memory, "--cpus", lim.cpus, "--pids-limit", str(lim.pids),
                "-e", f"TRUSTFLOW_IMAGE={self.config.image}",
                "-v", f"{files / 'policy.json'}:/etc/trustflow/policy.json:ro",
                "-v", f"{files / 'policy.pub'}:/etc/trustflow/policy.pub:ro",
                "-v", f"{files / 'kubeconfig'}:/etc/trustflow/kubeconfig:ro"]
        if self.home_volume:
            argv += ["-v", f"{self.home_volume}:/work/home"]
        mcp_url = None
        if agentic:
            (files / "mcp-token").write_text(mcp_token or "", encoding="utf-8")
            argv += ["-v", f"{files / 'mcp-token'}:/etc/trustflow/mcp-token:ro",
                     "-e", "TRUSTFLOW_SESSION_TOKEN_FILE=/etc/trustflow/mcp-token"]
            if box.network != "api-only":                # api-only: the gateway publishes it
                argv += ["-p", f"127.0.0.1:{mcp_port}:8811"]
            argv += [self.config.image, "mcp", "--http"]
            mcp_url = f"http://127.0.0.1:{mcp_port}/mcp"
        else:
            argv += [self.config.image, "hold"]
        r = _run(argv)
        if r.returncode != 0:
            self._remove_network(session_id)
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

    def collect_files(self, container: str) -> list[str]:
        """Copy the shell's recordings and the operator's evidence files into the session's folder.

        /work is a tmpfs, which `docker cp` cannot read: the box streams a tar of the two folders instead. Only
        plain files directly in recordings/ or evidence/ are kept, under their own names (no paths, no links)."""
        import io
        import tarfile
        sid = container.removeprefix("trustflow-")
        r = subprocess.run([DOCKER, "exec", container, "sh", "-c",
                            "cd /work && tar -cf - $(ls -d recordings evidence 2>/dev/null) 2>/dev/null"],
                           capture_output=True, timeout=300)
        if r.returncode != 0 or not r.stdout:
            return []
        copied = []
        with tarfile.open(fileobj=io.BytesIO(r.stdout)) as tar:
            for m in tar.getmembers():
                parts = m.name.split("/")
                if not m.isfile() or len(parts) != 2 or parts[0] not in ("recordings", "evidence"):
                    continue
                name = Path(parts[1]).name
                if not name or name.startswith("."):
                    continue
                dest = self.dir / sid / parts[0]
                dest.mkdir(parents=True, exist_ok=True)
                src = tar.extractfile(m)
                if src is not None:
                    (dest / name).write_bytes(src.read())
                    copied.append(f"{parts[0]}/{name}")
        return copied

    def _remove_network(self, session_id: str) -> None:
        _run([DOCKER, "rm", "-f", f"trustflow-gw-{session_id}"])
        _run([DOCKER, "network", "rm", f"trustflow-box-{session_id}"])

    def remove(self, container: str) -> None:
        """Remove the container (after copying out what it recorded), its gateway and network, then the files that
        held credentials (the token, the MCP token). The home volume stays: it is the project's."""
        try:
            self.collect_files(container)
        except Exception:
            pass
        _run([DOCKER, "rm", "-f", container])
        sid = container.removeprefix("trustflow-")
        self._remove_network(sid)
        files = self.dir / sid / "mount"
        for name in ("kubeconfig", "mcp-token"):
            (files / name).unlink(missing_ok=True)

    def open_console(self, container: str) -> ProcessStream:
        """The operator's shell: bash on a terminal inside the box (trustflow_sandbox/shell.py)."""
        return ProcessStream([DOCKER, "exec", "-i", container, "trustflow-sandbox", "shell"], interactive=True)

    def follow_events(self, container: str) -> ProcessStream:
        return ProcessStream([DOCKER, "exec", container, "sh", "-c",
                              "touch /work/events.jsonl && exec tail -n +1 -F /work/events.jsonl"], interactive=False)
