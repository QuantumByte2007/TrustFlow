"""The agent runtime over HTTP (trustflow-agents serve), on 127.0.0.1 with a shared bearer token."""
from __future__ import annotations

import json
import urllib.error
import urllib.request
from pathlib import Path

from trustflow.contracts.agent import AgentRun, AgentStatus


class HttpAgentLauncher:
    def __init__(self, url: str, token_file: str | Path, timeout: float = 10.0):
        self.url, self.token_file, self.timeout = url.rstrip("/"), Path(token_file), timeout

    def _token(self) -> str:
        """Read on each call: the runtime may start after the core, and may rotate its token."""
        try:
            return self.token_file.read_text(encoding="utf-8").strip()
        except OSError as e:
            raise RuntimeError(f"agent runtime token {self.token_file} not found: is trustflow-agents serve running?") from e

    def _call(self, method: str, path: str, body: dict | None = None) -> dict | None:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.url + path, data=data, method=method,
                                     headers={"Authorization": f"Bearer {self._token()}",
                                              "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                return json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            raise RuntimeError(f"agent runtime: HTTP {e.code}: {e.read().decode('utf-8', 'replace')[:200]}") from e
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise RuntimeError(f"agent runtime at {self.url} not reachable: {e}") from e

    def start(self, run: AgentRun) -> AgentStatus:
        return AgentStatus.model_validate(self._call("POST", "/agents/run", run.model_dump(mode="json", by_alias=True)))

    def cancel(self, session_id: str) -> AgentStatus | None:
        r = self._call("POST", f"/agents/{session_id}/cancel")
        return AgentStatus.model_validate(r) if r else None

    def status(self, session_id: str) -> AgentStatus | None:
        r = self._call("GET", f"/agents/{session_id}")
        return AgentStatus.model_validate(r) if r else None
