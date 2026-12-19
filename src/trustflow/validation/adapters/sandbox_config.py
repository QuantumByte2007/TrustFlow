"""Where sandboxes run and how they reach each connection's cluster (sandbox.yaml, next to connections.yaml)."""
from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field

from trustflow.contracts.agent import AgentBudget


class _M(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="forbid")


class Target(_M):
    network: str = Field(description="docker network the sandbox joins: the only one it can reach")
    api_server: str = Field(alias="apiServer", description="the cluster's API as the sandbox sees it")
    ca_file: str | None = Field(default=None, alias="caFile")
    ca_from_kind: str | None = Field(default=None, alias="caFromKind", description="kind cluster to read the CA from")
    ca_from_context: str | None = Field(default=None, alias="caFromContext",
                                        description="kubectl context to read the CA from (any cluster flavour)")
    kubeconfig: str | None = Field(default=None, description="kubeconfig holding that context; default: kubectl's")


class Limits(_M):
    memory: str = "1g"
    cpus: str = "1"
    pids: int = 256


class Box(_M):
    """The attack box: where the operator's home lives and what the box can reach."""

    home: str | None = Field(default="auto", description="docker volume for the operator's home, kept between "
                             "sessions: auto = trustflow-home-<project>; null = a fresh home every session")
    network: str = Field(default="api-only", pattern="^(api-only|full)$",
                         description="api-only: a private network; a gateway forwards only the cluster's API. "
                                     "full: the target network as it is (the internet, and every container on it)")


class Agents(_M):
    url: str = Field(description="the agent runtime (trustflow-agents serve), e.g. http://127.0.0.1:5100")
    token_file: str = Field(alias="tokenFile", description="shared bearer token; the runtime creates it")
    budget: AgentBudget = AgentBudget()


class SandboxConfig(_M):
    image: str
    targets: dict[str, Target] = Field(description="by connection id")
    limits: Limits = Limits()
    box: Box = Box()
    agents: Agents | None = Field(default=None, description="agentic mode; without it agentic sessions cannot run")


def load_sandbox_config(path: str | Path, default_agents: dict | None = None) -> SandboxConfig:
    """sandbox.yaml; a workspace's `agents:` section applies when the file has none."""
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    if default_agents and not data.get("agents"):
        data["agents"] = default_agents
    return SandboxConfig.model_validate(data)
