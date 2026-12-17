"""Where sandboxes run and how they reach each connection's cluster (sandbox.yaml, next to connections.yaml)."""
from __future__ import annotations

from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, Field


class _M(BaseModel):
    model_config = ConfigDict(populate_by_name=True, extra="forbid")


class Target(_M):
    network: str = Field(description="docker network the sandbox joins: the only one it can reach")
    api_server: str = Field(alias="apiServer", description="the cluster's API as the sandbox sees it")
    ca_file: str | None = Field(default=None, alias="caFile")
    ca_from_kind: str | None = Field(default=None, alias="caFromKind", description="kind cluster to read the CA from")


class Limits(_M):
    memory: str = "1g"
    cpus: str = "1"
    pids: int = 256


class SandboxConfig(_M):
    image: str
    targets: dict[str, Target] = Field(description="by connection id")
    limits: Limits = Limits()


def load_sandbox_config(path: str | Path) -> SandboxConfig:
    return SandboxConfig.model_validate(yaml.safe_load(Path(path).read_text(encoding="utf-8")))
