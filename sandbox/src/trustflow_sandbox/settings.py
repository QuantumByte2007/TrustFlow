"""Where the sandbox finds its inputs. Everything comes from the environment the provisioner sets."""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

from trustflow.contracts.attack import ATTACK_MAP

PACKAGE = Path(__file__).parent


@dataclass(frozen=True)
class Settings:
    policy_file: Path              # the signed session policy (read-only mount)
    public_key_file: Path          # core's public key (read-only mount)
    work_dir: Path                 # the only writable place; dies with the container
    image: str                     # image reference and digest, recorded in every event
    attack_map: Path = ATTACK_MAP
    kubescape_artifacts: Path | None = None   # offline Kubescape frameworks, baked into the image

    @classmethod
    def from_env(cls) -> "Settings":
        env = os.environ.get
        artifacts = env("TRUSTFLOW_KUBESCAPE_ARTIFACTS")
        return cls(policy_file=Path(env("TRUSTFLOW_POLICY", "/etc/trustflow/policy.json")),
                   public_key_file=Path(env("TRUSTFLOW_POLICY_KEY", "/etc/trustflow/policy.pub")),
                   work_dir=Path(env("TRUSTFLOW_WORK", "/work")),
                   image=env("TRUSTFLOW_IMAGE", "unknown"),
                   kubescape_artifacts=Path(artifacts) if artifacts else None)
