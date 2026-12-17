"""Load the session policy and refuse it unless core's key signed exactly these bytes."""
from __future__ import annotations

import base64
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from trustflow.contracts.session import SessionPolicy, SignedPolicy, canonical_bytes, key_id


class PolicyError(Exception):
    pass


def verify(signed: SignedPolicy, public_pem: bytes) -> SessionPolicy:
    if signed.key_id != key_id(public_pem):
        raise PolicyError(f"policy signed with {signed.key_id}, this sandbox trusts {key_id(public_pem)}")
    key = serialization.load_pem_public_key(public_pem)
    if not isinstance(key, Ed25519PublicKey):
        raise PolicyError("the trusted key is not an Ed25519 public key")
    try:
        key.verify(base64.b64decode(signed.signature), canonical_bytes(signed.policy))
    except (InvalidSignature, ValueError) as exc:
        raise PolicyError("policy signature does not verify: refusing to start") from exc
    return signed.policy


def load(policy_file: Path, public_key_file: Path) -> SessionPolicy:
    signed = SignedPolicy.model_validate_json(policy_file.read_text(encoding="utf-8"))
    return verify(signed, public_key_file.read_bytes())
