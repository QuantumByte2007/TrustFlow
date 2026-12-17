"""Ed25519 keys and signatures held by core: session policies and campaign approvals. Sandboxes get the public key."""
from __future__ import annotations

import base64
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from trustflow.contracts.session import SessionPolicy, SignedPolicy, canonical_bytes, key_id


def generate_keypair(private_path: str | Path, public_path: str | Path) -> str:
    """Write a new key pair (PEM). Returns the key id. The private file is created owner-only where supported."""
    key = Ed25519PrivateKey.generate()
    private_path, public_path = Path(private_path), Path(public_path)
    private_path.parent.mkdir(parents=True, exist_ok=True)
    private_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                               serialization.NoEncryption()))
    private_path.chmod(0o600)
    pub = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    public_path.write_bytes(pub)
    return key_id(pub)


class Ed25519FileSigner:
    """The Signer port over a PEM private key file."""

    def __init__(self, private_path: str | Path):
        key = serialization.load_pem_private_key(Path(private_path).read_bytes(), password=None)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError(f"{private_path} is not an Ed25519 private key")
        self._key = key
        self.public_pem = key.public_key().public_bytes(serialization.Encoding.PEM,
                                                        serialization.PublicFormat.SubjectPublicKeyInfo)
        self.key_id = key_id(self.public_pem)

    def sign(self, data: bytes) -> str:
        return base64.b64encode(self._key.sign(data)).decode("ascii")

    def verify(self, data: bytes, signature: str) -> bool:
        try:
            self._key.public_key().verify(base64.b64decode(signature), data)
            return True
        except (InvalidSignature, ValueError):
            return False


def sign_policy(policy: SessionPolicy, private_path: str | Path) -> SignedPolicy:
    signer = Ed25519FileSigner(private_path)
    return SignedPolicy(policy=policy, key_id=signer.key_id, signature=signer.sign(canonical_bytes(policy)))
