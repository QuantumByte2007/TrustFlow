"""Local accounts: member id -> scrypt password hash, in a YAML file kept outside the repository.

The AccountStore port's first adapter. An OIDC adapter replaces it without changing the web layer: both answer
"is this the member they claim to be".
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
from pathlib import Path

import yaml

N, R, P = 2 ** 14, 8, 1


def hash_password(password: str) -> str:
    salt = os.urandom(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, n=N, r=R, p=P, dklen=32)
    return f"scrypt${N}${R}${P}${base64.b64encode(salt).decode()}${base64.b64encode(digest).decode()}"


def check_password(password: str, stored: str) -> bool:
    try:
        algo, n, r, p, salt, digest = stored.split("$")
        if algo != "scrypt":
            return False
        got = hashlib.scrypt(password.encode(), salt=base64.b64decode(salt), n=int(n), r=int(r), p=int(p),
                             dklen=len(base64.b64decode(digest)))
        return hmac.compare_digest(got, base64.b64decode(digest))
    except (ValueError, TypeError):
        return False


_DUMMY = hash_password(os.urandom(8).hex())


class LocalAccounts:
    def __init__(self, path: str | Path):
        self.path = Path(path)

    def _load(self) -> dict[str, str]:
        if not self.path.exists():
            return {}
        return {str(k): str(v) for k, v in (yaml.safe_load(self.path.read_text(encoding="utf-8")) or {}).items()}

    def verify(self, member_id: str, password: str) -> bool:
        stored = self._load().get(member_id)
        ok = check_password(password, stored or _DUMMY)   # same work for unknown ids: no user enumeration by timing
        return ok and stored is not None

    def set_password(self, member_id: str, password: str) -> None:
        if len(password) < 12:
            raise ValueError("use at least 12 characters")
        data = self._load()
        data[member_id] = hash_password(password)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(yaml.safe_dump(data, sort_keys=True), encoding="utf-8")
        self.path.chmod(0o600)
