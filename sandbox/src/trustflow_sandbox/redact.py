"""Replace secret-looking values with fingerprints before any output leaves the tool pipeline.

A fingerprint keeps what an analyst needs to correlate (kind, length, SHA-256 prefix) and nothing that could be
replayed. Over-redacting is the safe failure: a redacted image digest costs a lookup, a leaked token costs a breach.
Each pattern captures the secret in the group `v`; whatever surrounds it (a key name, "Bearer ") is kept.
"""
from __future__ import annotations

import hashlib
import re

_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("pem", re.compile(r"(?P<v>-----BEGIN [A-Z ]+-----.*?-----END [A-Z ]+-----)", re.S)),
    ("jwt", re.compile(r"(?P<v>\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})")),
    ("aws-key", re.compile(r"(?P<v>\b(?:AKIA|ASIA)[A-Z0-9]{16}\b)")),
    ("bearer", re.compile(r"(?i)\bbearer\s+(?P<v>[A-Za-z0-9._~+/=-]{16,})")),
    ("credential", re.compile(
        r"(?i)\b(?:password|passwd|secret|token|api[_-]?key|client[_-]?secret)[\"']?\s*[:=]\s*[\"']?"
        r"(?P<v>[^\s\"',}\[]{6,})")),
    # long base64 runs: Kubernetes secret data. Plain hex (digests, ids) is left alone.
    ("base64", re.compile(r"(?<![A-Za-z0-9+/=:])(?P<v>(?=[A-Za-z0-9+/]*[g-zG-Z+/])[A-Za-z0-9+/]{40,}={0,2})")),
]


def fingerprint(kind: str, value: str) -> str:
    return f"[redacted:{kind} len={len(value)} sha256={hashlib.sha256(value.encode()).hexdigest()[:12]}]"


def redact(text: str) -> str:
    for kind, pattern in _PATTERNS:
        def swap(m: re.Match, kind=kind) -> str:
            whole, start = m.group(0), m.start("v") - m.start(0)
            return whole[:start] + fingerprint(kind, m.group("v")) + whole[start + len(m.group("v")):]
        text = pattern.sub(swap, text)
    return text
