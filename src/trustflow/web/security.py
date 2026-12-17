"""Who is calling: a signed session cookie, issued at login. And two cheap cross-site defences.

- The cookie is HttpOnly and SameSite=Strict, and carries member id + expiry, HMAC-signed with core's secret.
- Every state-changing request must carry `X-TrustFlow: 1`: a cross-site form cannot set it, and a cross-site
  script cannot either without a CORS preflight this API never grants.
- WebSockets must come from this page's own origin.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time

from fastapi import HTTPException, Request, WebSocket

from trustflow.contracts.validation import Member

COOKIE = "tf_session"
TTL_SECONDS = 8 * 3600


class CookieSigner:
    def __init__(self, secret: bytes, ttl: int = TTL_SECONDS):
        self.secret, self.ttl = secret, ttl

    def _mac(self, body: bytes) -> str:
        return base64.urlsafe_b64encode(hmac.new(self.secret, body, hashlib.sha256).digest()).decode().rstrip("=")

    def issue(self, member_id: str) -> str:
        body = base64.urlsafe_b64encode(json.dumps({"m": member_id, "exp": int(time.time()) + self.ttl}).encode())
        return body.decode().rstrip("=") + "." + self._mac(body.rstrip(b"="))

    def read(self, value: str | None) -> str | None:
        if not value or "." not in value:
            return None
        body, mac = value.rsplit(".", 1)
        if not hmac.compare_digest(mac, self._mac(body.encode())):
            return None
        try:
            data = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
        except ValueError:
            return None
        return data["m"] if data.get("exp", 0) > time.time() else None


def services(request: Request):
    svc = getattr(request.app.state, "validation", None)
    if svc is None:
        raise HTTPException(404, "validation sessions are not enabled on this server (trustflow serve --sandbox ...)")
    return svc


def _member(app, cookie: str | None) -> Member | None:
    svc = getattr(app.state, "validation", None)
    if svc is None:
        return None
    member_id = app.state.cookies.read(cookie)
    return svc.team.get(member_id) if member_id else None


def current_member(request: Request) -> Member:
    services(request)
    m = _member(request.app, request.cookies.get(COOKIE))
    if m is None:
        raise HTTPException(401, "log in first")
    if request.method not in ("GET", "HEAD") and request.headers.get("x-trustflow") != "1":
        raise HTTPException(403, "missing X-TrustFlow header")
    return m


def websocket_member(ws: WebSocket) -> Member | None:
    origin, host = ws.headers.get("origin"), ws.headers.get("host")
    if origin is None or origin.split("://", 1)[-1] != host:
        return None
    return _member(ws.app, ws.cookies.get(COOKIE))
