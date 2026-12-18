"""Sessions: start from an approved campaign, watch in the web terminal, Stop (ADR 0006, sections 6 and 7)."""
from __future__ import annotations

import asyncio
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, WebSocket, WebSocketDisconnect
from pydantic import BaseModel, ConfigDict
from pydantic.alias_generators import to_camel

from trustflow.contracts.validation import Member
from trustflow.governance.api import NotFound, PolicyRefused
from trustflow.validation.api import NotAllowed
from trustflow.web.security import current_member, services, websocket_member

router = APIRouter(tags=["sessions"])
Me = Annotated[Member, Depends(current_member)]


class StartSession(BaseModel):
    model_config = ConfigDict(alias_generator=to_camel, populate_by_name=True, extra="forbid")
    campaign_id: str


def _out(s) -> dict:
    return s.model_dump(mode="json", by_alias=True)


@router.get("/api/sessions")
def sessions(request: Request, me: Me):
    svc = services(request).sessions
    return [_out(svc.with_agent(s)) for s in svc.sessions()]


@router.get("/api/sessions/{session_id}")
def session(session_id: str, request: Request, me: Me):
    svc = services(request).sessions
    try:
        return _out(svc.with_agent(svc.session(session_id)))
    except LookupError as exc:
        raise HTTPException(404, str(exc))


@router.post("/api/sessions")
def start(body: StartSession, request: Request, me: Me):
    try:
        return _out(services(request).sessions.start(body.campaign_id, me.id))
    except NotFound as exc:
        raise HTTPException(404, str(exc))
    except PolicyRefused as exc:
        raise HTTPException(422, {"refused": exc.reasons})
    except NotAllowed as exc:
        raise HTTPException(403, str(exc))


@router.post("/api/sessions/{session_id}/stop")
def stop(session_id: str, request: Request, me: Me):
    svc = services(request)
    try:
        s = svc.sessions.stop(session_id, me.id, note="Stop pressed")
    except LookupError as exc:
        raise HTTPException(404, str(exc))
    except NotAllowed as exc:
        raise HTTPException(403, str(exc))
    request.app.state.terminals.close(session_id)
    return _out(s)


@router.websocket("/ws/sessions/{session_id}/terminal")
async def terminal(ws: WebSocket, session_id: str):
    member = websocket_member(ws)
    if member is None:
        await ws.close(code=4401)
        return
    sessions = ws.app.state.validation.sessions
    try:
        s = sessions.session(session_id)
    except LookupError:
        await ws.close(code=4404)
        return
    await ws.accept()
    can_type = s.mode == "manual" and member.id == s.operator
    await ws.send_json({"type": "hello", "session": s.id, "mode": s.mode, "state": s.state, "operator": s.operator,
                        "canType": can_type})
    hub = ws.app.state.terminals
    try:
        channel = hub.get(s.id) or await asyncio.to_thread(hub.open, s, member.id)
    except (NotAllowed, PermissionError) as exc:
        await ws.send_json({"type": "output", "data": f"\x1b[33m{exc}\x1b[0m\r\n"})
        await ws.close()
        return
    queue = channel.subscribe(asyncio.get_running_loop())

    async def keystrokes():
        while True:
            msg = await ws.receive_json()
            if msg.get("type") == "input" and can_type and isinstance(msg.get("data"), str):
                await asyncio.to_thread(channel.write, msg["data"][:4096])

    reader = asyncio.create_task(keystrokes())
    try:
        while True:
            item = await queue.get()
            if item is None:
                await ws.send_json({"type": "end"})
                break
            await ws.send_json({"type": "output", "data": item})
    except (WebSocketDisconnect, RuntimeError):
        pass
    finally:
        reader.cancel()
        channel.unsubscribe(queue)
