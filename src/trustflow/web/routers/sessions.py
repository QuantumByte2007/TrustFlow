"""Sessions: start from an approved campaign, watch in the web terminal, Stop (ADR 0006, sections 6 and 7)."""
from __future__ import annotations

import asyncio
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, WebSocket, WebSocketDisconnect
from pydantic import BaseModel, ConfigDict
from pydantic.alias_generators import to_camel

from trustflow.contracts.validation import Member
from trustflow.exposure.api import views
from trustflow.governance.api import NotFound, PolicyRefused
from trustflow.validation.api import NotAllowed
from trustflow.web.dto import Timestamp
from trustflow.web.projects import project_of
from trustflow.web.routers.deps import state
from trustflow.web.security import current_member, services, websocket_member
from trustflow.web.session_evidence import proven_edges
from trustflow.web.workspace import ProjectState

router = APIRouter(tags=["sessions"])
terminal_router = APIRouter(tags=["sessions"])   # mounted under /ws
Me = Annotated[Member, Depends(current_member)]
State = Annotated[ProjectState, Depends(state)]


class StartSession(BaseModel):
    model_config = ConfigDict(alias_generator=to_camel, populate_by_name=True, extra="forbid")
    campaign_id: str


def _out(s) -> dict:
    return s.model_dump(mode="json", by_alias=True)


@router.get("/sessions")
def sessions(request: Request, me: Me):
    svc = services(request).sessions
    return [_out(svc.with_agent(s)) for s in svc.sessions()]


@router.get("/sessions/{session_id}")
def session(session_id: str, request: Request, me: Me):
    svc = services(request).sessions
    try:
        return _out(svc.with_agent(svc.session(session_id)))
    except LookupError as exc:
        raise HTTPException(404, str(exc))


@router.post("/sessions")
def start(body: StartSession, request: Request, me: Me):
    try:
        return _out(services(request).sessions.start(body.campaign_id, me.id))
    except NotFound as exc:
        raise HTTPException(404, str(exc))
    except PolicyRefused as exc:
        raise HTTPException(422, {"refused": exc.reasons})
    except NotAllowed as exc:
        raise HTTPException(403, str(exc))


@router.post("/sessions/{session_id}/stop")
def stop(session_id: str, request: Request, me: Me):
    svc = services(request)
    try:
        s = svc.sessions.stop(session_id, me.id, note="Stop pressed")
    except LookupError as exc:
        raise HTTPException(404, str(exc))
    except NotAllowed as exc:
        raise HTTPException(403, str(exc))
    project_of(request).terminals.close(session_id)
    return _out(s)


@terminal_router.websocket("/sessions/{session_id}/terminal")
async def terminal(ws: WebSocket, session_id: str):
    member = websocket_member(ws)
    if member is None:
        await ws.close(code=4401)
        return
    try:
        project = project_of(ws)
    except HTTPException:
        await ws.close(code=4404)
        return
    if project.validation is None:
        await ws.close(code=4404)
        return
    sessions = project.validation.sessions
    try:
        s = sessions.session(session_id)
    except LookupError:
        await ws.close(code=4404)
        return
    await ws.accept()
    can_type = s.mode == "manual" and member.id == s.operator
    await ws.send_json({"type": "hello", "session": s.id, "mode": s.mode, "state": s.state, "operator": s.operator,
                        "canType": can_type})
    hub = project.terminals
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


# ---- what sessions found (Findings page, Sessions tab) -----------------------------------------------------------

class _Camel(BaseModel):
    model_config = ConfigDict(alias_generator=to_camel, populate_by_name=True)


class EdgeMatchDto(_Camel):
    edge: str
    source: str
    target: str
    kind: str
    status: str
    attack: list[str]
    on_campaign_path: bool
    validated: bool = False          # this verdict validated the edge (holds, on a campaign path)


class SessionResultDto(_Camel):
    session_id: str
    seq: int
    technique: str
    attack: list[str]
    verdict: str
    summary: str
    output: list[str]
    at: Timestamp
    campaign_id: str
    campaign_title: str
    mode: str
    operator: str
    started_by: str
    approved_by: str | None
    session_state: str
    edges: list[EdgeMatchDto]


@router.get("/findings/sessions", response_model=list[SessionResultDto], response_model_by_alias=True)
def session_findings(request: Request, me: Me, s: State):
    """Every technique verdict of every session, newest first, with the graph edges it is evidence about."""
    svc = services(request)
    out = []
    for sess in svc.sessions.sessions():
        results = svc.sessions.results(sess.id)
        if not results:
            continue
        try:
            campaign = svc.governance.campaign(sess.campaign_id)
            title, paths = campaign.title, campaign.paths
            approver = campaign.approval.approver if campaign.approval else None
        except Exception:
            title, paths, approver = sess.campaign_id, [], None
        for r in reversed(results):
            edges = views.edges_for_attack(s.snapshot, s.graph, s.analysis, r.attack, paths)
            proven = set(proven_edges(r, paths, s.snapshot, s.graph, s.analysis))
            out.append(SessionResultDto(
                session_id=sess.id, seq=r.seq, technique=r.technique, attack=r.attack, verdict=r.verdict,
                summary=r.summary, output=r.output, at=r.at, campaign_id=sess.campaign_id, campaign_title=title,
                mode=sess.mode, operator=sess.operator, started_by=sess.started_by, approved_by=approver,
                session_state=sess.state, edges=[EdgeMatchDto(**e.__dict__, validated=e.edge in proven) for e in edges]))
    return out
