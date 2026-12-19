"""Sessions: start from an approved campaign, watch in the web terminal, Stop (ADR 0006, sections 6 and 7)."""
from __future__ import annotations

import asyncio
from typing import Annotated

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse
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
        channel = hub.get(s.id)
        if channel is None or channel.ended:          # the shell was left: a new one
            channel = await asyncio.to_thread(hub.open, s, member.id)
    except (NotAllowed, PermissionError) as exc:
        await ws.send_json({"type": "output", "data": f"\x1b[33m{exc}\x1b[0m\r\n"})
        await ws.close()
        return
    queue = channel.subscribe(asyncio.get_running_loop())

    async def keystrokes():
        while True:
            msg = await ws.receive_json()
            if not can_type:
                continue
            if msg.get("type") == "input" and isinstance(msg.get("data"), str):
                await asyncio.to_thread(channel.write, msg["data"][:4096])
            elif msg.get("type") == "resize":                 # the shell bridge reads this in-band sequence
                try:
                    cols, rows = max(20, min(int(msg["cols"]), 500)), max(5, min(int(msg["rows"]), 200))
                except (KeyError, TypeError, ValueError):
                    continue
                await asyncio.to_thread(channel.write, f"\x1b]tf;resize;{cols};{rows}\x07")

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
    source: str = "tool"
    note: str = ""
    evidence: list[str] = []
    recorded_by: str | None = None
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
            if r.edges:                                   # the operator named them
                named = set(r.edges)
                edges = views.edges_by_id(s.snapshot, s.graph, s.analysis, r.edges, paths) + \
                    [m for m in edges if m.edge not in named]
            proven = set(proven_edges(r, paths, s.snapshot, s.graph, s.analysis))
            out.append(SessionResultDto(
                session_id=sess.id, seq=r.seq, technique=r.technique, attack=r.attack, verdict=r.verdict,
                summary=r.summary, output=r.output, at=r.at, source=r.source, note=r.note, evidence=r.evidence,
                recorded_by=r.recorded_by, campaign_id=sess.campaign_id, campaign_title=title,
                mode=sess.mode, operator=sess.operator, started_by=sess.started_by, approved_by=approver,
                session_state=sess.state, edges=[EdgeMatchDto(**e.__dict__, validated=e.edge in proven) for e in edges]))
    return out


# ---- recording findings, and the box's files ---------------------------------------------------------------------

@router.post("/sessions/{session_id}/findings", status_code=201)
async def record_finding(request: Request, session_id: str, me: Me,
                         title: str = Form(...), verdict: str = Form(...), attack: str = Form(""),
                         edges: str = Form(""), note: str = Form(""), evidence_text: str = Form("", alias="evidenceText"),
                         files: list[UploadFile] = File(default_factory=list)):
    """The Record finding panel: a finding with its evidence (terminal lines, pasted text, files)."""
    svc = services(request)
    uploads = []
    for f in files[:10]:
        data = await f.read(svc.sessions.MAX_EVIDENCE_BYTES + 1)
        uploads.append((f.filename or "evidence", data))
    split = lambda s: [x for x in s.replace(",", " ").split() if x]
    try:
        svc.sessions.record_finding(session_id, me.id, title=title, verdict=verdict, attack=split(attack),
                                    edges=split(edges), note=note, evidence_text=evidence_text, files=uploads)
    except LookupError:
        raise HTTPException(404, f"no session {session_id}")
    except PermissionError as exc:
        raise HTTPException(403, str(exc))
    except ValueError as exc:
        raise HTTPException(422, str(exc))
    return {"ok": True}


@router.get("/sessions/{session_id}/files", response_model=list[str])
def session_files(request: Request, session_id: str, me: Me):
    """The session's shell recordings (asciicast) and evidence files."""
    try:
        return services(request).sessions.files(session_id)
    except LookupError:
        raise HTTPException(404, f"no session {session_id}")


@router.get("/sessions/{session_id}/files/{kind}/{name}")
def session_file(request: Request, session_id: str, kind: str, name: str, me: Me):
    try:
        p = services(request).sessions.file(session_id, f"{kind}/{name}")
    except LookupError:
        p = None
    if p is None:
        raise HTTPException(404, "no such file")
    media = "application/x-asciicast" if p.suffix == ".cast" else "application/octet-stream"
    return FileResponse(p, media_type=media, filename=p.name,
                        headers={"X-Content-Type-Options": "nosniff", "Content-Security-Policy": "sandbox"})


@router.post("/box/reset")
def reset_box(request: Request, me: Me):
    """Wipe the project's persistent attack-box home. Validators only; no session may be running."""
    try:
        services(request).sessions.reset_box(me.id)
    except PermissionError as exc:
        raise HTTPException(409 if "running" in str(exc) else 403, str(exc))
    return {"ok": True}
