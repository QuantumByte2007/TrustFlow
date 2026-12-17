# Module: web

- Lives in: `core` · Package: `trustflow.web` · Suggested owner: axis 3

## Job

The only door from the browser: REST endpoints, DTOs, login, and the **terminal gateway** that connects a
browser's xterm.js to a session. It holds no business rule: each router calls one module facade and maps the
result to a DTO.

## Endpoints

| Router | Calls | Main endpoints |
| --- | --- | --- |
| `exposure` | `exposure.api` | `GET /api/overview`, `/api/paths`, `/api/graph`, `/api/fixes`, `/api/sla`, `/api/history` |
| `discovery` | `discovery.api` | `POST /api/reports` (upload), `POST /api/ingest` |
| `governance` | `governance.api` | `GET /api/connections`, `POST /api/scope/check`, `POST /api/campaigns`, `POST /api/campaigns/{id}/approve` |
| `validation` | `validation.api` | `POST /api/sessions`, `POST /api/sessions/{id}/stop`, `GET /api/sessions/{id}` |
| `findings` | `findings.api` | `GET /api/findings`, `POST /api/findings/{id}/publish`, `POST /api/findings/{id}/accept` |
| `terminal` | `validation.api` + PTY | `WS /ws/sessions/{id}/terminal` |

## In the code today

| File | Job |
| --- | --- |
| `app.py` | Assembles the app: mounts the routers and the static UI. Nothing else |
| `routers/` | `exposure`, `governance`, `validation`, `findings`: one file per module, each endpoint calls that module's facade |
| `dto.py` | Response models: the JSON contract with `app.js`. snake_case in Python, camelCase on the wire |
| `mappers.py` | Domain objects to DTOs; also used by `trustflow analyze --json` |
| `workspace.py` | The loaded project (`ProjectState`, immutable). Reloaded when `graph.yaml`, `connections.yaml`, the project's other YAML files or `snapshots/` change; a file that fails to load keeps the last good state |
| `security.py` | Signed login cookie, `current_member` (401 / 403 without the CSRF header), WebSocket check (cookie + `Origin`) |
| `routers/auth.py`, `campaigns.py`, `sessions.py` | Login, campaigns and approvals, sessions and the terminal WebSocket. Off (404) unless `serve` gets `--team --users --state --key --sandbox` |
| `terminal.py` | `TerminalHub`: one channel per session, replay buffer, `EventRenderer` for agentic sessions |
| `static/sessions.js` | Sessions page: login, campaigns, approvals, sessions, xterm.js terminal |

The golden tests (`tests/golden/api`) pin the JSON of every endpoint. The `discovery` router is still to come.

## The terminal gateway

| Mode | Browser → server | Server → browser |
| --- | --- | --- |
| Manual | Lines typed by the operator (the browser edits the line), to the console's stdin | The console's output |
| Agentic | Nothing (input disabled; Stop is a REST call) | The session's events, rendered as terminal lines |

A viewer who joins late gets the whole session from the start: the gateway keeps a replay buffer per session.

## Class diagram

```mermaid
classDiagram
    direction LR
    class TerminalGateway {
        +connect(websocket, sessionId, user)
    }
    class PtyBridge {
        <<port>>
        +attach(containerId) pty
    }
    class EventFeed {
        +follow(sessionId, fromId) stream
    }
    class EventRenderer {
        +to_terminal_lines(event) str
    }
    class CurrentUser {
        +id
        +roles
    }
    class Routers
    class Dtos
    class Mappers

    TerminalGateway --> PtyBridge
    TerminalGateway --> EventFeed
    TerminalGateway --> EventRenderer
    TerminalGateway ..> CurrentUser
    Routers --> Mappers
    Mappers ..> Dtos
    Routers ..> CurrentUser
```

## Login

Approvals and manual sessions need to know **who** is acting. Built: local accounts (`trustflow user-set`,
scrypt hashes in `users.yaml`) and roles from `team.yaml`, behind the `AccountStore` port. Next: an OIDC adapter
(the identity provider the team already uses). The WebSocket checks the user on connect: only a technician may
type in a manual session, and anyone with access to the campaign may watch.

## From today's code

`api/app.py` (routes split into routers, inline dicts replaced by DTOs), `api/static/` (plus xterm.js, vendored).
