# ADR 0005: A modular core with facades and events, plus separate services where trust differs

- Status: proposed
- Date: 2026-12-17
- Details: [docs/design/02-architecture.md](../design/02-architecture.md)

## Context

ADR 0001 decoupled components through versioned schemas. Inside the Python package there is no boundary: file
I/O, business rules and HTTP code share modules, validation imports the CLI, results are dicts, and two rules for
the same thing disagree ([audit](../design/90-current-code-audit.md)). Validation now needs attack tools and LLM
agents, which must not run with the core's trust (ADR 0006). Four people work in parallel.

## Decision

1. Split the core into modules: `exposure`, `discovery`, `governance`, `validation`, `findings`, `web`, plus a
   shared `contracts` package with the versioned schemas and events.
2. Each module has the same shape: `api.py` (facade, the only public entry), `events.py`, `domain/` (no I/O),
   `ports.py` (Protocol interfaces), `adapters/`.
3. Modules use each other only through `api.py` and events. An in-process event bus inside `core`; redis streams
   between processes.
4. Separate deployables only where trust or runtime differs: `core`, `agent-runtime`, one `sandbox` container per
   session, `ollama`, `redis`. `sandbox` and `agents` depend on `contracts` only.
5. The rules are checked in CI with import-linter.

## Consequences

- A module can become its own service later by turning its facade into an HTTP API; callers do not change.
- Each module's class diagram stays small; a module that needs more than about ten classes is split.
- More packages and an event bus to learn. The move is incremental (audit, section 4).

## Alternatives considered

- **One microservice per module now.** Nine images and network calls for what are function calls today, for a
  team of four. Rejected for now; the facades keep the option open.
- **A single layered package (entity, repository, service, web) without modules.** Better than today, but every
  feature still crosses the whole code base, and the class diagram stays one big picture. Superseded by this ADR.
