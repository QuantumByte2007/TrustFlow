# Architecture

## 1. Five principles

1. **One enforcement point.** Every action on a cluster goes through the MCP tool server in the sandbox container.
   Agents and humans use the same tools, so scope checks, logging, evidence and the kill switch are written once.
2. **Attacks run in a disposable container.** One sandbox container per session, created from an approved
   campaign, destroyed at the end. Nothing offensive runs in the core.
3. **Evidence comes from tools, not from the LLM.** The agent chooses what to run. The verdict (`holds`, `blocked`,
   `error`) comes from a coded pass condition in the tool layer. An agent cannot write or edit evidence.
4. **Modules talk through contracts.** A module exposes one facade and publishes events. Nothing imports another
   module's internals. Shared data uses the versioned schemas of ADR 0001.
5. **Split deployments by trust, not by habit.** Separate processes only where the trust level or the runtime is
   different (attacker tools, LLM agents). Everything else stays in one core, as separate modules.

## 2. Context

```mermaid
flowchart LR
    users((Analyst, Technician,<br/>Approver, Owner, Admin))
    ci((CI pipeline))
    tf[TrustFlow]
    sbx[(Sandbox cluster<br/>EKS or kind)]
    llm[Ollama<br/>local LLM]
    notif[Notification channel<br/>email, Slack, later]

    users -- "browser: dashboard and terminal" --> tf
    ci -- "trustflow diff" --> tf
    tf -- "scans and attack techniques<br/>within the approved scope" --> sbx
    tf -- "agent reasoning" --> llm
    tf -- "findings" --> notif
```

## 3. Deployable services

```mermaid
flowchart TB
    browser["Browser<br/>dashboard + xterm.js terminal"]

    subgraph host[TrustFlow host - docker compose]
        core["core<br/>FastAPI: modules + REST + WebSocket"]
        agents["agent-runtime<br/>red-team agents, MCP client"]
        bus[("redis<br/>session event streams")]
        store[("storage<br/>files today, Postgres later")]
        ollama["ollama<br/>LLM"]
        subgraph session["one per session, created on demand"]
            sandbox["sandbox container<br/>console + MCP server + tools"]
        end
    end

    target[("Sandbox cluster")]

    browser -- "REST, WebSocket" --> core
    core -- "start, stop session" --> agents
    core -- "create, kill container" --> sandbox
    core -- "attach terminal (PTY)" --> sandbox
    agents -- "MCP" --> sandbox
    agents -- "chat with tools" --> ollama
    sandbox -- "tool events" --> bus
    agents -- "agent events" --> bus
    bus -- "events" --> core
    core --> store
    sandbox -- "kubectl, Stratus, Kubescape, KubeHound" --> target
```

| Service | Runs | Trust | Why it is separate |
| --- | --- | --- | --- |
| `core` | Always | Trusted | Holds the graph, approvals and evidence; never runs attack code |
| `agent-runtime` | Always | Semi-trusted: LLM output | Long-running loops, LLM latency; a misbehaving agent cannot reach anything but the MCP server |
| `sandbox` | One per session | Untrusted: runs attacks | Disposable; holds the only credentials to the sandbox cluster, for the session's lifetime |
| `ollama` | Always | Third party | Off-the-shelf image, swappable |
| `redis` | Always | Trusted | Event streams per session: the live terminal and the audit trail read from it |

**Why not one microservice per module?** Four people, one host, and modules that change together during the first
weeks. Nine deployables would mean nine images, nine health checks and network calls for what are today function
calls. Instead each module in `core` has a facade and events (section 5): when a module needs its own process (for
example `discovery` scanning on a schedule), its facade becomes an HTTP API and nothing else changes.

## 4. Modules

Eight modules. Six live in `core`; `sandbox` and `agents` are their own services.

| Module | Job | Lives in | Page |
| --- | --- | --- | --- |
| `exposure` | Snapshots, attack paths, score, fixes, diff, merge, edge status rules | core | [exposure](modules/exposure.md) |
| `discovery` | Turn tool reports (Kubescape, KubeHound) into snapshots | core | [discovery](modules/discovery.md) |
| `governance` | Connections, scopes, team, roles, campaign approvals, session policies | core | [governance](modules/governance.md) |
| `validation` | Sessions: create the sandbox, start the agent, stream events, stop, collect evidence | core | [validation](modules/validation.md) |
| `findings` | Findings, notifications, risk acceptance | core | [findings](modules/findings.md) |
| `web` | REST API, DTOs, WebSocket terminal gateway, static UI | core | [web](modules/web.md) |
| `sandbox` | Console, MCP tool server, tool wrappers, scope guard | sandbox image | [sandbox](modules/sandbox.md) |
| `agents` | Red-team agents, LLM provider, MCP client | agent-runtime | [agents](modules/agents.md) |

Plus one shared package, **`contracts`**: the versioned schemas (snapshot, evidence, connection, campaign, session
policy, events). It has no logic and depends on nothing but Pydantic.

```mermaid
flowchart LR
    web --> exposure & discovery & governance & validation & findings
    discovery -- "SnapshotIngested" --> exposure
    validation -- "asks: policy for a campaign" --> governance
    validation -- "EvidenceRecorded" --> exposure
    exposure -- "EdgeStatusChanged" --> findings
    validation -- "SessionClosed" --> findings
    validation -. "HTTP" .-> agents
    validation -. "Docker API, PTY" .-> sandbox
    agents -. "MCP" .-> sandbox
```

Solid arrows are facade calls or events inside `core`; dotted arrows cross a process boundary.

## 5. Coupling rules

### Inside every module, the same shape

```
<module>/
├── api.py        # the facade: the only thing other modules may import
├── events.py     # events this module publishes (data classes from contracts)
├── domain/       # entities, value objects, rules; no I/O
├── ports.py      # Protocol interfaces this module needs (repositories, clients)
└── adapters/     # implementations of the ports (YAML, Redis, Docker, Ollama...)
```

### Who may import what

| From | May import | Never |
| --- | --- | --- |
| any module | its own package, `contracts`, another module's `api.py` and `events.py` | another module's `domain/`, `ports.py` or `adapters/` |
| `domain/` | its own module's `domain/`, `contracts` | `adapters/`, FastAPI, Docker, Redis, file I/O |
| `contracts` | Pydantic | everything else |
| `sandbox`, `agents` | `contracts` | any `core` module (they talk over MCP, HTTP and events only) |

Enforced in CI with `import-linter`:

```ini
[importlinter:contract:modules-are-independent]
name = Modules use each other only through api.py and events.py
type = independence
modules =
    trustflow.exposure.domain
    trustflow.discovery.domain
    trustflow.governance.domain
    trustflow.validation.domain
    trustflow.findings.domain

[importlinter:contract:domain-has-no-io]
name = Domain code does no I/O
type = forbidden
source_modules =
    trustflow.exposure.domain
    trustflow.governance.domain
    trustflow.validation.domain
forbidden_modules =
    fastapi
    docker
    redis
    yaml
```

### Events instead of calls, where the caller does not need an answer

Inside `core` an in-process event bus delivers events to subscribers. Events from the sandbox and the agents arrive
through Redis streams (one stream per session) and are re-published on the same bus.

| Event | Published by | Consumed by |
| --- | --- | --- |
| `SnapshotIngested` | discovery | exposure |
| `SnapshotAnalysed` | exposure | web (refresh dashboard) |
| `CampaignApproved` | governance | validation, web |
| `SessionStateChanged` | validation | web |
| `ToolCallStarted`, `ToolOutput`, `ToolCallFinished` | sandbox (MCP server, console) | validation, web terminal |
| `AgentThought` | agents | web terminal (shown dimmed, never as evidence) |
| `EvidenceRecorded` | sandbox, via validation | exposure, findings |
| `EdgeStatusChanged` | exposure | findings, web |
| `SessionClosed` | validation | findings |
| `FindingPublished` | findings | web, notifier |

## 6. How the parts talk

| From → to | Protocol | Carries |
| --- | --- | --- |
| Browser → core | HTTPS REST | Dashboard data, campaigns, approvals, session start and stop |
| Browser ↔ core | WebSocket | Terminal: input (manual mode), output and events (both modes) |
| core → sandbox | Docker API (later Kubernetes Jobs) | Create, attach to the console's PTY, kill, remove |
| core → agent-runtime | HTTP | Start an agent on a session, cancel it |
| agent-runtime → sandbox | MCP (streamable HTTP, session token) | Tool calls |
| console → MCP server | MCP (local, in the container) | The same tool calls as the agent |
| sandbox, agent-runtime → redis | Redis streams | Tool and agent events |
| redis → core | Redis streams | Same events, for the terminal and the audit log |
| agent-runtime → ollama | HTTP (`/api/chat` with tools) | Prompts and tool-call decisions |

## 7. Deployment

`docker compose` on one host for now:

| Network | Members | Rule |
| --- | --- | --- |
| `front` | core | Port 8443 to browsers |
| `back` | core, agent-runtime, redis, ollama | No outside access |
| `session-<id>` | one sandbox container, agent-runtime | Created per session. Egress only to the sandbox cluster's API and the CIDRs in the campaign scope |

`core` talks to the Docker API through a restricted socket proxy that allows only create, start, attach, kill and
remove on containers labelled `trustflow.session`. The sandbox container never sees the Docker socket.

## 8. Technology

| Need | Choice | Note |
| --- | --- | --- |
| API | FastAPI | Already used |
| Web terminal | xterm.js + WebSocket | Vendored like the other UI libraries |
| Container control | Docker SDK for Python | Kubernetes Jobs later, behind the same `SandboxProvisioner` port |
| Tool server | MCP Python SDK | Streamable HTTP for the agent, stdio for the console |
| LLM | Ollama | Needs a model with tool calling; behind an `LLMProvider` port, so another provider can replace it |
| Event streams | Redis streams | One stream per session; replayable, so a late viewer sees the whole log |
| Storage | Files now, Postgres later | Behind repository ports (ADR 0002) |
| Import rules | import-linter | Runs in CI |
