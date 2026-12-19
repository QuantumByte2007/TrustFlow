# Module: validation

- Lives in: `core` · Package: `trustflow.validation` · Suggested owner: axis 4

## Job

Run sessions: create the sandbox container for an approved campaign, start the agent (agentic mode) or open the
console (manual mode), relay the session's events, stop on demand, and turn tool results into evidence. It does
**not** run any tool itself.

## Public interface (`api.py`)

| Call | Returns |
| --- | --- |
| `start_session(campaign_id, mode, started_by)` | The session, in `Provisioning` |
| `stop_session(session_id, by)` | The session, in `Stopping` |
| `session(session_id)` / `sessions()` | State, mode, timings, evidence count |
| `events(session_id, from)` | The session's event stream, replayable |

Events: consumes `ToolCallStarted`, `ToolOutput`, `ToolCallFinished`, `AgentThought` (from redis); publishes
`SessionStateChanged`, `EvidenceRecorded`, `SessionClosed`.

## Class diagram

```mermaid
classDiagram
    direction LR
    class ValidationFacade {
        +start_session(campaignId, mode, by) Session
        +stop_session(sessionId, by) Session
        +events(sessionId, fromId) stream
    }
    class Session {
        +id
        +campaignId
        +mode
        +state
        +containerId
        +transition(event)
    }
    class SessionMode {
        <<enumeration>>
        agentic
        manual
    }
    class EvidenceCollector {
        +on_tool_finished(event) Evidence
    }
    class SandboxProvisioner {
        <<port>>
        +create(policy, credentials) containerId
        +exec(containerId, command)
        +kill(containerId)
    }
    class AgentRuntimeClient {
        <<port>>
        +start(session, mcpUrl, token)
        +cancel(sessionId)
    }
    class EventStream {
        <<port>>
        +read(sessionId, fromId) stream
    }
    class SessionRepository {
        <<port>>
    }

    ValidationFacade --> Session
    ValidationFacade --> SandboxProvisioner
    ValidationFacade --> AgentRuntimeClient
    ValidationFacade --> EventStream
    ValidationFacade --> EvidenceCollector
    ValidationFacade --> SessionRepository
    Session ..> SessionMode
```

The session states and the stop sequence are in [03-validation-sandbox.md](../03-validation-sandbox.md), sections 6
and 7.3. It calls `governance.session_policy` to start. Its verdicts reach the graph through the web layer's
`SessionEvidence`, which turns each `holds` on a campaign path into an `exposure.EdgeProof`; the rules are in
[03-validation-sandbox.md](../03-validation-sandbox.md), "What a session proves".

## Ports and adapters

| Port | Adapter today | Later |
| --- | --- | --- |
| `SandboxProvisioner` | `DockerProvisioner` (Docker CLI) | Through a restricted socket proxy; `KubernetesJobProvisioner` |
| `AgentRuntimeClient` | `HttpAgentRuntimeClient` | |
| `Stream` | `ProcessStream` (`docker exec tail -F` on the session's events, `docker exec -i` for the console) | Redis stream |
| `PolicySource` | `governance.Governance.session_policy` (signed from the approved campaign) | |
| `CredentialIssuer` | `KubeExecCredentials` (the connection's `execCommand`, one token per session) | |
| `SessionRepository` | JSON files | Postgres |
| `AccessReviewer` | `KubectlAccessReview` (SubjectAccessReviews in one `kubectl create -f -` per 200 questions) | The Kubernetes API directly |
| `PermissionCheckRepository` | `JsonPermissionChecks` (`<project>/state/permission-checks/pc-*.json`) | Postgres |

## From today's code

`validation/engine.py` (`plan`, `run`, `_kit_runner`, `demo_runner`), `validation/findings.py` (`evidence_of`).
The kit runner moves into the sandbox as the `kit_run_check` tool; `demo_runner` becomes a demo sandbox image.
