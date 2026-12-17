# Use cases

TrustFlow in one sentence: **find what an attacker can reach, prove it safely, get it fixed.**

## Actors

| Actor | Who | In one line |
| --- | --- | --- |
| **Analyst** | Security architect, blue-team lead | Reads the attack paths, decides what to prove and what to fix |
| **Technician** | Purple-team engineer (was "Validator" in actors.md) | Runs validations: watches the agent, or types techniques by hand |
| **Approver** | Governance member with the `approver` role (always a human) | Approves a campaign before anything live runs |
| **Owner** | Team that owns a crown jewel or a pivot | Receives findings, fixes, asks for a re-test |
| **Admin** | Whoever runs TrustFlow | Connections, scopes, roles |
| **Red-team agent** | An LLM agent (Ollama for now) | Runs an approved campaign by itself, through the same tools as the technician |
| **CI pipeline** | GitHub Actions | Blocks a change that opens a new attack path |

Systems TrustFlow uses (not actors who start anything): the **sandbox cluster** that is attacked, the **tools**
(Kubescape, KubeHound, Stratus Red Team) and the **LLM** (Ollama).

## The ten use cases

```mermaid
flowchart LR
    ana((Analyst))
    tec((Technician))
    apr((Approver))
    own((Owner))
    adm((Admin))
    agt((Red-team<br/>agent))
    ci((CI))

    subgraph TF[TrustFlow]
        direction TB
        UC1([UC1 See what an<br/>attacker can reach])
        UC2([UC2 Load a scan])
        UC3([UC3 Approve a campaign])
        UC4([UC4 Run an agentic validation])
        UC5([UC5 Watch and stop a run])
        UC6([UC6 Launch a technique by hand])
        UC7([UC7 Review evidence and findings])
        UC8([UC8 Fix and re-test])
        UC9([UC9 Block a risky change])
        UC10([UC10 Manage connections,<br/>scopes and roles])
    end

    ana --- UC1
    ana --- UC2
    ana --- UC4
    apr --- UC3
    agt --- UC4
    tec --- UC5
    tec --- UC6
    ana --- UC7
    own --- UC7
    own --- UC8
    ci --- UC9
    adm --- UC10
```

Two rules hold for **every** use case that touches the sandbox (UC4, UC5, UC6, UC8), so they are not drawn as
separate use cases:

- **Scope check.** Every tool call is checked against the approved campaign: connection, namespaces, techniques,
  live or not, expiry. Out of scope = refused and logged.
- **Evidence.** Every tool call is recorded by the tool layer (command, target, output excerpt, coded verdict).

## How they chain

```mermaid
flowchart LR
    UC2[UC2 Load a scan] --> UC1[UC1 See paths]
    UC1 --> UC3[UC3 Approve campaign]
    UC3 --> UC4[UC4 Agentic run]
    UC3 --> UC6[UC6 Manual launch]
    UC4 --> UC5[UC5 Watch and stop]
    UC4 --> UC7[UC7 Findings]
    UC6 --> UC7
    UC7 --> UC8[UC8 Fix and re-test]
    UC8 --> UC9[UC9 CI gate]
    UC9 --> UC2
```

## The use cases, one card each

### UC1 See what an attacker can reach

| | |
| --- | --- |
| Goal | Know which crown jewels are reachable, how likely, and which fix cuts the most paths |
| Actor | Analyst (also Owner and Approver, read-only) |
| Steps | 1. Open the dashboard. 2. TrustFlow shows the exposure score, the paths by tier (Act, Attend, Track) and the SLA clock. 3. Open a path to see each hop, its status and its evidence. 4. Open Remediation to see the cheapest set of fixes. |
| Result | Nothing changes. The analyst knows what to prove (UC3) and what to fix (UC8). |

### UC2 Load a scan

| | |
| --- | --- |
| Goal | Turn a tool's output into the attack graph |
| Actor | Analyst, or the Recon agent during UC4 |
| Steps | 1. Upload a Kubescape or KubeHound report, or run the scan from a session. 2. TrustFlow converts it to a snapshot. 3. TrustFlow merges it with the declarations (entry points, crown jewels). 4. The new snapshot becomes the current graph. |
| Result | A new snapshot; UC1 shows it without a restart. |
| Refused when | The report is not a supported format, or the snapshot breaks a schema rule. |

### UC3 Approve a campaign

| | |
| --- | --- |
| Goal | Allow validation of chosen paths, within a scope, for a limited time |
| Actors | Analyst prepares, Approver approves |
| Steps | 1. The analyst picks paths and a mode (agentic or manual). 2. TrustFlow lists the techniques needed and checks them against the connection's scope. 3. The approver, logged in, reviews: techniques, namespaces, live or not, duration. 4. The approver approves or refuses. |
| Result | An approved campaign, signed by the approver, with an expiry. |
| Refused when | The approver is the requester, is not human, or lacks the `approver` role; or a technique is not allowlisted. |

### UC4 Run an agentic validation

| | |
| --- | --- |
| Goal | Prove or refute the campaign's paths without a human typing commands |
| Actors | Analyst starts it, Red-team agent runs it, Technician watches (UC5) |
| Steps | 1. Start a session from an approved campaign. 2. TrustFlow creates the sandbox container. 3. The agent receives the paths and the allowed tools. 4. The agent runs tools step by step (scan, warm up, detonate, check, clean up); every call appears live in the web terminal. 5. When done, the session cleans up and closes. |
| Result | Evidence per step, edge statuses updated, findings built (UC7). |
| Stops when | The technician presses Stop, the campaign expires, the agent runs out of steps or time, or a scope violation occurs. |

### UC5 Watch and stop a run

| | |
| --- | --- |
| Goal | See exactly what the agent does, and stop it at any moment |
| Actor | Technician |
| Steps | 1. Open the session's terminal. 2. Watch each command and its output as it happens (read-only). 3. Press Stop at any time. |
| Result | On Stop: the agent is cancelled, the session is revoked, running processes are killed, created resources are cleaned up, the container is removed. The log stays. |

### UC6 Launch a technique by hand

| | |
| --- | --- |
| Goal | Run one technique yourself, for example to retry or explore |
| Actor | Technician |
| Steps | 1. Open a manual session from an approved campaign. 2. Type a console command, for example `launch T1611`. 3. TrustFlow resolves the ATT&CK id to the allowed Stratus technique(s); if there are several, it asks which one. 4. The technique runs; output streams to the terminal. 5. `cleanup` reverts it. |
| Result | Same evidence and status updates as UC4. |
| Refused when | The id resolves to no allowed technique, or the command is not in the console's command set. |

### UC7 Review evidence and findings

| | |
| --- | --- |
| Goal | Know which paths are proven, by which commands, and who must act |
| Actors | Analyst, Owner |
| Steps | 1. Open Findings. 2. Each finding shows the path, the tier, the owner, the steps with their verdicts and logs, and the fix. 3. The analyst publishes findings; owners are notified. |
| Result | Owners have a finding with evidence and a deadline. |

### UC8 Fix and re-test

| | |
| --- | --- |
| Goal | Confirm a fix really closes the path |
| Actor | Owner (asks), Technician or agent (re-tests) |
| Steps | 1. The owner marks the fix as deployed. 2. A re-test session runs the same techniques. 3. A blocked step refutes the edge. |
| Result | The path disappears from the graph; the finding closes. |

### UC9 Block a risky change

| | |
| --- | --- |
| Goal | Stop a pull request that opens a new path at or above a chosen tier |
| Actor | CI pipeline |
| Steps | 1. CI builds the graph for the change. 2. TrustFlow compares it with the main branch's graph. 3. New or escalated paths at or above the tier fail the check. |
| Result | Exit 0 or 1, and a Markdown report on the pull request. |

### UC10 Manage connections, scopes and roles

| | |
| --- | --- |
| Goal | Decide which clusters TrustFlow may touch, how, and who may do what |
| Actor | Admin |
| Steps | 1. Add a connection (federated auth only, no static keys). 2. Set its scope: clusters, namespaces, CIDRs, allowed techniques, sandbox or not, expiry. 3. Assign roles. |
| Result | Every later use case is checked against these. |
| Refused when | Validation is enabled on a connection that is not a sandbox, or an agent is given the approver role. |

## Who may do what

| Action | Analyst | Technician | Approver | Owner | Admin | Agent |
| --- | --- | --- | --- | --- | --- | --- |
| See paths and findings | yes | yes | yes | own area | yes | campaign only |
| Load a scan | yes | yes | - | - | - | yes (in a session) |
| Prepare a campaign | yes | yes | - | - | - | - |
| Approve a campaign | - | - | yes, not their own | - | - | **never** |
| Start an agentic session | yes | yes | - | - | - | - |
| Type in a manual session | - | yes | - | - | - | - |
| Stop any running session | yes | yes | yes | - | yes | - |
| Accept a risk | - | - | yes (governance) | - | - | never |
| Change connections, scopes, roles | - | - | - | - | **only** | never |
