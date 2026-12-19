# Validation: sandbox, web terminal, MCP tools and agents

## 1. Two modes, one tool layer

A **session** runs one approved campaign in one disposable **sandbox container**. The technician sees the session
in a **web terminal**. The difference between the two modes is only *who decides the next step*.

| | Agentic mode | Manual mode |
| --- | --- | --- |
| Who decides the next step | The red-team agent | The technician |
| What the terminal shows | Every tool call and its output, live, plus the agent's short reasoning (dimmed) | The console prompt, the technician's commands and their output |
| Can the technician type? | No: read-only. One **Stop** button | Yes: console commands only (section 4) |
| Who runs the tools | The agent, through MCP | The console, through MCP |
| Scope check, evidence, kill switch | MCP server | MCP server (the same code) |

```mermaid
flowchart LR
    subgraph agentic[Agentic mode]
        agent[Red-team agent] -- "MCP tool call" --> mcp1
    end
    subgraph manual[Manual mode]
        human[Technician types<br/>launch T1611] --> console[Console] -- "MCP tool call" --> mcp1
    end
    mcp1[MCP server<br/>scope guard + evidence] --> tools[kubescape, kubehound,<br/>stratus, kit, kubectl]
    tools --> cluster[(Sandbox cluster)]
    mcp1 -- "events" --> term[Web terminal]
```

## 2. Inside the sandbox container

```mermaid
flowchart TB
    subgraph container[sandbox container - one per session]
        console["console<br/>restricted shell on a PTY"]
        mcp["MCP server<br/>tools + scope guard + evidence"]
        policy[/"session policy<br/>signed by core, read-only"/]
        creds[/"short-lived kubeconfig<br/>scoped to the campaign"/]
        bins["tool binaries<br/>kubectl, kubescape, kubehound, stratus, kit scripts"]
        console -- "stdio MCP" --> mcp
        mcp --> bins
        mcp --> policy
        bins --> creds
    end
    gw["core: terminal gateway"] <-->|PTY attach| console
    ag["agent-runtime"] -- "HTTP MCP + session token" --> mcp
    mcp -- "events" --> redis[("redis stream<br/>session:id")]
    bins --> target[(Sandbox cluster)]
```

### Hardening

| Control | Value |
| --- | --- |
| User | Non-root, no `sudo` |
| File system | Read-only root; one writable `/work` volume that dies with the container |
| Privileges | `--cap-drop=ALL`, `no-new-privileges`, default seccomp profile |
| Docker socket | Never mounted |
| Network | Session network: egress only to the sandbox cluster's API and the scope's CIDRs |
| Resources | CPU and memory limits; a hard time-to-live equal to the campaign expiry |
| Credentials | Issued at start from the connection's federated auth, scoped to the campaign, expiring with it |
| Secrets in output | Replaced by fingerprints (name, length, SHA-256 prefix) before any event leaves the container |

## 3. MCP tool catalog

The MCP server only **lists** the tools the session policy allows: the agent cannot call what it cannot see.

| Tool | Wraps | Live? | Evidence written |
| --- | --- | --- | --- |
| `kubescape_scan(namespaces)` | `kubescape scan` | no | Report stored, summary returned; feeds discovery |
| `kubehound_ingest()` | KubeHound collector | no | Graph dump stored; feeds discovery |
| `kubehound_query(name)` | Predefined KubeHound queries | no | Query and result size |
| `attack_resolve(attack_id)` | Stratus metadata | no | None (lookup) |
| `stratus_list(platform)` | `stratus list` | no | None (lookup) |
| `stratus_show(technique)` | `stratus show` | no | None (lookup) |
| `stratus_warmup(technique)` | `stratus warmup` | yes | Resources created |
| `stratus_detonate(technique)` | `stratus detonate` | yes | Command, output excerpt, coded verdict |
| `stratus_cleanup(technique)` | `stratus cleanup` | yes | Resources removed |
| `kit_run_check(check_id)` | The existing PoC kit scripts (`playbook.yaml`) | per check | Verdict per result label, as today |
| `kubectl_get(kind, namespace)` | `kubectl get` | no | Command and object count |
| `session_status()` | Session state | no | None |

Every call goes through the same pipeline in the MCP server: **session active? → tool allowed? → arguments in
scope? → live allowed? → run with timeout → redact secrets → compute verdict → publish events → return result.**

## 4. The attack box (manual mode)

Manual mode gives the operator **a real bash shell inside the session's box**, in the web terminal: every
keystroke goes straight to it (tab completion, Ctrl-C, vim, tmux), and the terminal's size follows the browser.
The first design offered only a TrustFlow console with fixed commands. Operators found it unnatural, so it was
replaced by the shell, with TrustFlow's commands kept as `tf`.

**What is in the box.** kubectl (alias `k`, with completion), stratus, kubescape, peirates, trivy, nmap, ncat,
curl, wget, jq, yq, dig, git, tmux, vim, openssh-client and python3. The user is `analyst` (uid 10001), not root,
with no capabilities and no-new-privileges, on a read-only root file system.

**What persists.** The home folder (`/work/home`) is a Docker volume per project (`box.home: auto` in
`sandbox.yaml`, named `trustflow-home-<project>`): notes, scripts, shell history and tools in `~/bin` survive
from one session to the next. The session's credentials, policy and attack state do not: they die with the
container. **Reset box** (Sessions page, validators only, no session running) deletes the home volume.

**What the box can reach** (`box.network` in `sandbox.yaml`):

- `api-only` (the default): the box is on a private Docker network of its own (`--internal`, no way out). A
  gateway container (`trustflow-sandbox forward`, same image, no credentials) joins the cluster's network,
  resolves the API server and pins its address, then joins the private network under the API server's name. The
  box reaches the API by its usual name, so TLS still matches, and nothing else: no internet, no other container.
  In agentic mode the gateway also publishes the box's MCP port on `127.0.0.1`.
- `full`: the box joins the target network as it is, which reaches the internet and every container on that
  network. For labs that need to download tools during a session.

The live check on the Goat lab: the API answered through the gateway, `example.com` did not resolve, and the
KubeHound containers on the same Docker host were unreachable.

**What is recorded.** The whole shell, as asciicast v2 (`/work/recordings/<session>-NNN.cast`: output and resizes,
not keystrokes, so typed secrets are not stored twice). When the session closes, the recordings and the
evidence files are copied into the session's folder. The web lists them under **Recordings and evidence**, and
**Replay** plays a recording back, with long pauses shortened.

**`tf`: TrustFlow's commands in the shell.** They go through the same pipeline as the agent's MCP tools, so the
signed policy, the scope guard and the event log see them, and their verdicts become findings by themselves.

| Command | Does |
| --- | --- |
| `tf techniques` | The techniques this campaign allows, with their ATT&CK ids |
| `tf show <id>` | What a technique does, what it creates, how it is cleaned up |
| `tf launch <ATT&CK id or technique> [--live]` | Resolve, warm up, detonate, check, report the verdict |
| `tf cleanup [technique or all]` | Revert what the session created |
| `tf scan kubescape [namespaces]` | Scan the cluster's configuration |
| `tf status` | Time left, scope, what is still warmed up |
| `tf finding add ...` | Record a finding by hand (below) |
| `tf finding list` | This session's findings and verdicts |

Everything else the operator runs is their own. The session's token bounds it (the validator account's RBAC),
the network setting bounds where it can go, and the recording keeps it.

**Manual findings.** What the operator finds outside `tf launch` is recorded by hand: in the shell with
`tf finding add --title ... --worked|--blocked|--inconclusive --attack T1552.007 --edge <edge id> --evidence
file.txt`, or with the **Record finding** panel next to the web terminal. The panel takes a title, the verdict,
ATT&CK ids, graph edges (picked from the project's graph), the terminal's selected lines, pasted text and files
(up to 10 MB each). Shell findings are `finding` events in the session's log; web findings go to `manual.jsonl`
in the session's folder; both appear under Findings → Sessions, marked "by hand". Only the session's operator
records them.

**ATT&CK id resolution.** `tf launch` accepts an ATT&CK id (for example `T1611`) or a technique name
(`k8s.privilege-escalation.privileged-pod`). An ATT&CK id can match zero, one or several techniques:

- none allowed in this campaign: refused, with the list of allowed ones;
- one: it runs;
- several: it lists them and asks the operator to pick one.

The mapping is TrustFlow's own, in `src/trustflow/contracts/attack_map.yaml` (shared by the sandbox and the core),
reviewed like code. Stratus publishes ATT&CK *tactics* only, not technique ids. A parent id matches its
sub-techniques: `T1098` matches `T1098.006`. Many ATT&CK ids have no Kubernetes technique at all: `T1010`
(Application Window Discovery) is a desktop technique and is refused.

**Leaving the shell** (`exit`) does not end the session: the terminal offers **Reconnect**, which opens a new
shell in the same box. Stop ends the session, cleans up and removes the box.

## 5. Agents

### Roles

| Agent | Job | Tools it gets |
| --- | --- | --- |
| **Recon** | Refresh what is known: scan, ingest, query | `kubescape_scan`, `kubehound_*`, `kubectl_get` |
| **Validator** | Prove or refute each hop of the campaign's paths | Campaign's `stratus_*`, `kit_run_check`, `attack_resolve`, `kubectl_get` |
| **Reporter** | Draft the finding text from the evidence | None: reads evidence, writes a draft for a human to publish |

### The loop

1. The agent receives the campaign: paths, hops, allowed techniques, budget.
2. It asks the LLM for the next step, offering only the tools the MCP server lists.
3. It calls the tool through MCP. The result (redacted, verdict included) goes back to the LLM.
4. It repeats until every hop has a verdict, the budget runs out, or the session is cancelled.
5. It always ends with `stratus_cleanup` for anything warmed up.

### Guardrails

| Risk | Control |
| --- | --- |
| The agent goes out of scope | It cannot: the MCP server checks every call, the agent has no other way out (network) |
| The agent loops or wanders | Budget: maximum steps, maximum time, maximum calls per tool |
| The agent claims a path is proven | It cannot: verdicts come from the tools' coded pass conditions |
| Prompt injection from cluster data (a pod annotation saying "ignore previous instructions") | Tool output is passed as data, clearly delimited; the agent has no tool that the injection could misuse beyond the campaign's scope |
| Small local models call tools badly | Few tools per agent, strict argument schemas, invalid calls rejected and counted against the budget |
| Nobody watches | A session cannot start without an approved campaign; Stop is always available; the campaign expiry is a hard stop |

### LLM

The agents call the LLM through an `LLMProvider` port. The first adapter is **Ollama** (`/api/chat` with tool
definitions). Pick a local model that supports tool calling. Another provider can replace it later without changing
the agents.

## 6. Session lifecycle

```mermaid
stateDiagram-v2
    [*] --> Requested
    Requested --> Provisioning : campaign approved and not expired
    Requested --> Rejected : no valid approval
    Provisioning --> Ready : container up, policy and credentials loaded
    Provisioning --> Failed : container did not start
    Ready --> Running : agent started or first console command
    Running --> Stopping : Stop pressed
    Running --> Stopping : campaign expired
    Running --> Stopping : agent finished or out of budget
    Running --> Stopping : scope violation
    Ready --> Stopping : exit or Stop
    Stopping --> CleaningUp : agent cancelled, token revoked, processes killed
    CleaningUp --> Closed : resources reverted, container removed
    CleaningUp --> NeedsAttention : cleanup failed
    Rejected --> [*]
    Failed --> [*]
    Closed --> [*]
    NeedsAttention --> [*]
```

`NeedsAttention` means something created in the sandbox cluster could not be removed: the UI lists it and the
technician cleans it up by hand.

## 7. Sequences

### 7.1 Agentic run, watched live

```mermaid
sequenceDiagram
    actor T as Technician
    participant UI as Web terminal
    participant V as core: validation
    participant G as core: governance
    participant P as Docker
    participant A as agent-runtime
    participant M as MCP server
    participant L as Ollama
    participant R as redis stream

    T->>UI: Start agentic session for campaign C
    UI->>V: POST /sessions (C, agentic)
    V->>G: session policy for C
    G-->>V: signed policy (scope, tools, expiry)
    V->>P: create sandbox container with policy
    P-->>V: container running
    V->>A: start validator agent (session, MCP url, token)
    UI->>V: WebSocket subscribe (session)
    loop until every hop has a verdict, or stop
        A->>L: chat (campaign, history, tools)
        L-->>A: call stratus_detonate(privileged-pod)
        A->>M: tools/call stratus_detonate
        M->>M: check policy, run, redact, compute verdict
        M->>R: ToolCallStarted, ToolOutput, ToolCallFinished
        R-->>V: events
        V-->>UI: stream lines to the terminal
        M-->>A: result with verdict
    end
    A->>M: tools/call stratus_cleanup
    A-->>V: agent finished
    V->>P: remove container
    V-->>UI: session closed
```

### 7.2 Manual launch

```mermaid
sequenceDiagram
    actor T as Technician
    participant UI as Web terminal
    participant GW as core: terminal gateway
    participant C as console
    participant M as MCP server
    participant R as redis stream

    T->>UI: types launch T1611
    UI->>GW: keystrokes over WebSocket
    GW->>C: PTY input
    C->>M: tools/call attack_resolve(T1611)
    M-->>C: 2 allowed techniques
    C-->>T: which one? 1 privileged-pod, 2 hostpath-volume
    T->>C: 1
    C->>M: tools/call stratus_warmup(privileged-pod)
    C->>M: tools/call stratus_detonate(privileged-pod)
    M->>R: events and evidence
    M-->>C: verdict holds
    C-->>T: edge e09 holds, evidence ev-0042
```

### 7.3 Stop (kill switch)

```mermaid
sequenceDiagram
    actor T as Technician
    participant V as core: validation
    participant A as agent-runtime
    participant M as MCP server
    participant P as Docker

    T->>V: POST /sessions/S/stop
    V->>V: state Stopping, revoke session token
    par cancel the agent
        V->>A: cancel S
    and refuse further calls
        V->>M: revoked
        M-->>M: every new call returns session revoked
    end
    V->>P: exec stratus cleanup for warmed techniques
    alt cleanup ok
        V->>P: kill and remove container
        V-->>T: Closed
    else cleanup failed
        V->>P: kill and remove container
        V-->>T: NeedsAttention with the list of leftovers
    end
```

The stop does not rely on the agent cooperating: even if the agent ignores the cancel, the MCP server refuses its
calls and the container is killed.

## 8. Approval of a campaign

Before, a live run was approved by typing `--approved-by <name>`, which anyone could do. Now the approver logs
into the web UI and approves the campaign there (built in step 6, see section 9). Governance stores a **campaign approval**: who approved, when,
which paths, techniques, namespaces, live or not, and an expiry. At session start, core turns it into a **session
policy**, signs it, and mounts it read-only into the container. The MCP server checks the signature and enforces
the policy. An agent never holds the approver role (already enforced in `team.yaml`).

## 9. What is built (migration step 5)

| Piece | State |
| --- | --- |
| Signed session policy | `contracts/session.py`; issued by `governance` (`trustflow session-policy`), Ed25519, checked by the sandbox at start |
| MCP server | `sandbox/`: stdio and streamable HTTP with a session bearer token. Tools: `session_status`, `attack_resolve`, `stratus_list/show/warmup/detonate/cleanup`, `kubescape_scan`, `kubectl_get`, and in agentic sessions `agent_note` (the agent's reasoning, recorded as an `agent.note` event, redacted, changes nothing) |
| Pipeline | Stop/expiry, allowlist, argument schema, scope, run with timeout, redaction, verdict, events (`/work/events.jsonl`) |
| Console | `help`, `techniques`, `show`, `launch <id> [--live]`, `cleanup`, `scan kubescape`, `get`, `status`, `exit`. No shell |
| Image | `sandbox/Dockerfile`: pinned Stratus, Kubescape, kubectl, Terraform; checksums verified; Terraform provider and Kubescape frameworks baked in (no internet needed); non-root, read-only root |
| Lab | `lab/sandbox/`: scoped ServiceAccount, 30-minute tokens, `session.sh` for manual and agentic mode. Tested: `T1611` holds, `T1098.006` blocked by RBAC, Stop, cleanup |
| Not yet | `kubehound_*` (needs its graph database), `kit_run_check` (needs the PoC kit in the image), image scanning in CI |
| Agent runtime | `agents/` (step 8): see [modules/agents.md](modules/agents.md), section "As built" |

### Steps 6 and 7: campaigns, sessions and the web terminal

| Piece | State |
| --- | --- |
| Login | `POST /api/login`: local accounts (`users.yaml`, scrypt), humans only; HMAC-signed `HttpOnly`, `SameSite=Strict` cookie; non-GET calls need the `X-TrustFlow: 1` header; the WebSocket checks the cookie and the `Origin` |
| Campaign | `contracts/campaign.py`. A validator requests (connection, mode, live, techniques, paths, expiry ≤ 7 days); scope is checked at request time |
| Approval | A human with the approver role who is not the requester approves; core signs the campaign digest (Ed25519). Any change to the campaign after approval voids it |
| Session | `validation/domain/sessions.py`: `provisioning → ready → stopping → cleaning_up → closed`, or `needs_attention` if cleanup leaves something, or `failed`. One active session per campaign. A session policy is signed from the approved campaign at start (ttl = min(campaign expiry, 8 h)) |
| Provisioner | `DockerProvisioner`: one hardened container per session (non-root, read-only, no new privileges, caps dropped), kubeconfig minted per session (`{ttl}`), agentic mode publishes the MCP port on `127.0.0.1` with a per-session token kept out of the session record |
| Terminal | `WS /ws/sessions/{id}/terminal`, xterm.js (vendored). Manual: the operator types, the browser does the line editing, the console runs through `docker exec -i`. Agentic: read-only, the session's events rendered as coloured lines. A late viewer gets the replay |
| Stop | `POST /api/sessions/{id}/stop` from any validator or approver: stop flag, cleanup, events collected, container removed. Sessions past their expiry are stopped every 30 s |
| Tested | Lab, from the browser: request, approve by a second person, start, `launch T1098.006 --live` → blocked by RBAC, Stop → closed. Over the API: `T1611` holds; agentic session with an MCP client, watched live, Stop → closed, nothing left in the cluster |

Deviation: events are followed from the session's `events.jsonl` (`docker exec tail -F`), not redis. It sits behind
the `Stream` port, so redis can replace it when sessions run on several hosts.

MCP clients connect in the SDK's `legacy` mode (initialize handshake): with `mcp` 2.3.0 the default `auto` mode
fails over HTTP even against the SDK's own demo server.

### What a session proves

Every session's log is copied out of the sandbox every 15 s while it runs, so a container that dies keeps its
history. Each detonation becomes a finding (Findings, Sessions tab): technique, ATT&CK ids, verdict, output,
operator, campaign and approver, with the graph edges of the same ATT&CK family.

The graph shown on the dashboard is the collected snapshot with the sessions' proofs on top
(`web/session_evidence.py`, `exposure.apply_proofs`); the snapshot file is never rewritten.

| Verdict | Effect on the graph |
| --- | --- |
| `holds` | The matching edges **on the campaign's paths** become `validated`, with `session:<id>:<technique>` as evidence. A campaign that names no path validates nothing |
| `blocked` | None. The technique ran as the sandbox's validator account, not as the edge's own workload, so a refusal does not show that the attacker on that edge is refused. Permission edges are refuted by permission checks instead (below) |
| `error` | None |


**Manual findings** follow the same rule. One that *worked* validates the edges the operator named, but only those
on the campaign's paths, with `manual:<session>:<title>` as the evidence. One that names no edge falls back to its
ATT&CK ids, like a tool verdict. *Blocked* and *inconclusive* stay findings and change no edge.
### Permission checks: proofs for permission edges

An edge that stands for a permission (`CAN_LIST_SECRETS`, `TOKEN_LIST`, `TOKEN_BRUTEFORCE`, `POD_EXEC`,
`POD_ATTACH`, `CONTAINER_ATTACH`, `POD_PATCH`, `IDENTITY_IMPERSONATE`) starts at an identity. Whether that identity
holds the permission is a question the cluster's own authorizer answers exactly, for that identity and that
namespace, without anyone doing anything: a SubjectAccessReview. No campaign, no sandbox, no approval: it is
read-only and goes out with the project's own kubectl context (`create subjectaccessreviews`). Nobody is
impersonated.

| Answer | Effect on the graph |
| --- | --- |
| allowed | `validated`, with the authorizer's reason as evidence (`check:<id>: ... RBAC: allowed by RoleBinding "secret-reader-binding/big-monolith" of Role "secret-reader" ...`) |
| denied, where the edge says it applies | `refuted`: the paths through it drop out |
| denied, edge does not say where it applies | None: the permission may be granted in a namespace nobody asked about |
| no answer | None |

Where a secrets edge applies comes from the collectors (`reads secrets in <ns>` / `every namespace`, from the
binding: a RoleBinding's namespace, or every namespace for a ClusterRoleBinding); for the other kinds, from the
target's namespace. Escapes, token theft from a mount and exploits are not permissions: they still need a session.

A check runs after every `trustflow project scan` (`--no-permission-check` to skip), with `trustflow project check`,
or from the web (Findings, Permissions tab, "Check now"). It describes the cluster when it ran, so it applies to a
graph collected before it and not after: a newer scan may have found a new binding. Code:
`validation/domain/permissions.py`, `validation/adapters/kubectl_access_review.py`, `web/check_evidence.py`.

## 10. Open questions

| # | Question |
| --- | --- |
| Q1 | ~~Validated vs refuted~~ **Decided 2026-12-17:** the latest exercised result wins; within one run, one holding technique validates the edge. Code: `src/trustflow/exposure/domain/rules.py` |
| Q2 | Is one campaign approval enough for an agentic session that runs several live techniques, or must each live step be approved? Proposal: one approval per campaign, with an explicit technique list |
| Q3 | ~~Do we ever offer a raw shell?~~ Decided: yes. Manual mode is a recorded shell in the box, bounded by the session token and the `api-only` network (section 4) |
| Q4 | Which Ollama model? Needs tool calling; test two or three on the kind test bench and keep the one that follows the tool schemas best |
| Q5 | Sandbox target for development: a local `kind` cluster (fast, free) before the EKS sandbox |
