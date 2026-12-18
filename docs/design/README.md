# TrustFlow design

- Status: draft for team review
- Date: 2026-12-17
- Decisions: [ADR 0005](../adr/0005-modular-core.md) (modules and services), [ADR 0006](../adr/0006-sandbox-validation.md) (agentic and manual validation)

TrustFlow finds the attack paths in a Kubernetes and cloud system, **proves** them in a sandbox (with a red-team
agent or by hand, watched live in a web terminal), and tells each owner what to fix first.

## Reading order

| # | Document | Read it to learn |
| --- | --- | --- |
| 1 | [01-use-cases.md](01-use-cases.md) | Who uses TrustFlow and what they do, in ten use cases |
| 2 | [02-architecture.md](02-architecture.md) | The pieces (services and modules), how they talk, and the coupling rules |
| 3 | [03-validation-sandbox.md](03-validation-sandbox.md) | The sandbox container, the web terminal, the two modes, the MCP tool server, the agents, the kill switch |
| 4 | `modules/` | One short page per module: its job, its public interface, one small class diagram |
| 5 | [90-current-code-audit.md](90-current-code-audit.md) | What the code does today, what is wrong, and the order to fix it |

Modules: [exposure](modules/exposure.md), [discovery](modules/discovery.md), [governance](modules/governance.md),
[validation](modules/validation.md), [findings](modules/findings.md), [web](modules/web.md),
[sandbox](modules/sandbox.md), [agents](modules/agents.md), [workspace](modules/workspace.md).

Every module page has the same five sections. Keep each class diagram under about ten classes: if a module needs
more, it is two modules.

## Glossary

| Term | Meaning |
| --- | --- |
| Snapshot | The attack graph at one moment: nodes (pods, roles, secrets...) and edges (what can reach what) |
| Edge status | How much we know about an edge: `conditional`, `static`, `validated`, `refuted` |
| Attack path | A chain of edges from an entry point (the internet, any pod...) to a crown jewel (a database, an admin role...) |
| ATT&CK id | A MITRE ATT&CK technique id, for example `T1611` (Escape to Host) |
| Technique | A concrete, runnable attack step, usually a Stratus Red Team technique such as `k8s.privilege-escalation.privileged-pod` |
| Campaign | An approved plan to validate one or more paths: scope, techniques, mode, live or not, expiry |
| Session | One run of a campaign inside one sandbox container, with one terminal |
| Agentic mode | A red-team agent chooses and runs the steps; the human watches the terminal and can stop it |
| Manual mode | The human types console commands such as `launch T1611` |
| Sandbox container | The disposable attacker workstation created for one session; holds the tools, the console and the MCP server |
| Console | The restricted command line inside the sandbox container that the web terminal shows |
| MCP server | The tool server inside the sandbox container. Agents and the console call the tools only through it |
| Evidence | The record of one tool call: command, target, output excerpt, coded verdict. Written by the tool layer, never by an LLM |
| Finding | A proven (or refuted) attack path with an owner, a tier and a fix |
| Kill switch | Stop: cancels the agent, revokes the session, kills processes, cleans up, removes the container |
