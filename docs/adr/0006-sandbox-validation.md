# ADR 0006: Attack validation runs in per-session sandbox containers, through an MCP tool server

- Status: proposed
- Date: 2026-12-17
- Details: [docs/design/03-validation-sandbox.md](../design/03-validation-sandbox.md)

## Context

Validation proves attack paths by running real techniques (Stratus Red Team, the PoC kit) against a sandbox
cluster. Today the kit's scripts run on the TrustFlow host through `subprocess`, and a live run is approved by
typing an approver's name. The team wants two modes: an **agentic** mode, where an LLM red-team agent (Ollama)
runs the campaign while a technician watches a live web terminal and can stop it, and a **manual** mode, where the
technician types commands such as `launch T1611` in that terminal.

## Decision

1. Every session runs in its own disposable **sandbox container**, created from an approved campaign and removed at
   the end. It holds the tools and the only credentials to the sandbox cluster, scoped and short-lived.
2. Inside it, an **MCP server** is the single way to run a tool. It enforces a **signed session policy** (scope,
   techniques, live or not, expiry), redacts secrets, computes the verdict from coded pass conditions, writes
   evidence and publishes events.
3. **Both modes use the same MCP server.** The agent calls it over HTTP; the manual-mode **console** (a restricted
   command set, not a raw shell) calls it over stdio.
4. The web terminal is xterm.js over a WebSocket: attached to the console's PTY in manual mode, read-only on the
   session's event stream in agentic mode.
5. **Stop** cancels the agent, revokes the session (the MCP server then refuses every call), cleans up, and removes
   the container, without relying on the agent.
6. A campaign is approved in the web UI by a logged-in human approver who is not the requester.
7. Agents use the LLM through a provider port; Ollama is the first adapter.

## Consequences

- One enforcement point and one evidence format for humans and agents.
- No attack code runs on the TrustFlow host. A compromised or misled agent can only do what the session policy allows.
- New pieces to build and run: the sandbox image, the MCP server, the console, the terminal gateway, redis, the
  agent runtime, login.
- `core` needs restricted access to the Docker API (a socket proxy); later a Kubernetes Job provisioner.
- Local models are weaker at tool calling: agents get few tools with strict schemas, and a step budget.

## Alternatives considered

- **Raw shell in the browser.** Simplest for the technician, but it bypasses scope checks and evidence. Rejected.
- **Agent calls tools directly from the agent runtime.** No isolation, and two enforcement points. Rejected.
- **One long-lived sandbox shared by sessions.** Faster start, but leftovers and credentials leak between sessions. Rejected.
