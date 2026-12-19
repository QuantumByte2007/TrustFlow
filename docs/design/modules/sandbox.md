# Module: sandbox

- Lives in: the `sandbox` image (one container per session) · Package: `trustflow_sandbox` · Suggested owner: axis 4

## Job

Be the attacker's workstation for one session, and the **only** place where tools touch the sandbox cluster. Two
programs run inside: the **MCP server** (tools, scope guard, evidence) and the **console** (the restricted shell
of manual mode, itself an MCP client). Depends only on `contracts`.

## Interface

- MCP over streamable HTTP for the agent (session token required), MCP over stdio for the console.
- Events to the session's redis stream.
- Reads the signed session policy and a short-lived kubeconfig, both mounted read-only.

Tool catalog and console commands: [03-validation-sandbox.md](../03-validation-sandbox.md), sections 3 and 4.

## Class diagram: MCP server

```mermaid
classDiagram
    direction LR
    class McpToolServer {
        +list_tools() list
        +call_tool(name, args) ToolResult
    }
    class ToolRegistry {
        +allowed(policy) list
    }
    class Tool {
        <<interface>>
        +name
        +schema
        +live
        +run(args, ctx) ToolResult
    }
    class ScopeGuard {
        +check(tool, args, policy) Decision
    }
    class SessionPolicy {
        +techniques
        +namespaces
        +live
        +expiresAt
        +verify(signature)
    }
    class Redactor {
        +redact(output) str
    }
    class VerdictEvaluator {
        +verdict(tool, result) Verdict
    }
    class EventPublisher {
        <<port>>
        +publish(event)
    }
    class StratusTool
    class KubescapeTool
    class KubeHoundTool
    class KitTool
    class KubectlTool

    McpToolServer --> ToolRegistry
    McpToolServer --> ScopeGuard
    McpToolServer --> Redactor
    McpToolServer --> VerdictEvaluator
    McpToolServer --> EventPublisher
    ScopeGuard --> SessionPolicy
    ToolRegistry o-- Tool
    Tool <|.. StratusTool
    Tool <|.. KubescapeTool
    Tool <|.. KubeHoundTool
    Tool <|.. KitTool
    Tool <|.. KubectlTool
```

## Class diagram: console

```mermaid
classDiagram
    direction LR
    class Console {
        +loop()
    }
    class CommandParser {
        +parse(line) Command
    }
    class Command {
        <<interface>>
        +execute(ctx)
    }
    class LaunchCommand
    class CleanupCommand
    class ScanCommand
    class StatusCommand
    class TechniqueResolver {
        +resolve(attackId) list
    }
    class McpClient {
        +call(tool, args) ToolResult
    }

    Console --> CommandParser
    CommandParser ..> Command : creates
    Command <|.. LaunchCommand
    Command <|.. CleanupCommand
    Command <|.. ScanCommand
    Command <|.. StatusCommand
    LaunchCommand --> TechniqueResolver
    LaunchCommand --> McpClient
    TechniqueResolver --> McpClient
```

Adding a tool = one `Tool` class. Adding a console command = one `Command` class. Neither touches the scope guard.

The console's commands now run as `tf <command>` from the operator's shell (`tf.py` calls `one_command`), and
the interactive console stays for `lab/sandbox/session.sh`.

## The image

Debian slim with pinned, checksum-verified tools: `kubectl`, `kubescape`, `stratus` (behind a wrapper that keeps
its state out of the operator's home), `peirates`, `trivy`, `yq`, plus the usual shell tools (bash, curl, jq, git,
vim, tmux, nmap, ncat, dig, openssh-client). The MCP server, `tf` and the shell bridge are in the same Python
package. User `analyst` (uid 10001), read-only root, no capabilities. Built in CI. The same image runs the
gateway (`trustflow-sandbox forward`).

## In the code today

| File | Class in the diagrams |
| --- | --- |
| `server.py` | `McpToolServer` (lists only `pipeline.visible()`), `BearerToken` |
| `pipeline.py` | The call pipeline; uses `ScopeGuard`, the redactor, the verdict of each tool, `EventLog` |
| `guard.py` | `ScopeGuard` |
| `policy.py` | `SessionPolicy.verify` (Ed25519, the key id must match) |
| `redact.py` | `Redactor` |
| `events.py` | `EventPublisher` port, `JsonlSink` (redis comes with step 7) |
| `tools/` | `Tool` and one class per tool; `verdict_of` in `stratus.py` is the coded pass condition |
| `console/` | `Console` (`repl.py`), `CommandParser` + `Command` classes (`commands.py`); `pick_technique` is the `TechniqueResolver` |
| `app.py` | Composition root |
| `shell.py` | The operator's shell: bash on a pseudo-terminal, the in-band resize sequence, the asciicast recorder |
| `tf.py` | `tf`: the console's commands from the shell, and `tf finding add/list` |
| `forward.py` | The gateway of `box.network: api-only`: relays the cluster API (and MCP) to the box's private network |
