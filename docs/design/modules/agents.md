# Module: agents

- Lives in: the `agent-runtime` service · Package: `trustflow_agents` · Suggested owner: axis 4

## Job

Run red-team agents on a session in agentic mode. An agent receives the campaign, decides the next step with the
LLM, and calls tools through the session's MCP server. It cannot reach the cluster in any other way, cannot write
evidence, and stops when told. Depends only on `contracts`.

## Interface

| Call (HTTP, from core) | Does |
| --- | --- |
| `POST /agents/run` (session id, campaign, MCP url, token, budget) | Starts the agent loop in the background |
| `POST /agents/{session}/cancel` | Cancels it at the next step boundary; in-flight tool calls are refused by the MCP server |

Events to the session's redis stream: `AgentThought` (a short reason for each step, shown dimmed in the
terminal), `AgentFinished`.

## Class diagram

```mermaid
classDiagram
    direction LR
    class AgentRuntime {
        +run(request)
        +cancel(sessionId)
    }
    class Agent {
        <<abstract>>
        +run(campaign, tools, budget, cancel)
    }
    class ReconAgent
    class ValidatorAgent
    class ReporterAgent
    class LLMProvider {
        <<port>>
        +chat(messages, tools) LLMReply
    }
    class OllamaProvider
    class McpClient {
        +list_tools() list
        +call(name, args) ToolResult
    }
    class Budget {
        +maxSteps
        +maxSeconds
        +spend()
    }
    class CancelToken {
        +cancelled() bool
    }
    class EventPublisher {
        <<port>>
    }

    AgentRuntime --> Agent
    Agent <|-- ReconAgent
    Agent <|-- ValidatorAgent
    Agent <|-- ReporterAgent
    Agent --> LLMProvider
    Agent --> McpClient
    Agent --> Budget
    Agent --> CancelToken
    Agent --> EventPublisher
    LLMProvider <|.. OllamaProvider
```

## The validator agent's loop

```mermaid
flowchart TD
    start([Campaign received]) --> pick[Ask the LLM for the next step<br/>offering only the listed tools]
    pick --> valid{Valid tool call?}
    valid -- no --> spend[Count against the budget] --> budget
    valid -- yes --> call[Call the tool through MCP]
    call --> result[Add the redacted result<br/>and its verdict to the history]
    result --> done{Every hop has a verdict?}
    done -- yes --> clean[Clean up everything warmed up]
    done -- no --> budget{Budget left and<br/>not cancelled?}
    budget -- yes --> pick
    budget -- no --> clean
    clean --> stop([Report finished])
```

Rules and guardrails: [03-validation-sandbox.md](../03-validation-sandbox.md), section 5.

## Ports and adapters

| Port | Adapter today | Later |
| --- | --- | --- |
| `LLMProvider` | `OllamaProvider` (`/api/chat` with tool definitions) | Any provider with tool calling |
| `EventPublisher` | Redis stream | |

## Testing

Agents are tested against a fake MCP server and a scripted `LLMProvider` (fixed replies), so the loop, the budget,
the cancel and the cleanup are tested without a model or a cluster.

## As built (step 8)

| Piece | Where | Notes |
| --- | --- | --- |
| Service | `agents/src/trustflow_agents/service.py`, `trustflow-agents serve` | `127.0.0.1:5100`, bearer token in `out/keys/agents.token` (created on first start). `POST /agents/run`, `POST /agents/{session}/cancel`, `GET /agents/{session}`, `GET /health` |
| Contract | `trustflow/contracts/agent.py` | `AgentRun` (session, campaign, techniques, paths, MCP URL and token, budget), `AgentStatus` |
| Core side | `validation/ports.py` `AgentLauncher`, `validation/adapters/http_agents.py` | `SessionService.start` hands a ready agentic sandbox to the runtime; `stop` cancels the agent before cleanup. If the runtime is down, the session stays up with a warning and Stop cleans it |
| LLM | `llm.py`: `LLMProvider` port, `OllamaProvider` | `/api/chat` with tools, temperature 0, `num_ctx` 8192. Calls written as JSON text are accepted when they name an offered tool |
| Tools | `toolbox.py`: `Toolbox` port, `McpToolbox`, `connect_http` | MCP SDK 2.3, `mode="legacy"`. The model is not offered `agent_note`, `kubescape_scan` or `stratus_list` |
| Loop | `validator.py` | See below |

Event stream: instead of redis, the agent writes its reasoning through the sandbox's `agent_note` tool, so it lands
in the session's `events.jsonl` with every tool call, redacted, and the agent still has no channel but MCP.

What the loop guarantees, whatever the model does:

- one tool call per turn; unknown tools and repeated identical calls (a third time) are answered, not run;
- when the model chooses no usable step twice in a row (prose, an unknown tool, a repeat), the runtime
  detonates the next technique without a verdict itself, through the same tools, and says so;
- the verdict of a technique is the one `stratus_detonate` returned, never the model's words;
- the run ends when every technique has a verdict, when the model answers starting with `DONE`, when the step or
  time budget is spent (`sandbox.yaml`, `agents.budget`), or when the session is stopped;
- it runs `stratus_cleanup technique=all` if it touched the cluster, unless the session was stopped (the core's
  Stop cleans up then);
- every step and its reason are in the terminal as `agent.note` lines.

Model choice (`lab/agents/model_check.py`, simulated cluster, 3 techniques, RTX 4050 6 GB):

| Model | Runs with every verdict right | Steps | Notes |
| --- | --- | --- | --- |
| `qwen2.5:7b` | 3 of 3 | 3 | 14–40 s a run once loaded. The default |
| `mistral:7b` | 0 of 5 | 12 (budget spent) | Never calls a tool through Ollama's tool calling, even when nudged: writes the plan in prose. About 10 min a run |

The model is a `--model` option: a bigger model on a GPU server is a configuration change, not a code change.
