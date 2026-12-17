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
