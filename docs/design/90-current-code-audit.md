# Current code audit and migration plan

What the code in `src/trustflow/` does today (2026-12-16), what blocks the target design, and the order to get there.

## 1. What is good and stays

- **The schemas** (`schemas/`): Pydantic models with real domain rules (a node is not both entry and jewel,
  conditional edges need a precondition, agents cannot approve). They become the `contracts` package.
- **The algorithms** (`graph/analysis.py`): paths, exposure, weighted minimum cut, fix ranking, sensitivity.
  They move into `exposure` unchanged, then get typed results.
- **`Assumptions`**: an immutable value object, passed explicitly.
- **`connections/policy.check`**: a pure function. It becomes `governance.ScopePolicy`, and the sandbox's
  `ScopeGuard` applies the same rules to the signed policy.
- **The injectable runner** in `validation/engine.run`: the seed of the `Tool` interface.

## 2. What is wrong

| # | Finding | Where | Principle broken |
| --- | --- | --- | --- |
| A1 | Business code imports the CLI: `Project.load` imports `trustflow.cli.load_connections` (cycle cli ⇄ validation) | `validation/engine.py:39` | Dependency inversion |
| A2 | File I/O everywhere, no repository | `graph/model.py:35`, `api/dashboard.py:84`, `validation/engine.py:38`, `cli.py:28` | Single responsibility |
| A3 | The web layer computes: `create_app` loads, analyses and diffs; the playbook endpoint computes coverage inline | `api/app.py:36-55`, `api/app.py:144-163` | Layering |
| A4 | No API DTOs: dicts built inline, one `response_model` in the whole API | `api/app.py` | Explicit contracts |
| A5 | Analysis reads untyped NetworkX dicts by string key | `graph/analysis.py:50` | Encapsulation |
| A6 | Results are dicts: choke points, cut, ranking, hops | `graph/analysis.py:33-41`, `validation/findings.py:71` | Explicit types |
| A7 | Tier names typed out in 6 files, two orders; status rank defined twice | `graph/diff.py:16`, `validation/findings.py:19,136`, `graph/merge.py:14`, `api/dashboard.py:21,59,79` | DRY |
| A8 | Two contradicting rules for validated vs refuted | `graph/merge.py:38` vs `validation/findings.py:62` | Single source of truth |
| A9 | New collector = edit the CLI; runner chosen by an `if` | `cli.py:252`, `cli.py:195` | Open/closed |
| A10 | Two enums named `Mode` with different meanings | `schemas/connection.py:22`, `schemas/validation.py:50` | Naming |
| A11 | Everything computed once at startup | `api/app.py:39-43` | Operability |
| A12 | Live approval is a typed name (`--approved-by`), not an authenticated act | `cli.py` `validate run` | Four-eyes is not enforced |
| A13 | Attack scripts run on the TrustFlow host through `subprocess` | `validation/engine.py:197` | Isolation |

A12 and A13 are why validation moves to signed campaigns and sandbox containers ([ADR 0006](../adr/0006-sandbox-validation.md)).

## 3. Where today's files go

| Today | Target module |
| --- | --- |
| `schemas/*.py` | `contracts` |
| `graph/*.py`, `api/dashboard.py` | `exposure` |
| `adapters/kubescape.py` | `discovery` |
| `connections/*.py`, team part of `schemas/validation.py`, `authorize_live` | `governance` |
| `validation/engine.py` (`plan`, `run`) | `validation` (sessions) |
| `validation/engine.py` (`_kit_runner`) | `sandbox` (`KitTool`) |
| `validation/findings.py`, `validation/report.py` | `findings` (status part to `exposure.EdgeStatusPolicy`) |
| `export/opengraph.py` | `exposure` (an exporter adapter) |
| `api/app.py`, `api/static/` | `web` |
| `cli.py` | `cli`, calling module facades only |

## 4. Migration plan

Each step is one pull request and keeps the tests green. S = under half a day, M = about a day, L = two days or more.

| Step | Change | Fixes | Size | Can start |
| --- | --- | --- | --- | --- |
| 0 | ✅ Golden tests: record the JSON of every `/api/*` endpoint on the SafeOps fixture | Safety net | S | done |
| 1 | ✅ Shared `Tier` and one edge-status rule (`graph/rules.py`); Q1 settled. A10 (`Mode` names) moves to step 2 with the schemas | A7, A8 | S | done |
| 2 | ✅ `contracts`, `exposure`, `discovery`, `governance`, `validation`, `findings`, `web` with `api.py` facades, ports, YAML adapters, `bootstrap.py`; import-linter in CI; `Mode` enums renamed | A1, A2, A9, A10 | L | done |
| 3 | ✅ `web` routers per module, DTOs (`web/dto.py`), mappers, coverage moved to `validation`; reload when the project's files change (`web/workspace.py`) | A3, A4, A11 | M | done |
| 4 | ✅ Typed results in `exposure` (`exposure/domain/results.py`: `AttackPath`, `ChokePoint`, `CutPlan`, `FixRank`, `Sensitivity`); graph reads for the web moved to `views` | A5, A6 | M | done |
| 5 | ✅ **Sandbox image**: MCP server with `stratus_*`, `kubescape_scan`, `kubectl_get`, `attack_resolve`; console with `launch`, `cleanup`, `status`; signed session policy; tested against the kind lab. `kit_run_check` and KubeHound still to add | A13 | L | done (see 03-validation-sandbox.md, section 9) |
| 6 | ✅ Login, campaigns and signed approvals in `governance`. Local accounts (scrypt, `users.yaml`) behind the `AccountStore` port; OIDC is a later adapter | A12 | M | done |
| 7 | ✅ `validation` sessions: Docker provisioner, event stream, terminal gateway, Stop, expiry; manual and agentic (watch + Stop) end to end. Events are followed from the session's file (`tail -F`) behind the `Stream` port instead of redis | | L | done |
| 8 | ✅ `agents/` (`trustflow_agents`): runtime as its own service (`trustflow-agents serve`), Ollama provider, validator agent with step and time budget, Stop and cleanup kept by the loop; the core starts and cancels it through the `AgentLauncher` port. The agent's reasoning reaches the terminal through the sandbox's `agent_note` tool. `qwen2.5:7b` is the default model (see `lab/agents/model_check.py`) | | L | done |

Steps 0 to 4 are the refactor; steps 5 to 8 are the new validation. Step 5 needs nothing from the refactor, so the
validation owner can start it now while the refactor goes on.
