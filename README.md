# TrustFlow

Contract-driven Zero Trust GitOps and continuous threat exposure management (CTEM) for Kubernetes and cloud.
TrustFlow answers one question for a running system: **what can an attacker actually reach, what is it worth,
and what is the cheapest change that stops it?** Design: [docs/design/](docs/design/README.md).

> Status: `0.1.0.dev0`. The exposure graph core, the schemas, the scope policy, the Kubescape collector (tested on a
> real lab scan) and validation with the PoC kit run, in the modular layout of ADR 0005. Sandbox validation
> (ADR 0006) runs from the web: login, campaigns with a second person's signed approval, one sandbox per session,
> a web terminal (manual mode) or a live view with Stop (agentic mode). The Ollama red-team agents are next.

![Overview](docs/screenshots/01-overview.png)

## Quick start

```bash
pip install -e ".[dev]"
npm --prefix frontend ci && npm --prefix frontend run build   # the web UI (React + Cloudscape), Node 20+
pytest -q                                              # ~150 tests
lint-imports                                           # module coupling rules (ADR 0005)
trustflow analyze fixtures/safeops/graph.yaml          # paths, exposure, choke points, cheapest cut
trustflow serve --graph fixtures/safeops/graph.yaml --connections fixtures/safeops/connections.yaml --port 5000
# open http://127.0.0.1:5000   (port 8080 may be reserved on Windows with Hyper-V)

# several labs side by side (ADR 0007): a workspace of projects, any kubectl context
trustflow workspace init out/workspace --name "My labs"
trustflow user-set technician --workspace out/workspace                 # password from stdin
trustflow project add out/workspace --context <kubectl context>         # writes connection, sandbox target
trustflow project scan out/workspace <project>                          # Kubescape -> graph.yaml
trustflow project link out/workspace fixtures/safeops                   # a project folder kept elsewhere
trustflow serve --workspace out/workspace --port 5000
# UI development: `npm --prefix frontend run dev` (http://127.0.0.1:5173, proxies the API on port 5000)
```

Other commands:

```bash
trustflow export-opengraph fixtures/safeops/graph.yaml -o out/safeops.opengraph.json   # for BloodHound
trustflow diff fixtures/safeops/snapshots/2026-12-14T23-00Z.yaml fixtures/safeops/graph.yaml --fail-on track   # CI gate
trustflow adapt kubescape fixtures/kubescape/synthetic-report-v2.json -o out/kubescape.yaml                    # Kubescape v2 JSON
trustflow merge out/kubescape.yaml fixtures/kubescape/declarations.yaml -o out/demo.yaml --name demo

# validation: who may prove what, with four-eyes on live checks
trustflow actors --project fixtures/safeops
trustflow validate plan --project fixtures/safeops --operator faik --connection sandbox-eks --path G --live
trustflow validate run  --project fixtures/safeops --operator faik --connection sandbox-eks --path G \
    --live --approved-by governance-lead --demo        # --demo: no cluster, see the whole flow
trustflow schemas -o schemas/                                                          # JSON Schema files
trustflow check-scope fixtures/safeops/connections.yaml --connection sandbox-eks \
    --operation validate --namespace demo --technique k8s.privilege-escalation.privileged-pod
```

## What is here

The code follows the modular layout of ADR 0005 (`docs/design/`): each module exposes `api.py`, keeps its rules in
`domain/` (no I/O) and its I/O in `adapters/`. `bootstrap.py` wires adapters to modules. `lint-imports` enforces this.

| Module | Where | What it does |
| --- | --- | --- |
| contracts | `src/trustflow/contracts/`, `schemas/*.json` | `GraphSnapshot` (`Node`, `Edge`), `Evidence`, `Connection`, team, playbook, run record, contract `exposure` block. The only coupling between components (ADR 0001) |
| exposure | `src/trustflow/exposure/` | Paths, exposure score, SLA tiers, choke points, weighted minimum cut, fix ranking, sensitivity, diff (CI gate), merge, the edge-status rule (`domain/rules.py`), dashboard views, OpenGraph export for BloodHound |
| discovery | `src/trustflow/discovery/` | Collector adapters. Kubescape: 11 controls mapped to edges, tested on a synthetic report and on a **real scan of the Kubernetes Goat lab** (`lab/`) |
| governance | `src/trustflow/governance/` | Connections and scope policy (federated auth only, deny by default, ADR 0003), four-eyes rule for live runs, campaigns and signed approvals, local web accounts |
| validation | `src/trustflow/validation/` | Plan which checks prove a path, check scope and roles, run them through a `CheckRunner` (PoC kit or demo), evidence. Sandbox sessions: start, Stop, expiry, cleanup (`domain/sessions.py`, Docker provisioner) |
| findings | `src/trustflow/findings/` | Findings per proven path, Markdown report, owner notifications, run files |
| web | `src/trustflow/web/`, `frontend/` | API (FastAPI routers, DTOs) and the UI: a React app on Cloudscape, AWS's open-source design system. Lists open details in a side panel; the attack graph (React Flow, dagre layout) opens a node's or a step's evidence, ATT&CK id, verdicts and fixes on click; login, campaigns, sessions and the web terminal (xterm.js). Built into `web/ui/`, no CDN |
| sandbox | `sandbox/` (package `trustflow_sandbox`, own image) | The validation sandbox of ADR 0006: MCP tool server (Stratus Red Team, Kubescape, kubectl) and the manual-mode console (`launch T1611 --live`), behind a policy signed by `governance`. Imports only `contracts` |
| lab | `lab/` | kind cluster + Kubernetes Goat, the test bench for real scans; `lab/sandbox/` opens a sandbox session against it |

Merge rule: same node id = one node; same (from, to, kind) = one edge. Edge status everywhere follows one rule:
the most recent exercised validation result wins (`exposure/domain/rules.py`).

## The measure

```
p(edge)   = confidence(status) x difficulty x precondition likelihood (conditional edges) x detection factor
p(path)   = product of its edges
Exposure  = sum over (entry, jewel) of value(jewel) x weight(entry) x max p(path)
```

All constants live in `trustflow.exposure.domain.model.Assumptions`. They are proposals for the team to calibrate on the
test bench. Every report includes a sensitivity view: on the SafeOps fixture the top-5 fix order **changes**
when likelihoods shift by +/-0.2, and the UI says so.

## Screenshots

| | |
| --- | --- |
| ![Attack paths](docs/screenshots/02-attack-paths.png) | ![Remediation](docs/screenshots/03-remediation.png) |
| ![Connections](docs/screenshots/04-connections.png) | |

## What is not here yet

- Collector adapters beyond Kubescape (KubeHound, Trivy, cloud IAM, GitOps, Hubble). KubeHound first: Kubescape
  misses RBAC paths through wildcard Roles (see `lab/README.md`).
- The intended graph from contracts and the drift view, with the compiler (axis 2).
- The rest of sandbox validation (ADR 0006): KubeHound and kit tools in the sandbox, recon and reporter agents
  (the validator agent is here), OIDC login (local accounts today).
- Snapshot history, SLA clocks over time, Postgres store (ADR 0002).
- Known model limit: the graph is OR-only. An edge needing two things at once is a conditional edge with a
  precondition likelihood, not an AND node.

## Decisions

`docs/adr/`: schemas as the only coupling (accepted), graph store (proposed), connections and scope (proposed),
licence (proposed: Apache-2.0).
