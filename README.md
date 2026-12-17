# TrustFlow

Contract-driven Zero Trust GitOps and continuous threat exposure management (CTEM) for Kubernetes and cloud.
TrustFlow answers one question for a running system: **what can an attacker actually reach, what is it worth,
and what is the cheapest change that stops it?** Design: see the team's *TrustFlow design document*.

> Status: `0.1.0.dev0`, week 1. The exposure graph core, the schemas and the Connections scope policy run.
> Collectors, the policy compiler and validation are not started yet (see "What is not here yet").

![Overview](docs/screenshots/01-overview.png)

## Quick start

```bash
pip install -e ".[dev]"
pytest -q                                              # 50 tests
trustflow analyze fixtures/safeops/graph.yaml          # paths, exposure, choke points, cheapest cut
trustflow serve --graph fixtures/safeops/graph.yaml --connections fixtures/safeops/connections.yaml
# open http://127.0.0.1:8080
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

| Part | Where | Notes |
| --- | --- | --- |
| Schemas: `GraphSnapshot` (`Node`, `Edge`), `Evidence`, `Connection`, contract `exposure` block | `src/trustflow/schemas/`, `schemas/*.json` | The only coupling between components (ADR 0001) |
| Connections and scope policy | `src/trustflow/connections/` | Federated auth only, deny by default, sandbox + approval for validation (ADR 0003) |
| Graph engine | `src/trustflow/graph/` | Paths, exposure score, SLA tiers, choke points, weighted minimum cut, fix ranking per person-day, sensitivity view |
| OpenGraph export | `src/trustflow/export/opengraph.py` | Explore the graph in BloodHound CE (not yet tested against a live instance) |
| API and UI | `src/trustflow/api/` | Overview, Attack Paths, Remediation, Connections |
| Ground truth | `fixtures/safeops/` | SafeOps review of 2026-12-14: 25 nodes, 26 edges, 9 paths, every edge with file:line evidence |
| Kubescape adapter | `src/trustflow/adapters/kubescape.py` | 11 controls mapped to edges (privileged, hostPath, host PID/IPC, capabilities, hostNetwork, SA token automount, credentials in config, list secrets, external facing, no NetworkPolicy). Tested on a **synthetic** report written to the opa-utils v2 schema; a real scan from the test bench is still needed. |
| Snapshot merge | `src/trustflow/graph/merge.py` | Same node id = one node; same (from, to, kind) = one edge; strongest status wins, refuted stays refuted. |
| Graph diff and CI gate | `src/trustflow/graph/diff.py`, `docs/examples/graph-gate.yml` | Exit 1 when the head graph has a new path at or above the chosen tier. |
| Dashboard | `src/trustflow/api/dashboard.py`, `static/app.js` | Modelled on the RBVM dashboard: same Chart.js 4.4.4, chartjs-chart-sankey 0.12.0, Sortable 1.15.2, Inter and JetBrains Mono, all vendored (no CDN). SLA clock = snapshot time minus the newest edge's firstSeen; `+7/+30/+90 d` projects lateness if nothing is fixed. |

## The measure

```
p(edge)   = confidence(status) x difficulty x precondition likelihood (conditional edges) x detection factor
p(path)   = product of its edges
Exposure  = sum over (entry, jewel) of value(jewel) x weight(entry) x max p(path)
```

All constants live in `trustflow.graph.model.Assumptions`. They are proposals for the team to calibrate on the
test bench. Every report includes a sensitivity view: on the SafeOps fixture the top-5 fix order **changes**
when likelihoods shift by +/-0.2, and the UI says so.

## Screenshots

| | |
| --- | --- |
| ![Attack paths](docs/screenshots/02-attack-paths.png) | ![Remediation](docs/screenshots/03-remediation.png) |
| ![Connections](docs/screenshots/04-connections.png) | |

## What is not here yet

- Collector adapters (KubeHound, Kubescape, Trivy, cloud IAM, GitOps, Hubble). Weeks 1 to 4.
- The intended graph from contracts and the drift view. Weeks 3 and 4, with the compiler (axis 2).
- Validation engine, Stratus Red Team / Kimera adapters, evidence ingestion. Weeks 5 and 6 (axis 4).
- Snapshot history, SLA clocks over time, Postgres store (ADR 0002).
- Known model limit: the graph is OR-only. An edge needing two things at once is a conditional edge with a
  precondition likelihood, not an AND node.

## Decisions

`docs/adr/`: schemas as the only coupling (accepted), graph store (proposed), connections and scope (proposed),
licence (proposed: Apache-2.0).
