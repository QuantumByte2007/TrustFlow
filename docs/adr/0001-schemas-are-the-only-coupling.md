# ADR 0001: Versioned schemas are the only coupling between components

- Status: accepted (design document, section "Core data contracts")
- Date: 2026-12-15

## Context

TrustFlow integrates many tools (KubeHound, Kubescape, Trivy, Checkov, Kyverno, Cilium, Falco,
Stratus Red Team, Kimera) and is built by four people in parallel. Direct calls between
components would make every tool swap and every late deliverable block the others.

## Decision

Components exchange only these versioned documents:

| Schema | File | Producer | Consumer |
| --- | --- | --- | --- |
| `Node`, `Edge` (inside a `GraphSnapshot`) | `src/trustflow/contracts/graph.py` | collector adapters, compiler | graph engine, API, exporters |
| `Evidence` | `src/trustflow/contracts/evidence.py` | validation engine, collectors | graph engine, audit log |
| `Connection` | `src/trustflow/contracts/connection.py` | users (Git or UI) | collectors, validation engine, policy |
| `SecurityContract.spec.exposure` | `src/trustflow/contracts/contract.py` | service teams | intended-graph builder |

JSON Schema files are generated into `schemas/` by `trustflow schemas` and checked in CI, so
non-Python components (Go adapters, the UI) can validate against them.

## Consequences

- Each axis can work against fixtures before the producing axis is ready.
- A schema change needs a new ADR and a version bump of `schemaVersion`.
