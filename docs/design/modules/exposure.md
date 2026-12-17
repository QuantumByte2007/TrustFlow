# Module: exposure

- Lives in: `core` · Package: `trustflow.exposure` · Suggested owner: axis 3

## Job

Hold the attack graph and compute everything about it: paths, exposure score, SLA tiers, choke points, cheapest
cut, fix ranking, sensitivity, diff between two snapshots, merge of several. It also owns the **edge status rule**:
it is the only module that changes an edge's status.

## Public interface (`api.py`)

| Call | Returns |
| --- | --- |
| `current()` | The current snapshot |
| `report()` | `ExposureReport`: paths, score, tiers, choke points, cut, ranking, sensitivity |
| `diff(base, head, fail_on)` | `GateResult` for the CI gate |
| `merge(snapshots, name)` | A merged snapshot, saved |
| `apply_evidence(evidence)` | Status changes, published as `EdgeStatusChanged` |

Events: consumes `SnapshotIngested`, `EvidenceRecorded`; publishes `SnapshotAnalysed`, `EdgeStatusChanged`.

## Class diagram

```mermaid
classDiagram
    direction LR
    class ExposureFacade {
        +current() GraphSnapshot
        +report() ExposureReport
        +diff(base, head, failOn) GateResult
        +merge(snapshots, name) GraphSnapshot
        +apply_evidence(evidence) list
    }
    class SnapshotRepository {
        <<port>>
        +latest() GraphSnapshot
        +get(ref) GraphSnapshot
        +save(snapshot) ref
    }
    class ExposureEngine {
        +analyze(snapshot) ExposureReport
    }
    class AttackGraph {
        +entries() list
        +jewels() list
        +likelihood(edge) float
        +without(node) AttackGraph
    }
    class PathFinder
    class TierPolicy
    class CutPlanner
    class FixRanker
    class EdgeStatusPolicy {
        +next(current, verdict, strength) EdgeStatus
    }
    class SnapshotDiffer
    class SnapshotMerger

    ExposureFacade --> SnapshotRepository
    ExposureFacade --> ExposureEngine
    ExposureFacade --> SnapshotDiffer
    ExposureFacade --> SnapshotMerger
    ExposureFacade --> EdgeStatusPolicy
    ExposureEngine ..> AttackGraph : builds
    ExposureEngine --> PathFinder
    ExposureEngine --> TierPolicy
    ExposureEngine --> CutPlanner
    ExposureEngine --> FixRanker
    SnapshotMerger --> EdgeStatusPolicy
```

`EdgeStatusPolicy` is the single place for the status rule (today `src/trustflow/exposure/domain/rules.py`). Decided
2026-12-17: the most recent exercised result wins; within one run, one holding technique validates the edge.

## Edge status

```mermaid
stateDiagram-v2
    [*] --> static : found by a scan or a review
    [*] --> conditional : holds only if a precondition is met
    conditional --> static : a stronger source confirms it
    static --> validated : exercised step holds
    conditional --> validated : exercised step holds
    static --> refuted : exercised step blocked
    conditional --> refuted : exercised step blocked
    validated --> refuted : re-test blocked, after a fix
    refuted --> validated : re-test holds, a regression
```

Only an **exercised** step changes a status; a supporting check adds evidence only.

## Ports and adapters

| Port | Adapter today | Later |
| --- | --- | --- |
| `SnapshotRepository` | `YamlSnapshotRepository` (project folder, `snapshots/`) | `PostgresSnapshotRepository` (ADR 0002) |

## From today's code

`graph/model.py`, `graph/analysis.py`, `graph/diff.py`, `graph/merge.py`, the status part of
`validation/findings.py` (`apply_to_graph`), and `api/dashboard.py` (SLA, owners, flows, history).
