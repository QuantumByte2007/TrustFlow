# ADR 0002: Graph store for the MVP

- Status: proposed (open decision in the design document)
- Date: 2026-12-15

## Context

The MVP graphs are small (tens to a few thousand edges). The analysis (paths, scores,
cuts) runs in NetworkX in memory. Persistence is only needed for snapshots and history.

## Decision (proposed)

- Snapshots are JSON files (`GraphSnapshot`), one per collection run, behind a `SnapshotStore`
  interface (`SnapshotRepository` in `src/trustflow/exposure/ports.py`, today implemented by `exposure/adapters/yaml_snapshots.py`).
- Analysis loads a snapshot into NetworkX.
- Postgres replaces the file store when history queries (SLA clocks over months) are needed.
  The interface does not change.

## Consequences

- No database to run during weeks 1 and 2.
- Snapshot diffs (graph diff for the CI gate) are plain file comparisons.
