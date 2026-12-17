# Module: discovery

- Lives in: `core` · Package: `trustflow.discovery` · Suggested owners: axis 3 (Kubernetes), axis 1 (cloud IAM)

## Job

Turn a tool's raw report into a snapshot, and merge it with the declarations (entry points and crown jewels that
no scanner can know). Discovery never runs a tool itself: reports arrive by upload, or from a sandbox session
(`kubescape_scan`, `kubehound_ingest`).

## Public interface (`api.py`)

| Call | Returns |
| --- | --- |
| `ingest(tool, report_ref)` | `IngestSummary`: snapshot ref, controls mapped, items skipped |
| `supported_tools()` | The tools with an adapter |

Events: consumes `ToolCallFinished` for scan tools (auto-ingest when the campaign allows it); publishes
`SnapshotIngested`.

## Class diagram

```mermaid
classDiagram
    direction LR
    class DiscoveryFacade {
        +ingest(tool, reportRef) IngestSummary
        +supported_tools() list
    }
    class CollectorAdapter {
        <<port>>
        +tool str
        +to_snapshot(report) GraphSnapshot
    }
    class AdapterRegistry {
        +get(tool) CollectorAdapter
        +register(adapter)
    }
    class ReportStore {
        <<port>>
        +read(ref) bytes
        +save(tool, data) ref
    }
    class DeclarationsProvider {
        <<port>>
        +declarations() GraphSnapshot
    }
    class KubescapeAdapter
    class KubeHoundAdapter
    class CloudIamAdapter

    DiscoveryFacade --> AdapterRegistry
    DiscoveryFacade --> ReportStore
    DiscoveryFacade --> DeclarationsProvider
    AdapterRegistry o-- CollectorAdapter
    CollectorAdapter <|.. KubescapeAdapter
    CollectorAdapter <|.. KubeHoundAdapter
    CollectorAdapter <|.. CloudIamAdapter
```

The merge itself is `exposure.merge`: discovery produces, exposure decides.

## Ports and adapters

| Port | Adapter today | Later |
| --- | --- | --- |
| `CollectorAdapter` | `KubescapeAdapter` | `KubeHoundAdapter`, `CloudIamAdapter`, Trivy |
| `ReportStore` | Files under the project's `reports/` | Object storage |
| `DeclarationsProvider` | `declarations.yaml` | The contract compiler (axis 2) |

Adding a tool = one adapter class + one `register` line. No other module changes.

## From today's code

`adapters/kubescape.py`; the `adapt` and `merge` CLI commands.
