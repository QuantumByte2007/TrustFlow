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
| `CollectorAdapter` | `kubescape.py`, `kubehound.py` | `CloudIamAdapter`, Trivy |
| `ReportStore` | Files under the project's `reports/` | Object storage |
| `DeclarationsProvider` | `declarations.yaml` | The contract compiler (axis 2) |

Adding a tool = one adapter class + one `register` line. No other module changes.

## Collectors

`trustflow project scan WS PROJECT --collectors kubescape kubehound` runs each collector against the project's
kubectl context, converts each report and merges them with the project's declarations (workspace.md).

| Collector | Runs as | Report | Adds |
| --- | --- | --- | --- |
| Kubescape | `kubescape_scan.py`: the sandbox image, a hardened container on the cluster's docker network | posture JSON v2 | misconfigurations that open a step: privileged, hostPath, host PID/IPC, capabilities, internet exposure, no network policy |
| KubeHound 1.6.7 | `kubehound_scan.py`: the host binary (`tools.kubehound` in workspace.yaml) and its docker backend on 127.0.0.1 | `{runID, vertices, edges, workloads}`, read over Gremlin (`kubehound_graph.py`) | identity and RBAC paths: token theft, identity assumption, permission sets, pod exec/patch/create, escapes per technique |

### How KubeHound's graph becomes TrustFlow's

KubeHound's graph is finer than TrustFlow's; `kubehound.py` folds it onto the nodes Kubescape uses, so the two
merge:

| KubeHound | TrustFlow |
| --- | --- |
| Container, Pod | the pod's workload `k8s/<Kind>/<ns>/<name>` (owner chain read with kubectl at scan time); static pods stay Pods |
| Node | `k8s/Node/*`, the "any node" crown jewel. Edges out of a node are not modelled |
| Identity | `k8s/ServiceAccount/<ns>/<name>`, `k8s/User/<name>`, `k8s/Group/<name>` |
| PermissionSet, Volume | not nodes: `SA -PERMISSION_DISCOVER-> Role -POD_EXEC-> Pod` is one edge `SA -POD_EXEC-> workload`, the chain as evidence |
| a PermissionSet whose rules get or list secrets | `CAN_LIST_SECRETS` to `k8s/Secret/*/*` (Kubescape's edge kind); the namespace it covers is in the evidence |
| Endpoint behind a Service (exposure 3) | `ENDPOINT_EXPLOIT` from `ANY_POD` to the workload, conditional (0.5) |

Kubescape's RBAC results (C-0015) name their subject the same way: a service account keeps its namespace
(`k8s/ServiceAccount/<ns>/<name>`), users and groups are cluster-wide (`k8s/User/<name>`, `k8s/Group/<name>`), and
the secrets edge says where its binding applies (`reads secrets in <ns>` for a RoleBinding, `every namespace` for
a ClusterRoleBinding). Before, a subject's id lost its namespace and the two collectors kept two nodes for one
account; the permission check (validation) needs the namespace to name the account.

ATT&CK ids come from each KubeHound edge (`attckTechniqueID`). On the Goat lab, KubeHound adds the paths
Kubescape misses: `hunger-check-deployment -> big-monolith-sa -> every secret` (Goat's RBAC scenario).

KubeHound on Windows (1.6.7): the dump is taken uncompressed and ingested as a folder (its archive path extracts to
a hard-coded `/tmp/`), and a backend that already answers on Gremlin is used as it is (`backend up` waits on a
health check that times out on slow machines). `kubehound backend down` stops the backend.
