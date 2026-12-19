# TrustFlow lab: a local vulnerable cluster

A kind cluster running [Kubernetes Goat](https://github.com/madhuakula/kubernetes-goat), scanned with Kubescape
and analysed by TrustFlow. It is the test bench for collectors and, later, for the sandbox (ADR 0006).

**Kubernetes Goat is deliberately vulnerable.** Run it only on this local kind cluster. Do not use Goat's
`access-kubernetes-goat` scripts: they port-forward on `0.0.0.0`, which exposes the vulnerable apps to your whole
network. Use the `127.0.0.1` commands below.

## 1. Cluster (2 min)

```bash
kind create cluster --config lab/kind-cluster.yaml          # context: kind-trustflow-lab
```

## 2. Kubernetes Goat (5-10 min, image pulls)

Clone it **outside** this repository, then apply its scenarios on the lab context only:

```bash
git clone --depth 1 https://github.com/madhuakula/kubernetes-goat.git ../trustflow-labs/kubernetes-goat
cd ../trustflow-labs/kubernetes-goat
C="--context kind-trustflow-lab"
kubectl $C apply -f scenarios/insecure-rbac/setup.yaml
helm --kube-context kind-trustflow-lab install metadata-db scenarios/metadata-db/
for s in batch-check/job.yaml build-code/deployment.yaml cache-store/deployment.yaml health-check/deployment.yaml \
         hunger-check/deployment.yaml internal-proxy/deployment.yaml kubernetes-goat-home/deployment.yaml \
         poor-registry/deployment.yaml system-monitor/deployment.yaml hidden-in-layers/deployment.yaml; do
  kubectl $C apply -f scenarios/$s
done
kubectl $C get pods -A                                       # wait until all are Running
```

Goat's home page, on localhost only: `kubectl --context kind-trustflow-lab port-forward --address 127.0.0.1 deploy/kubernetes-goat-home-deployment 1234:80`

## 3. A workspace with the lab as a project (2 min)

The lab is one project of a workspace (ADR 0007); nothing below is specific to kind except the context's name.

```bash
trustflow workspace init out/workspace --name "Purple team lab" --agents-url http://127.0.0.1:5100
trustflow user-set technician --workspace out/workspace       # and lab-owner: password from stdin
trustflow project add out/workspace --context kind-trustflow-lab --id goat --name "Kubernetes Goat (kind)" \
  --apply-rbac                                                # the validator service account (any cluster)
cp lab/goat/declarations.yaml out/workspace/projects/goat/    # what is valuable in Goat
```

`project add` reads the API server and CA through kubectl and detects that a kind cluster is reached on the
`kind` docker network at `https://trustflow-lab-control-plane:6443`. For another cluster, pass its context; check
`--network` and `--api-server` if a container on this machine reaches it differently than kubectl does.

## 4. Scan, analyse and view (1-2 min)

```bash
trustflow project scan out/workspace goat                     # Kubescape from the sandbox image, offline
trustflow project scan out/workspace goat --collectors kubescape kubehound   # + identity and RBAC paths
trustflow project check out/workspace goat                    # again: ask the cluster about each permission edge
trustflow project link out/workspace fixtures/safeops         # optional: a second project to compare
trustflow serve --workspace out/workspace --port 5000
```

KubeHound needs its binary (v1.6.7, from github.com/DataDog/KubeHound releases; check its SHA-256) named in the
workspace, `tools: {kubehound: <path>}` in `workspace.yaml`, or `--kubehound PATH`. Its backend (JanusGraph,
MongoDB, a notebook UI) runs in docker on 127.0.0.1 and stays up between scans; `kubehound backend down` stops it.

The scan runs Kubescape in a hardened container on the cluster's docker network, with the context's own
credentials written for that scan only, and keeps the previous `graph.yaml` in the project's `snapshots/`. The
sandbox image must be built first ([sandbox/README.md](../sandbox/README.md)); or scan by hand and pass the
report: `trustflow project scan out/workspace goat --report kubescape.json`.

Each scan ends with a permission check: for every edge that stands for a permission (reading secrets, exec into
pods, listing tokens...), the cluster's authorizer says whether that identity holds it, as a SubjectAccessReview.
Allowed validates the edge, denied refutes it. Read-only; `--no-permission-check` skips it. On Goat all 219
permission edges come back allowed, each with the binding that grants it (Findings, Permissions tab).

On Windows, ports 6932-9280 may be reserved by Hyper-V; hence `--port 5000`.

## What the first real scan showed (2026-12-17, Kubescape v3.0.46)

| Goat scenario | Found by TrustFlow? |
| --- | --- |
| DIND exploitation (`health-check`, container runtime socket) | Yes: any pod → health-check → node |
| Container escape (`system-monitor`, privileged + host `/`) | Yes: any pod → system-monitor → node |
| RBAC least privileges (`big-monolith-sa` reads every secret) | **No**: Kubescape C-0015 passes a Role with `resources: ["*"]`. **KubeHound finds it** (`hunger-check-deployment -> big-monolith-sa -> every secret`): scan with `--collectors kubescape kubehound` |
| kind's own CNI (`kindnet`, host network) | Reported; expected for a CNI, noise for prioritisation |

The real report is kept as `fixtures/kubescape/goat-lab-kubescape-v3.0.46.json`; `tests/test_kubescape.py` checks
these results on every run.

## Teardown

```bash
kind delete cluster --name trustflow-lab
```
