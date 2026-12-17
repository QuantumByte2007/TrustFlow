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

## 3. Scan with Kubescape (1 min)

Kubescape runs as a container on kind's Docker network (the Windows binary can hang on first run):

```bash
kind get kubeconfig --name trustflow-lab --internal > out/lab/kubeconfig-internal
docker run --rm --network kind -e KS_SKIP_UPDATE_CHECK=true -e KUBECONFIG=/kube/config \
  -v "$PWD/out/lab/kubeconfig-internal:/kube/config:ro" -v "$PWD/out/lab:/out" \
  quay.io/kubescape/kubescape-cli:latest scan --format json --format-version v2 --output /out/kubescape-goat.json
```

On Git Bash for Windows, prefix the `docker run` with `MSYS_NO_PATHCONV=1`.

## 4. Analyse and view

```bash
trustflow adapt kubescape out/lab/kubescape-goat.json -o out/lab/kubescape-goat.yaml --name goat-lab
trustflow merge out/lab/kubescape-goat.yaml lab/goat/declarations.yaml -o out/lab/goat.yaml --name goat-lab
trustflow analyze out/lab/goat.yaml
trustflow serve --graph out/lab/goat.yaml --connections lab/goat/connections.yaml --port 5000
```

On Windows, ports 6932-9280 may be reserved by Hyper-V; hence `--port 5000`.

## What the first real scan showed (2026-12-17, Kubescape v3.0.46)

| Goat scenario | Found by TrustFlow? |
| --- | --- |
| DIND exploitation (`health-check`, container runtime socket) | Yes: any pod → health-check → node |
| Container escape (`system-monitor`, privileged + host `/`) | Yes: any pod → system-monitor → node |
| RBAC least privileges (`big-monolith-sa` reads every secret) | **No**: Kubescape C-0015 passes a Role with `resources: ["*"]`. Needs the KubeHound adapter. Tracked by an `xfail` test |
| kind's own CNI (`kindnet`, host network) | Reported; expected for a CNI, noise for prioritisation |

The real report is kept as `fixtures/kubescape/goat-lab-kubescape-v3.0.46.json`; `tests/test_kubescape.py` checks
these results on every run.

## Teardown

```bash
kind delete cluster --name trustflow-lab
```
