# adapters

Python adapters live in `src/trustflow/discovery/adapters/` and register in `discovery/api.py` (Kubescape today). This folder is for adapters written
in other languages (for example a Go KubeHound exporter). Every adapter writes a `GraphSnapshot`
(`schemas/graph-snapshot.schema.json`); nothing else is shared with the core.

| Tool | Status | Owner |
| --- | --- | --- |
| Kubescape (JSON v2) | `trustflow adapt kubescape` - mapping tested on a synthetic report | axis 3 |
| KubeHound | waiting for a real export from the kind test bench | axis 3 |
| Cloud IAM (Pod Identity, IRSA, Secrets Manager) | not started | axis 1 |
| Trivy, Checkov | not started | axis 2 |
| Falco, Hubble | not started | axis 4 |
