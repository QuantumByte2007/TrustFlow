# adapters

Python adapters live in `src/trustflow/discovery/adapters/` and register in `discovery/api.py` (Kubescape, KubeHound). This folder is for adapters written
in other languages (for example a Go KubeHound exporter). Every adapter writes a `GraphSnapshot`
(`schemas/graph-snapshot.schema.json`); nothing else is shared with the core.

| Tool | Status | Owner |
| --- | --- | --- |
| Kubescape (JSON v2) | `trustflow project scan --collectors kubescape`; tested on a real Goat scan | axis 3 |
| KubeHound 1.6.7 | `trustflow project scan --collectors kubehound`; tested on a real Goat export | axis 3 |
| Cloud IAM (Pod Identity, IRSA, Secrets Manager) | not started | axis 1 |
| Trivy, Checkov | not started | axis 2 |
| Falco, Hubble | not started | axis 4 |
