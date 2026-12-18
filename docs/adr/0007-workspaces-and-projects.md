# ADR 0007: A workspace holds projects; a project is one cluster

- Status: proposed
- Date: 2026-12-18
- Details: [docs/design/modules/workspace.md](../design/modules/workspace.md)

## Context

Until now a server showed one graph (`trustflow serve --graph ... --connections ...`), and the lab's files named
a kind cluster directly (`caFromKind`). An analyst works on several labs and clusters at once (a kind lab, a
staging EKS cluster, a customer's test cluster) and must not have to restart the server or edit code to add one.

## Decision

1. A **workspace** is a folder: the people (`team.yaml`), their logins, the key that signs session policies, the
   agent runtime, and `projects/`. Everything in it is local state: it stays out of git.
2. A **project** is a folder: one cluster (a kubectl context) or one graph without a cluster. It owns its
   connections, its sandbox targets, its declarations, its scans, `graph.yaml`, `snapshots/`, and its campaigns and
   sessions (`state/`). A project folder kept elsewhere (a fixture) can be linked into a workspace.
3. **Nothing names a cluster flavour.** `trustflow project add WS --context CTX` reads the API server, the CA and
   the cluster name through kubectl, writes the connection (a `kube_exec` token for the validator service account),
   and detects how a container reaches the API (kind: its docker network and control plane; elsewhere: the server
   kubectl uses). Sandboxes read the CA from the context (`caFromContext`). `caFromKind` stays for old files.
4. `trustflow project scan WS PROJECT` runs Kubescape from the sandbox image (offline frameworks) in a hardened
   container on that network, with the context's own credentials written for that scan only, merges the
   project's declarations, and keeps the previous graph in `snapshots/`.
5. The API is project-scoped: `/api/projects/{project}/...` and `/ws/projects/{project}/...`. `/api/projects`
   lists the projects; login is the workspace's. The older `/api/...` routes are the first project, so one-graph
   servers and their clients keep working. New project folders appear without a restart.
6. The UI has a project switcher in the top bar and a Projects page (one card per project: exposure, paths by
   tier, validated edges, whether sessions are on). Switching mounts the pages again, so nothing shows the
   previous project's data.

## Consequences

- One server, one login, many labs; campaigns and sessions never mix between projects.
- A context that signs in through a local program (EKS `aws eks get-token`, OIDC plugins) cannot be used by the
  scan container as it is: scan with a token or certificate context (a read-only service account). Sessions are
  not affected: they already mint their own tokens through the connection's `execCommand` on the host.
- `trustflow.workspace` is a module like the others, under the same coupling rules (ADR 0005).
