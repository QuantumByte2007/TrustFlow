# Module: workspace

## Job

Know which projects exist and where their files are. A workspace is a folder of projects plus what they share
(people, logins, signing key, agent runtime); a project is one cluster or one graph (ADR 0007).

## Layout on disk

```
<workspace>/
  workspace.yaml            name; team, users, key; agents (default for every project); projects (linked folders);
                            tools: collector binaries, e.g. {kubehound: tools/kubehound.exe}
  team.yaml  users.yaml  keys/policy-signing.key  state/cookie.key
  projects/<id>/
    project.yaml            name, description, cluster: {context, kubeconfig}
    connections.yaml        what TrustFlow may touch (scope, techniques)
    sandbox.yaml            how sandboxes reach the cluster (optional: without it, no sessions)
    declarations.yaml       crown jewels and entry points a scanner cannot know
    graph.yaml  snapshots/  scans/  state/{campaigns,sessions}
```

## Public interface (`api.py`)

| Name | What |
| --- | --- |
| `WorkspaceSpec` | root, name, team, users, key, agents, projects; `project(id)` |
| `ProjectSpec` | id, name, description, root, cluster; the paths of its files; `scanned` |
| `Cluster` | a kubectl context, and the kubeconfig that holds it |
| `project_id(text)` | a folder or a context name as an id |

Adapters: `files.py` (load, init, write a project, link a folder) and `kubeconfig.py` (a context's server, CA and
cluster; how a container reaches it; a self-contained kubeconfig for a scan). The CLI and the web layer reach
them through `bootstrap` (`load_workspace`, `workspace_auth`, `project_services`, `workspace_files`, `kube`).

## Who uses it

- `bootstrap.project_services(ws, project, auth)`: one project's governance and session service, over its own
  `state/`, with the workspace's team, logins and key.
- `web/projects.py`: the registry of loaded projects (`Projects`), and which project a request names.
- `cli/workspace.py`: `workspace init|show`, `project add|link|scan`, and `serve --workspace`.

## Commands

```bash
trustflow workspace init out/workspace --name "Purple team lab" --agents-url http://127.0.0.1:5100
trustflow user-set technician --workspace out/workspace
trustflow project add out/workspace --context kind-trustflow-lab --id goat --apply-rbac
trustflow project scan out/workspace goat --collectors kubescape kubehound
trustflow project link out/workspace fixtures/safeops
trustflow serve --workspace out/workspace --port 5001
```
