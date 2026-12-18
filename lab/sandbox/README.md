# A sandbox session against the kind lab

Prerequisites: the lab of [../README.md](../README.md) running, the image built once:

```bash
docker build -f sandbox/Dockerfile -t trustflow-sandbox:dev .
```

## Manual mode: the console

```bash
lab/sandbox/session.sh
```

The script applies [validator-rbac.yaml](validator-rbac.yaml), mints a 30-minute token for the
`trustflow-validator` ServiceAccount, issues a session policy signed with `out/keys/policy-signing.key`
(`trustflow session-policy`, operator `technician`, approved by `lab-owner`), and starts the container
hardened as ADR 0006 says: read-only root, `/work` on tmpfs, all capabilities dropped, no-new-privileges,
CPU, memory and PID limits, network `kind` only.

```
trustflow:s-...> techniques
trustflow:s-...> launch T1611 --live        # asks: hostpath-volume or privileged-pod
  => k8s.privilege-escalation.privileged-pod: HOLDS: the cluster let it happen
trustflow:s-...> launch T1098.006 --live
  => k8s.persistence.create-admin-clusterrole: BLOCKED: the cluster refused it
trustflow:s-...> cleanup
trustflow:s-...> exit
```

Both verdicts are real: the ServiceAccount may create privileged pods but not ClusterRoles. Without `--live`,
`launch` only explains what it would do.

## Agentic mode: MCP over HTTP

```bash
lab/sandbox/session.sh mcp      # prints the URL and the bearer token
```

Connect an MCP client to `http://127.0.0.1:8811/mcp` with `Authorization: Bearer <token>` (with the Python SDK
2.3, use `mode="legacy"`). The agent runtime (`trustflow-agents`) does exactly this.

**Stop**: `docker exec <container> trustflow-sandbox stop`. From then on only `stratus_cleanup` and
`session_status` run. Every call, output line and refusal is in `/work/events.jsonl` inside the container.

Check that nothing is left: `kubectl --context kind-trustflow-lab get ns | grep stratus` prints nothing.

## From the web UI

The same sessions, started and watched from the dashboard. Set a password for each person who logs in (read from
the prompt, at least 12 characters; hashes go to `out/lab-web/users.yaml`, which git ignores):

```bash
trustflow keygen -o out/keys                             # once, if not done already
trustflow user-set technician --team lab/goat/team.yaml --users out/lab-web/users.yaml
trustflow user-set lab-owner  --team lab/goat/team.yaml --users out/lab-web/users.yaml
trustflow serve --graph out/lab/goat.yaml --connections lab/goat/connections.yaml --port 5000 \
  --team lab/goat/team.yaml --users out/lab-web/users.yaml --state out/lab-web/state \
  --key out/keys/policy-signing.key --sandbox lab/goat/sandbox.yaml
```

Then on http://127.0.0.1:5000/#sessions:

1. `technician` requests a campaign (manual or agentic, live or not, the techniques).
2. `lab-owner` logs in and approves it. You cannot approve your own campaign.
3. `technician` starts the session. Manual: the terminal opens, type `help`, `launch T1611 --live`. Agentic: the
   agent runtime gets the session and the terminal shows its reasoning (magenta `#` lines), each tool call and each
   verdict as they happen. The panel shows the agent's progress and verdicts.
4. Stop ends it: cleanup runs and the container is removed. `exit` in the console does the same.

Agentic sessions need the agent runtime running next to the dashboard (Ollama with the model pulled):

```bash
ollama pull qwen2.5:7b
trustflow-agents serve --port 5100 --model qwen2.5:7b --token-file out/keys/agents.token
```

Try a model without a cluster or an approval first (simulated stratus answers, real model, real MCP server):

```bash
python lab/agents/model_check.py --model qwen2.5:7b --runs 3
```

`lab/goat/sandbox.yaml` says which image to run, how the container reaches the lab's API server, and where the
agent runtime is (`agents:`).
