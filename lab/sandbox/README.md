# A sandbox session against the kind lab

Prerequisites: the lab of [../README.md](../README.md) running, the image built once:

```bash
docker build -f sandbox/Dockerfile -t trustflow-sandbox:dev .
```

## Manual mode: the attack box

Sessions start from the web UI (below). The operator gets a real bash shell in the box:

```
tf s-... /work $ k get pods -n big-monolith
tf s-... /work $ tf techniques
tf s-... /work $ tf launch T1611 --live        # asks: hostpath-volume or privileged-pod
  => k8s.privilege-escalation.privileged-pod: HOLDS: the cluster let it happen
tf s-... /work $ kubectl get secrets -n big-monolith > /tmp/secrets.txt
tf s-... /work $ tf finding add -t "big-monolith-sa reads its namespace's secrets" --worked -a T1552.007 \
                   --evidence /tmp/secrets.txt
tf s-... /work $ tf cleanup
```

The box reaches only the cluster's API (`box.network: api-only`), the home folder persists between the project's
sessions, and the whole shell is recorded. See [docs/design/03-validation-sandbox.md](../../docs/design/03-validation-sandbox.md),
section 4. `lab/sandbox/session.sh` still starts a box by hand, without the web.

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

The same sessions, started and watched from the dashboard of the lab's workspace ([lab/README.md](../README.md),
section 3). Each person who logs in needs a password (read from the prompt, at least 12 characters; the hashes go
to the workspace's `users.yaml`, which git ignores):

```bash
trustflow user-set technician --workspace out/workspace
trustflow user-set lab-owner  --workspace out/workspace
trustflow serve --workspace out/workspace --port 5000
```

One project, one server, without a workspace, still works: `trustflow serve --graph ... --connections ... --team
... --users ... --state ... --key ... --sandbox ...`.

Then on http://127.0.0.1:5000, with the Goat project open (the project menu in the top bar), Validation:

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
