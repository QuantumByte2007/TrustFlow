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
2.3, use `mode="legacy"`). The agent runtime (migration step 8) will do exactly this.

**Stop**: `docker exec <container> trustflow-sandbox stop`. From then on only `stratus_cleanup` and
`session_status` run. Every call, output line and refusal is in `/work/events.jsonl` inside the container.

Check that nothing is left: `kubectl --context kind-trustflow-lab get ns | grep stratus` prints nothing.
