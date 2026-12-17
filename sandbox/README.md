# trustflow-sandbox

The validation sandbox of ADR 0006: one disposable container per session, holding the MCP tool server (for the
agent) and the console (for the technician). Design: [docs/design/modules/sandbox.md](../docs/design/modules/sandbox.md).
Try it on the kind lab: [lab/sandbox/README.md](../lab/sandbox/README.md).

| Command | Does |
| --- | --- |
| `trustflow-sandbox console` | The manual-mode console (`help`, `techniques`, `launch T1611 --live`, `cleanup`, `status`, `exit`) |
| `trustflow-sandbox mcp --http` | MCP over streamable HTTP on :8811, `Authorization: Bearer $TRUSTFLOW_SESSION_TOKEN` |
| `trustflow-sandbox mcp` | MCP over stdio |
| `trustflow-sandbox stop` | Stop: from then on only cleanup and status run |
| `trustflow-sandbox selfcheck` | Verify the policy signature, list the tools this session gets |

Inputs (mounted read-only by the provisioner): `/etc/trustflow/policy.json` (signed session policy),
`/etc/trustflow/policy.pub` (core's public key), `/etc/trustflow/kubeconfig` (short-lived, scoped token).
The only writable place is `/work`: events (`events.jsonl`), state, reports.

The package imports nothing from the core but `trustflow.contracts` (checked by `lint-imports`).
