# Actors

Who uses TrustFlow, what each one needs from it, and what each one may do. The roles are enforced by
`trustflow validate` (see `fixtures/safeops/team.yaml` for an example team file) and recorded in every run.

| Actor | Who, typically | What they need from TrustFlow | Main surfaces |
| --- | --- | --- | --- |
| **Governance** | CISO, risk owner, compliance lead | Is exposure going down? Which crown jewels are at risk, are SLAs met, what is accepted risk? Approve live validation. | Overview dashboard, Findings, `trustflow findings show` |
| **Exposure analyst** | Security architect, blue-team lead | Keep the graph true: declare crown jewels and entry points, triage paths, choose what to validate, turn validated paths into findings with an owner. | Attack Paths, Remediation, `trustflow analyze`, `validate plan` |
| **Validator** | Offensive / security engineer, red team | Prove or refute edges on an authorized sandbox with the PoC kit, inside a scope, with evidence and no secret leaks. | `trustflow validate plan / run`, Validation page |
| **Remediation owner** | Team that owns a crown jewel or a pivot (platform, data, identity) | What is broken in my area, why it matters, what to change, by when; ask for a re-test after the fix. | Findings, notifications, `trustflow diff` in CI |
| **Platform admin** | Whoever runs TrustFlow | Connections, scopes, technique allowlists, who holds which role. | `connections.yaml`, `team.yaml`, Connections page |
| **Agent** (non-human) | An automated validator (LLM agent or scheduler) | The same tools as a validator, through the same CLI/API, with `--json` output. | `trustflow validate ... --json` (MCP server later) |

## Permissions

| Action | Governance | Analyst | Validator | Remediation owner | Admin | Agent |
| --- | --- | --- | --- | --- | --- | --- |
| Read graph, paths, findings | yes | yes | yes | own area | yes | yes |
| Plan a validation | - | yes | yes | - | - | yes |
| Run a read-only check (`--dry-run`, the default) | - | - | yes | - | - | yes |
| Run a live check (changes the sandbox for minutes) | - | - | yes, with an approval | - | - | yes, with an approval |
| Approve a live run | yes (role `approver`) | yes if also `approver` | not their own run | - | - | **never** |
| Publish findings to the team | yes | yes | yes | - | - | yes |
| Accept a risk (close a finding without a fix) | **only** | - | - | - | - | never |
| Change scopes, connections, team roles | - | - | - | - | **only** | never |

## Rules the tool enforces

1. **Scope first.** Every check runs through a Connection. The technique must be on the allowlist, the target namespaces
   inside the scope, and validation only goes to a connection marked `sandbox`. (ADR 0003)
2. **Four eyes for live checks.** A live run needs `--approved-by`. The approver holds the `approver` role, is a human,
   and is not the operator.
3. **Agents never approve.** An agent can plan and run read-only checks on its own. Live checks wait for a human approval.
4. **The kit keeps its own guard.** TrustFlow cannot set `I_AM_AUTHORIZED` or the expected kube context: a person
   attests to those in the kit's `config.env`. TrustFlow only turns the kit's live gates on for an approved run.
5. **Evidence, not opinions.** A finding is built from verdicts (`holds`, `blocked`, `error`) with the check, its
   pass condition, the log file and who ran and approved it. Secret values never enter TrustFlow.
6. **Exercised vs supporting.** Only a check that exercises an edge changes its status (`validated` if it holds,
   `refuted` if it does not). Configuration checks add evidence and leave the status alone.

## Where each actor sits in the CTEM loop

```
Scoping        Governance + Analyst    crown jewels, entry points, scope of connections
Discovery      Collectors (+ Analyst)  graph snapshots
Prioritization Analyst                 paths, tiers, choke points, cheapest cut
Validation     Validator / Agent       trustflow validate plan -> run (approved by Governance for live steps)
Mobilization   Remediation owners      findings -> fix -> re-test; Governance tracks SLA and accepted risk
```
