# ADR 0003: Connections with federated identity and an explicit scope

- Status: proposed
- Date: 2026-12-15

## Context

TrustFlow reads clusters, cloud accounts and repositories, and in the sandbox it runs attack
techniques. Long-lived keys and an implicit "everything the credentials can reach" scope are
the two ways such a tool becomes dangerous.

## Decision

Every target is a `Connection` declared by a user (in Git or through the UI):

- **Authentication is federated, never a static key.**
  - AWS: `AssumeRoleWithWebIdentity` with an OIDC token (GitHub Actions or the in-cluster
    service account token), into a role that trusts only that issuer and subject.
  - Kubernetes / EKS: a kubeconfig whose user runs an exec credential plugin
    (`aws eks get-token`) or an OIDC token. Impersonation (`as:`) is allowed only for
    validation runs, to test an edge as its source identity.
  - GitHub: a GitHub App installation with read-only permissions.
- **Two modes.** `read_only` connections feed collectors. `validation` connections may run
  techniques, and only in a sandbox.
- **Scope is data, enforced in code.** Accounts, regions, clusters, namespaces, CIDRs and the
  technique allowlist live in the connection. `trustflow.connections.policy.check()` is called
  before every collector call and every validation step. A missing scope means deny.
- **Expiry and approval.** Validation connections carry `expires_at` and `approved_by`.
  Live (non dry-run) steps also need a per-run human approval.

## Consequences

- The UI and the CLI can show, before anything runs, exactly what TrustFlow is allowed to touch.
- The LLM agent never holds credentials; it asks for a tool call, the policy decides.
- Real token exchange is not exercised by the unit tests; it needs a sandbox account.
