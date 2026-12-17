# Module: governance

- Lives in: `core` · Package: `trustflow.governance` · Suggested owner: axis 1

## Job

Decide what is allowed: connections and their scopes, team roles, campaign requests and approvals, and the signed
session policy that a sandbox container enforces.

## Public interface (`api.py`)

| Call | Returns |
| --- | --- |
| `connections()` | Connections, without auth secrets |
| `check_scope(action)` | `Decision` (allow, reasons) |
| `request_campaign(paths, mode, techniques, live, requester)` | A campaign waiting for approval, with any scope problems |
| `approve(campaign_id, approver)` / `reject(...)` | The campaign, approved or refused with reasons |
| `session_policy(campaign_id)` | `SignedSessionPolicy` for the sandbox |
| `team()` | Members and roles |

Events: publishes `CampaignRequested`, `CampaignApproved`, `CampaignRejected`.

## Class diagram

```mermaid
classDiagram
    direction LR
    class GovernanceFacade {
        +check_scope(action) Decision
        +request_campaign(request) Campaign
        +approve(campaignId, approver) Campaign
        +session_policy(campaignId) SignedSessionPolicy
    }
    class Campaign {
        +paths
        +mode
        +techniques
        +namespaces
        +live
        +expiresAt
        +status
    }
    class Approval {
        +approver
        +at
    }
    class ScopePolicy {
        +check(action, connection) Decision
    }
    class FourEyesPolicy {
        +check(requester, approver, team) list
    }
    class PolicySigner {
        <<port>>
        +sign(policy) SignedSessionPolicy
    }
    class ConnectionRepository {
        <<port>>
    }
    class TeamRepository {
        <<port>>
    }
    class CampaignRepository {
        <<port>>
    }

    GovernanceFacade --> ScopePolicy
    GovernanceFacade --> FourEyesPolicy
    GovernanceFacade --> PolicySigner
    GovernanceFacade --> ConnectionRepository
    GovernanceFacade --> TeamRepository
    GovernanceFacade --> CampaignRepository
    Campaign "1" o-- "0..1" Approval
```

## Rules

- The approver is human, holds `approver`, and is not the requester.
- Every technique of the campaign is on the connection's allowlist; the connection is a sandbox in validation mode.
- A campaign expires; a session cannot outlive it.
- The session policy is signed: the sandbox refuses an unsigned or altered one.

## Ports and adapters

| Port | Adapter today | Later |
| --- | --- | --- |
| `ConnectionRepository` | `connections.yaml` | Postgres, edited in the UI |
| `TeamRepository` | `team.yaml` | Identity provider groups (OIDC) |
| `CampaignRepository` | JSON files | Postgres |
| `Signer` | `Ed25519FileSigner` (key held by core) | Key in a KMS |
| `AccountStore` | `LocalAccounts` (`users.yaml`, scrypt) | OIDC |

## From today's code

`connections/policy.py`, `connections/auth.py`, `schemas/connection.py`, the team part of `schemas/validation.py`,
`authorize_live` in `validation/engine.py`.
