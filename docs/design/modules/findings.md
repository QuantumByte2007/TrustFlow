# Module: findings

- Lives in: `core` · Package: `trustflow.findings` · Suggested owner: axis 4

## Job

Turn proven and refuted paths into findings with an owner, a tier, a deadline, the evidence and the fix; notify
owners; record accepted risks.

## Public interface (`api.py`)

| Call | Returns |
| --- | --- |
| `findings(filter)` | Findings, with status (proven, partially proven, refuted, unproven) |
| `publish(finding_ids, by)` | Findings sent to their owners |
| `accept_risk(finding_id, by, reason, until)` | The finding, closed as accepted (governance only) |
| `request_retest(finding_id, by)` | A campaign request for the same techniques (UC8) |

Events: consumes `EdgeStatusChanged`, `SessionClosed`; publishes `FindingPublished`.

## Class diagram

```mermaid
classDiagram
    direction LR
    class FindingsFacade {
        +findings(filter) list
        +publish(ids, by)
        +accept_risk(id, by, reason, until)
        +request_retest(id, by)
    }
    class Finding {
        +id
        +pathId
        +owner
        +tier
        +status
        +evidence
        +fix
        +dueAt
    }
    class RiskAcceptance {
        +by
        +reason
        +until
    }
    class FindingBuilder {
        +build(before, after, session) list
    }
    class FindingRepository {
        <<port>>
    }
    class Notifier {
        <<port>>
        +notify(owner, finding)
    }
    class FileNotifier
    class SlackNotifier

    FindingsFacade --> FindingBuilder
    FindingsFacade --> FindingRepository
    FindingsFacade --> Notifier
    Finding "1" o-- "0..1" RiskAcceptance
    Notifier <|.. FileNotifier
    Notifier <|.. SlackNotifier
```

## Ports and adapters

| Port | Adapter today | Later |
| --- | --- | --- |
| `FindingRepository` | `runs/<id>/findings.json` | Postgres |
| `Notifier` | `FileNotifier` (`notifications.json`) | Slack, email, ticketing |

## From today's code

`validation/findings.py` (`Finding`, `findings_from`), `validation/report.py`.
