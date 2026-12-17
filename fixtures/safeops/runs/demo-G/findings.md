# Validation findings — safeops-review-2026-12-15

Run `run-20261215T080233Z` · playbook `safeops-poc` · operator **faik** (human) · approved by **governance-lead** · live

**1 of 1** reported paths are proven end to end. 3 edge statuses changed.

## PROVEN — G: Any compromised pod (any namespace) -> Citizens' tickets and appointments (all tenants)

- **Crown jewel:** BOOKINGS (medium) · owner **platform-queue**
- **SLA tier:** Attend · path likelihood 1.0
- **Validated edges:** e27, e28, e29
- **Recommended fix:** Loki (auth_enabled false, no NetworkPolicy in observability): Auth on Loki (gateway) and a NetworkPolicy limiting port 3100 to Alloy and Grafana [M]

| Hop | Edge | Status | Proven this run |
| --- | --- | --- | --- |
| POD_ANY → LOKI | e27 | validated | yes |
| LOKI → CAP_IDS | e28 | validated | yes |
| CAP_IDS → BOOKINGS | e29 | validated | yes |

## Graph changes

- e27 -> validated (G)
- e28 -> validated (G)
- e29 -> validated (G)

---
_Evidence holds names, lengths and 12-char hashes only; no secret values. Logs are in the kit's `evidence/run-20261215T080233Z/`._