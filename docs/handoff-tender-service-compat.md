# Handoff: iam-authz-enrichment → tender-service Compatibility Items

**From:** iam-authz-enrichment team  
**To:** tender-service team  
**Date:** 2026-12-24  
**Relates to:** Cross-service compatibility check (authz-enrichment `compatibility-check` @ `105bd2c` vs tender-service `main` @ `1939888`)

---

## Outcome: One action item for tender-service team

All wire-level contracts (payload field names, Glue codec, envelope schema, SNS topic name, queue name) are **fully compatible**. One documentation item was found on tender-service's side.

---

## Item 1 — `tender-authz-q` not documented in tender-service's `api/asyncapi.yaml`

**Severity:** Hygiene / IaC risk.

**What was found:**  
tender-service's `api/asyncapi.yaml` documents `tender-authz-q` only via `x-queues` metadata tags on the `TenderRestricted` and `TenderAccessGranted` messages (lines 751, 796). There is no dedicated server entry (`sqsTenderAuthZ`) or channel entry for `tender-authz-q` analogous to the entries for `tender-audit-q` and `tender-notification-q`.

**Why it matters:**  
If IaC that provisions the SNS→SQS subscription filter policy for `tender-authz-q` is generated from tender-service's asyncapi alone, the full filter (`TenderRestricted, TenderAccessGranted`) is not machine-readable from the spec. The authoritative filter is documented in authz-enrichment's `api/asyncapi.yaml` channel bindings (added in this compat pass), but it would be clearer if tender-service's asyncapi also listed the queue explicitly.

**Requested action (tender-service owns):**  
Add a `sqsTenderAuthZ` server entry and reference it on the two message definitions. The minimum content needed:

```yaml
sqsTenderAuthZ:
  host: "sqs.ap-south-1.amazonaws.com"
  protocol: sqs
  description: |
    Queue: tender-authz-q  |  DLQ: tender-authz-q-dlq  (maxReceiveCount=5)
    SNS subscription filter: EventType IN [TenderRestricted, TenderAccessGranted]
    Source topic: tender.events (this service).
    Owner: IAM AuthZ Enrichment (iam namespace).
    Purpose: AuthZ Enrichment evicts ae:restricted (TenderRestricted) and
    ae:tender_acl (TenderAccessGranted) so authorization decisions reflect
    the latest tender restriction and grant state within one TTL window.
```

---

## What authz-enrichment fixed (FYI)

| Fix | Detail |
|---|---|
| `TenderAccessGranted` `producer-lifecycle-status: pending` → `verified` | Confirmed live in tender-service @1939888 (grants.go:307, grants_repair.go:134, restriction.go:294). C1/TND-Q2 closed. |
| Added SNS `filterPolicy` binding to `tender-authz-q` channel in asyncapi | `TenderRestricted, TenderAccessGranted` — machine-readable for IaC drift detection |
| LLD §7.5 filter row updated | Was `TenderRestricted` only; now lists both types + `TenderAccessRevoked` accepted-risk note |
| LLD §16 AE-TND-R1 registered | `TenderAccessRevoked` is Audit-Log-only by producer design; revocation is TTL-bounded at 15 s (accepted) |
| `scripts/init-floci.sh` extended | `tender-events` SNS topic created + `tender-authz-q` subscribed with two-type filter — enables local end-to-end testing |

---

## Summary

| # | Owner | Severity | Action |
|---|---|---|---|
| 1 | tender-service | Hygiene | Add `sqsTenderAuthZ` server entry to `api/asyncapi.yaml` with queue name, DLQ, filter policy, and consumer purpose |
