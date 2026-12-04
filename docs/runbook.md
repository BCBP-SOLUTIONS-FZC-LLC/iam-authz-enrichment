# Operator runbook

This service is the Envoy `ext_authz` Policy Decision Point — every request
behind that filter depends on it. This runbook covers the alerts in
`deploy/monitoring/app-alerts.yml` / `deploy/helm/templates/prometheusrule.yaml`
and `deploy/monitoring/dlq-alarms.tf.example`, plus the failure modes those
alerts exist to catch.

Short per-alert Meaning/Triage/Mitigate entries, in the platform's standard
format, are in [`observability/runbooks.md`](observability/runbooks.md).
Metric definitions and label values are in
[`observability/metric-registry.md`](observability/metric-registry.md).

## Go-live checklist

Items the code and chart cannot settle on their own. Each has to be done, or
explicitly signed off, before production traffic.

**Infrastructure (platform Terraform / cluster):**

- [ ] IRSA role has `deploy/iam/policy.json` applied, including the
      `ForwardPoisonMessagesToDLQ` statement (`GetQueueUrl`, `GetQueueAttributes`,
      `SendMessage` on the five `-dlq` queues). Without it DLQ forwards fail
      (SQS redrive takes over) and `platform_dlq_depth` logs permission errors.
- [ ] All five queues have a RedrivePolicy (`maxReceiveCount=5`) — a consumer
      refuses to start without one, and the pod restarts.
- [ ] Encryption in transit to the gRPC port: confirm the mesh / CNI provides
      mTLS and set the repo variable `MESH_PROVIDES_MTLS=true` (release.yml), or
      enable `grpcTLS` in values. The chart refuses to render `APP_ENV=prod`
      otherwise.
- [ ] Production secrets come from `existingSecret` (External Secrets /
      CSI). With IRSA, the AWS key entries in that Secret may be empty.
- [ ] `VALKEY_URL` uses `rediss://` (TLS in transit, with AUTH if the cache
      requires it); a malformed URL now fails startup.
- [ ] The cluster spans the zones `topologySpread` expects (set
      `zoneWhenUnsatisfiable: ScheduleAnyway` on a single-zone cluster).
- [ ] The Envoy ext_authz filter matches README § Envoy configuration sketch:
      `failure_mode_allow: false`, `timeout: 0.25s`, the jwt_authn metadata
      namespace, and `/tenders/{id}` path segments on tender-scoped routes.
- [ ] `serviceMonitor.enabled: true` with the Prometheus operator's selector
      labels, the prometheus-adapter rule installed, and the CloudWatch DLQ
      alarms (`deploy/monitoring/dlq-alarms.tf.example`) applied.

**Operator path — CD-52 (LLD §8.9.1, AE-46). Phase 1 go-live gate:**

`OPERATOR_REALM_ISSUER` and `JWT_OPERATOR_PAYLOAD_KEY` are already set in the staging and prod values, but no operator route works through the gateway — IAM's or Commercial's — until OP-G2 is deployed and the items below are done.

- [ ] **OP-G1** Keycloak platform realm with the `platform_operator` role, MFA
      required, short sessions, and operator users provisioned. Note its issuer URL.
      Realm Provisioner creates `bcbp-platform` and the `platform-web` PKCE client
      (realm-wide OTP, 5-min access token, 30-min idle, 8-h max); this service
      runs no operator MFA-freshness gate (LLD §8.9, OP-5; options in §8.9.2).
- [ ] **OP-G2** Gateway `jwt_authn` provider for the platform realm, accepted
      on `/api/v1/operator/*` only (platform edge), named `platform`:
      `JWT_OPERATOR_PAYLOAD_KEY: "platform"` is already set in staging/prod
      values (AZ-2). Every service's operator routes must use this provider.
- [ ] **OP-G3** `OPERATOR_REALM_ISSUER` set in each environment's values, and this
      service redeployed. Startup fails if it equals a tenant issuer. **To
      confirm it took effect:** grep startup logs for
      `"msg":"operator path enabled"` — this line is emitted on every pod
      start when the issuer is non-empty, with the issuer URL as a field.
- [ ] **OP-G4** End-to-end check through the gateway: an operator reaches an
      operator route (`operator_access` in the logs); a tenant admin gets `403` on
      `/api/v1/operator/*`; an operator gets `403` on a tenant route. Cover IAM's
      operator routes and Commercial's 10 routes (LLD §8.9.1).
- [ ] **OP-G5** (only if Product asks, CD-51) `commercial_trial_manager` staff
      role: injected by the operator path, accepted by Entitlements on the
      trial-profile route only, and `403` elsewhere.
- [ ] **OP-G6** Target date for OP-G1..OP-G4 sent to Commercial.

**Dependencies to track:**

- [x] ~~Upgrade `google.golang.org/grpc` to v1.85.0 and remove GO-2026-6443
      from `.github/govulncheck-allow.txt`.~~ **Done at v1.40** — GO-2026-6443
      is no longer reachable from this service's code paths; allowlist entry
      was removed and `govulncheck ./...` reports zero reachable vulnerabilities.
- [ ] **C1/TND-Q2 — Tender Service must implement TAC-2/3 outbox publishing for
      `TenderAccessGranted` on `tender.events` SNS.** Until this ships, no
      `TenderAccessGranted` messages arrive on `tender-authz-q`. The
      `HandleTenderAccessGranted` handler is fully implemented and degrades
      gracefully via `default: ackUnknown` until messages flow. Impact: a user
      granted access to a restricted tender remains denied for up to 15 s (the
      `ae:tender_acl` TTL) instead of being unblocked immediately (§16
      AE-TND-G1). **To confirm when active:** grep the structured log stream for
      `"msg":"tender_acl_evicted"` — this line is emitted on every successful
      targeted eviction and will appear only after Tender Service ships C1/TND-Q2.
- [ ] Load-test the target cluster (`make load-test`): the 50ms p99 alert and
      the 15ms budget were validated on loopback only.

**Risk acceptances (LLD §16):**

- [x] **AE-17 — RESOLVED (v1.42).** `TenantOffboarded` now routes to
      `HandleTenantOffboarded` which evicts ae:tenant, best-effort clears all
      `ae:restricted:{tenant}:*` keys and `ae:realm` keys for the tenant from
      Valkey, and clears the matching L1 entries in `RestrictedTenderSet` and
      `RealmMap`. A reused realm issuer after offboarding will no longer resolve
      to the old tenant.
- [x] **§8.5.1 — Accepted risk (signed off).** `ae:restricted` has no TTL by
      design — restriction only ever flips false→true (`TenderRestricted`), and
      there is no `TenderUnrestricted` event. A lost `TenderRestricted` event
      leaves the overlay disabled for that tender until a later event or manual
      flush. Mitigation: `AuthzEnrichmentDLQForwards` fires critically on any
      DLQ arrival — a missed `TenderRestricted` is explicitly called out in
      that alert's runbook as the highest-blast-radius DLQ case.
- [x] **§7 — Accepted design (signed off).** `/readyz` reports process startup
      only, not Valkey or sibling health. This is deliberate: pulling a pod out
      of rotation when Valkey is down would disable the bypass and stale-if-error
      modes that exist precisely to serve traffic through those failures.
- [x] **AE-37 — Accepted design (signed off).** Cache-miss decisions can take up
      to the siblings' own p99 latency (≤ 250ms, bounded by `GRPC_REQUEST_TIMEOUT`)
      instead of being cut off at 10ms. Timeouts were explicitly re-baselined to
      avoid falsely timing out healthy sibling calls (LLD §16 AE-37).

## Alert: `AuthzEnrichmentDown` (critical)

No pods scraped as healthy for 2 minutes. This is a platform-wide outage —
every service behind the `ext_authz` filter is affected, not just this one.

1. `kubectl get pods -l app.kubernetes.io/name=iam-authz-enrichment` — are
   pods crash-looping, pending, or just not scraped?
2. If crash-looping: `kubectl logs` the pod. A fail-fast startup error
   (`load config: ...`) means a config value is wrong outside dev — see
   "Startup fails immediately" below.
3. If pending: check node capacity and the zone spread
   (`topologySpread` in values: pods must spread evenly across zones, so a
   zone with no schedulable capacity blocks new pods — use
   `zoneWhenUnsatisfiable: ScheduleAnyway` on a single-zone cluster).
4. If running but not scraped: check the `ServiceMonitor`/NetworkPolicy —
   `networkPolicy.metricsIngress` must match wherever Prometheus actually
   runs, or the scrape itself is being dropped at the network layer.

## Alert: `AuthzEnrichmentAvailabilitySLOBreach` (critical, SEV-1)

Fleet-wide scrape-success ratio below 99.5% over 10 minutes. Same
investigation as `AuthzEnrichmentDown`, but partial rather than total —
check which specific pods are unhealthy and why.

## Alert: `AuthzEnrichmentDecisionLatencySLOBreach` (warning, SEV-2)

p99 `Check()` latency above 50ms for 5 minutes.

1. Check `iam_authz_enrichment_i8_call_latency_seconds` / `iam_authz_enrichment_i12_call_latency_seconds` —
   is Org & Membership itself slow? If so, this is their incident, not this
   service's; `AuthzEnrichmentStaleIfErrorServing` should also be firing.
2. Check the cache hit ratio (`rate(iam_authz_enrichment_cache_hits_total[5m]) /
   rate(iam_authz_enrichment_cache_lookups_total[5m])`) — a sudden drop means more
   requests are taking the slow (I-8 call) path. Correlate with a recent
   mass membership/tenant event (bulk import, tenant migration).
3. Check Valkey directly (`valkey-cli --latency` from inside the cluster,
   or the managed Redis/Valkey service's own latency metrics) — a slow
   cache defeats the entire point of caching.
4. No load test has been run against this specific cluster's actual
   hardware/network path — the 50ms threshold is validated against a
   local, single-machine, loopback-network test only (`make load-test`,
   see README § Testing). If this alert fires under otherwise-normal
   conditions on a new cluster, the threshold itself may need revisiting
   for that environment, not just the immediate symptom.

## Alert: `AuthzEnrichmentStaleIfErrorServing` (critical — page directly)

`iam_authz_enrichment_stale_if_error_served_total` is increasing — §7's stale-if-error path
is active *right now*. This means Valkey is reachable but Org & Membership
is not (or vice versa isn't relevant here — stale-if-error specifically
requires Valkey up + sibling down + a stale entry available).

1. Check Org & Membership's own health/alerts — this is very likely their
   incident manifesting here.
2. This alert is deliberately the earliest signal, ahead of the latency/
   availability SLO alerts — expect it to fire first, and to resolve once
   Org & Membership recovers, without ever tripping the SLO-breach alerts
   if the outage is short enough to stay within the 5-minute stale-if-error
   grace window (hard-capped regardless of config — see
   `internal/config/config.go`).

## TAC-4 outage (`iam-tender-acl` dependency down)

A `iam-tender-acl` outage is **not** surfaced as `DENY_SERVICE_UNAVAILABLE` —
it fails closed with `DENY_TENDER_ACL_INSUFFICIENT` instead (§7 row 4: the
tender-ACL overlay fails closed for that overlay only, never escalates to a
full-service deny). On-call cannot distinguish a TAC-4 service outage from a
legitimate access denial by looking at `iam_authz_enrichment_deny_reason_total`
alone. Use the following signals to identify a TAC-4 outage specifically:

0. `iam_authz_enrichment_tac4_errors_total` — counts only TAC-4 call failures, never policy denials; a nonzero rate fires `AuthzEnrichmentTAC4ErrorSpike` (see `docs/observability/runbooks.md`).
1. `iam_authz_enrichment_i12_call_latency_seconds` — a sudden spike in latency or a gap (no data) indicates TAC-4 is slow or unreachable.
2. `iam_authz_enrichment_deny_reason_total{reason="deny_tender_acl_insufficient"}` — an elevated rate that is **not** explained by expected access-control denials. Cross-check with TAC-4 call latency above to distinguish "real denials" from "overlay failed closed due to outage".
3. `iam-tender-acl`'s own health/alerts — this is almost certainly their incident manifesting in this service.
4. Logs from this service: look for `"tender acl rebuild"` errors with non-404 causes.

**Note on HTTP 400 vs 503:** a TAC-4 400 (invalid UUID sent by this service) maps to `ErrNotFound` and does NOT activate the §7 stale-if-error path — if you see 400s, the issue is a malformed `tender_id` being sent (check `requestfacts.go`'s `tenderIDFromPath()` for the URL path this service is parsing), not a TAC-4 outage.

**During a TAC-4 outage:** only tender-scoped requests (those whose URL path matches `/tenders/:id`) are affected. Non-tender requests continue to be decided normally. The blast radius is bounded to the overlay step.

## Alert: `AuthzEnrichmentServiceUnavailableSpike` (warning)

Sustained `DENY_SERVICE_UNAVAILABLE` — §7 has fail-closed on an Org &
Membership or Valkey failure (no stale entry was available to serve
instead). TAC-4 (iam-tender-acl) failures never produce this reason — see
the TAC-4 outage section above and `AuthzEnrichmentTAC4ErrorSpike`.

1. Same dependency checks as `AuthzEnrichmentStaleIfErrorServing` — this is
   usually the same underlying outage, just past the grace window or with
   no cache warm enough to bridge it (e.g. brand-new tenants/users with no
   existing cache entry at all).
2. If this is firing with Org & Membership *healthy*, check this service's
   own logs for `"membership rebuild failed, no stale entry available"` —
   the error string in that log line is the actual dial/timeout error, not
   a generic message.

## Alert: `AuthzEnrichmentCacheHitRatioLow` (warning)

ae:ctx/ae:tenant hit ratio below 50% for 15 minutes. Check for a recent bulk
membership/tenant event, a TTL misconfiguration
(`AE_CTX_TTL`/`AE_CTX_JITTER`), or Valkey eviction pressure (check Valkey's
own `evicted_keys` metric / memory usage — a cache that's evicting under
memory pressure defeats jittered TTLs entirely).

## CloudWatch alarm: a `*-authz-q-dlq` queue is non-empty

A message was forwarded to the queue's DLQ (LLD §16 AE-36): either it failed
4 deliveries and was forwarded on its 5th, or its body could not be parsed or
Glue-decoded and was forwarded on first receipt (SQS's own redrive is the
backstop if a forward failed). The DLQ copy keeps the original body and
attributes plus `DLQReason`, `OriginalQueue` and `FailedAt`. This is a
**correctness gap, not an availability one** — the eviction that message
was supposed to trigger never happened, meaning some cache entry may now be
stale beyond its intended TTL.

1. `awslocal sqs receive-message --queue-url <dlq-url>` (or the real AWS
   CLI in production) to read the message body and see what event/tenant
   it was for.
2. Check this service's logs around the time of the original delivery
   attempts for the actual handler error (`internal/usecase/invalidate.go`'s
   `Handle*` methods log on failure). The 5th delivery also logs
   `message exhausted retries, moving it to the DLQ` (with
   `queue`/`event_id`/`event_type`/`tenant_id`) — the first signal, ahead of
   this alarm. `DLQReason=malformed` or `decode_error` means the body never
   reached a handler. A `glue decode codec:` error means the producer sent a malformed or
   compressed Glue frame (compression is not supported); a JSON decode
   error on a Glue-encoded event can no longer happen for a well-formed
   frame (platform-events `GlueDecodeCodec`, LLD AE-35).
3. Once the root cause is fixed, manually replay the message (there is no
   automated DLQ replay mechanism — deliberately, per §5) by re-sending an
   equivalent event to the primary queue, or manually evicting the
   affected cache key via `valkey-cli DEL <key>` if the fix doesn't require
   re-processing the original event content.
4. Delete the message from the DLQ once resolved — it will not expire on
   its own within any timeframe you should wait for
   (`MessageRetentionPeriod` is measured in days).

## Log line: `sqs receive-error watchdog: consumer appears stuck` (pod restart)

One of the 5 SQS consumers has failed every `ReceiveMessage` call for
several minutes straight (`cmd/server/receive_watchdog.go` — `staleAfter`
consecutive polls, default 6 × 30s ≈ 3 minutes, with no successful receive
in between). This exists because `platform-events`' consumer loop never
returns an error for a persistently failing receive loop — it retries
forever internally and only logs `sqs: receive message failed` — so
without this watchdog a broken consumer would silently stop evicting that
queue's cache entries forever while `/healthz`/`/readyz` stayed green.

The watchdog pushes to `fatalErr`, which shuts the process down so
the orchestrator restarts the pod (same log line as
`AuthzEnrichmentDown`/`AuthzEnrichmentAvailabilitySLOBreach` above). A
plain restart does **not** fix the underlying cause — it only restores
visibility (the alerts above will fire again immediately if the cause is
still present) and forces a fresh IAM/queue-config resolution.

1. Check the `queue` field on the log line to identify which of the 5
   queues is affected (the watchdog tracks each consumer's own
   `ReceiveMessage` results, so the log line is the per-queue signal). The
   service-level metric is
   `sum by (domain, service, environment) (rate(platform_dependency_request_seconds_count{service="iam-authz-enrichment",dependency="sqs",operation="receive_message",outcome="error"}[5m]))`
   — it has **no** `queue` label, so it confirms receive errors but not
   which queue (registry status: proposed). The pod's
   `sqs: receive message failed` error logs carry the AWS error.
2. Most likely cause: the queue was deleted, or this pod's IAM role/policy
   no longer grants `sqs:ReceiveMessage` on it (a permissions change is not
   fixed by restarting — fix the permission/queue, not the pod).
3. If the pod keeps crash-looping on this after the underlying cause is
   fixed, confirm `AWS_REGION`/`AWS_ENDPOINT_URL` and the affected
   `*_AUTHZ_QUEUE_URL` are still correct for this environment.

## Log line: `grpc server exited` / `http server exited` / `metrics server exited`

One of the three servers `cmd/server/main.go` runs (gRPC ext_authz, HTTP
health/readiness, or `/metrics`) exited unexpectedly — not via this
process's own deliberate shutdown. This is immediately followed by `fatal
error — shutting down so the orchestrator restarts this pod`: unlike a
stuck SQS consumer (which only degrades one fact class to stale-per-TTL),
a dead gRPC server means **100% of Envoy's ext_authz traffic is failing**,
so this always triggers an immediate restart rather than a lengthy
detection window — see LLD §16 AE-28 for why this needed fixing at all
(`livenessProbe`/`readinessProbe` are `httpGet`-only, §12/`values.yaml`,
so they cannot see a dead gRPC server on their own).

1. Check which server exited (`grpc`/`http`/`metrics` in the log line) and
   the accompanying `error` field — this is almost always the actual root
   cause (a listener-level failure, not application logic).
2. If the pod keeps crash-looping on this immediately after restart, check
   for a port conflict, a resource limit being hit (file descriptors), or
   a `GRPC_TLS_CERT_FILE`/`_KEY_FILE` pointing at a certificate that
   rotated to something the running pod can no longer read.
3. A single occurrence with no recurrence is expected on some
   underlying-infrastructure blips (e.g. a CNI-level listener reset) — the
   restart itself is the fix in that case.

## Startup fails immediately with `load config: ORG_MEMBERSHIP_BASE_URL ...`

The deployment left `ORG_MEMBERSHIP_BASE_URL` at its local-dev default
outside `APP_ENV=dev` — `internal/config/config.go` fails fast on this
rather than starting and silently failing every non-cache-hit request. Set
`ORG_MEMBERSHIP_BASE_URL` to the real Org & Membership service address for
this environment. The same applies to `TENDER_ACL_BASE_URL`. The Helm chart
defaults both to the IAM convention
(`http://iam-org-membership.iam.svc.cluster.local:8080`,
`http://iam-tender-acl.iam.svc.cluster.local:8080`), so this only happens when
a values override blanks them.

## I-8 / TAC-4 calls time out although both siblings are healthy

Check the NetworkPolicy path in both directions: this chart's
`networkPolicy.upstreamEgress` must match each sibling's real pod labels and
namespace (`app.kubernetes.io/name: iam-org-membership` / `tender-acl` in
`iam`), and iam-tender-acl's `networkPolicy.internalCallerPodSelectors` must
list `app.kubernetes.io/name: iam-authz-enrichment`. A NetworkPolicy drop
looks like a timeout, not a connection refusal.

## Startup fails immediately with `... and ... are both set to the same queue URL`

Two of the five `*_AUTHZ_QUEUE_URL` env vars were set to an identical
value — almost always a copy-paste mistake in the deployment config. Left
uncaught, this would also silently corrupt the receive-error watchdog's
per-URL streak tracking above (two aliases racing to update/reset the same
counter every poll), permanently masking a stuck consumer on that URL.
Fix the duplicated env var to point at its own distinct queue.

## Suspended member alternates between `DENY_MEMBER_SUSPENDED` and `DENY_UNRESOLVABLE_SUBJECT`

Expected only while a rollout to LLD v1.51 (AE-51) is in progress. Replicas
from before AE-51 deny a suspended member `DENY_UNRESOLVABLE_SUBJECT`, and read
any `ae:neg` value, including the reason a new replica wrote, as a plain
non-member. New replicas answer `DENY_MEMBER_SUSPENDED`. No action: it settles
when every pod runs the new version.

The `ae:gen` / `ae:tgen` write guards (an event can't be undone by a rebuild
already in flight) also only work once every pod runs v1.51: old pods evict
with a plain `DEL` and write unguarded. Until then a revoke that
races a rebuild can leave the old roles cached for up to `AE_CTX_TTL`, as
before the fix. If it persists after the rollout, check
that no old ReplicaSet is still serving.

## Log line: `no tenant-resolution path configured` (warning, at startup)

Neither `SHARED_REALM_ISSUER` nor `REALM_TENANT_MAP_SEED` resolve any
tenant — every request will get `DENY_MALFORMED_IDENTITY` until one of
them is populated (a `TenantConverted`/`TenantRealmReady` event will
populate the realm map at runtime once one arrives; this warning is
expected and harmless on a genuinely brand-new platform with zero tenants
yet).

## Recurring log noise: `traces export: exporter export timeout`

Benign — `OTEL_EXPORTER_OTLP_ENDPOINT` has no collector actually listening
(defaults to `localhost:4317`). Spans are dropped, nothing else is
affected. Set `OTEL_EXPORTER_OTLP_ENDPOINT` to a real collector to silence
this, or accept the noise. See `.env-example`'s OTel section for the
related `OTEL_EXPORTER_OTLP_INSECURE` gotcha (it depends on the *raw*
`APP_ENV` process env var, not this service's own config default).
