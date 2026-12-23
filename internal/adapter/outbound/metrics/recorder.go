// Package metrics is the Prometheus-backed implementation of
// usecase.Recorder (§10). Cross-cutting instrumentation, not a business
// adapter — imported by both the usecase layer (via the interface) and
// cmd/server (composition root).
package metrics

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-gincommon/v2/pkg/gincommon"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/iam-authz-enrichment/internal/domain"
)

// ─── Enterprise Platform Observability Standard — Tier Classification ────────
//
// All metrics registered below are Tier 3 (iam_authz_enrichment_*).
// Decision-tree analysis per the Standard:
//
// TIER 1 (platform_*) — not applicable.
//   The closest candidate is HTTP dependency call latency (i8 / i14).
//   platform_dependency_request_seconds is already in the Platform Registry
//   but covers only SQS/SNS/Glue (from platform-events). Extending it to
//   HTTP calls requires registry ratification; until approved, these remain
//   Tier 3 (Standard §REGISTRY RATIFICATION REQUIREMENT).
//
// TIER 2 (iam_*) — not applicable.
//   No metric below has semantics that are reusable across multiple IAM
//   services unchanged: decisions, deny-reasons, ae:ctx/ae:neg/ae:tenant
//   cache key families, singleflight coalescing, and stale-if-error policy
//   are all unique to this service's ext_authz PDP role. The i8 call latency
//   could eventually be iam_dependency_request_seconds once the IAM Domain
//   Registry defines it; until then, inventing a domain metric unilaterally
//   violates the Standard (§NAMESPACE SELECTION RULES rule 11).
//
// TIER 3 (iam_authz_enrichment_*) — all collectors below.
//   Required {domain, service, environment} const labels are injected
//   centrally by gincommon.MetricsConstLabels() via the Registerer passed
//   to New(). Application code never supplies these labels explicitly.
//   High-cardinality label names (user_id, email, tenant_id, request_id,
//   event_id, session_id) are prohibited and enforced by CI
//   (check-metric-naming.sh).
// ─────────────────────────────────────────────────────────────────────────────

// Recorder implements usecase.Recorder against gincommon's Prometheus
// registerer (the same registry cmd/server's /metrics listener scrapes via
// gincommon.MetricsHandler()).
//
// authz_cache_hit_ratio and authz_negative_cache_hit_ratio (§10) are each
// exposed as a hits/lookups counter pair rather than a single ratio gauge —
// computing a ratio metric server-side and exposing it as a gauge is a
// well-known Prometheus anti-pattern (it can't be aggregated correctly
// across replicas or time windows); `rate(iam_authz_enrichment_cache_hits_total[5m]) /
// rate(iam_authz_enrichment_cache_lookups_total[5m])` in PromQL is the correct way to get
// the ratio the doc names.
//
// The histograms are label-less HistogramVecs because gincommon's Tier 3
// constructor API has only NewHistogramVec; Observe goes through
// WithLabelValues() with no values.
type Recorder struct {
	decisionsTotal        *gincommon.CounterVec
	denyReasonTotal       *gincommon.CounterVec
	decisionLatency       *gincommon.HistogramVec
	cacheLookups          gincommon.Counter
	cacheHits             gincommon.Counter
	negCacheLookups       gincommon.Counter
	negCacheHits          gincommon.Counter
	staleServedTotal      gincommon.Counter
	sfCoalescedTotal      gincommon.Counter
	i8Latency             *gincommon.HistogramVec
	i12Latency            *gincommon.HistogramVec
	i14Latency            *gincommon.HistogramVec
	residencyUnknownTotal gincommon.Counter
	tac4ErrorsTotal       gincommon.Counter
	evictionErrors        *gincommon.CounterVec
	cacheGuardErrors      *gincommon.CounterVec
	// ADR-0009 Option C (AE-55): role extraction observability.
	i8RoleNamesFallbackTotal    gincommon.Counter
	i8EmptyRoleNameSkippedTotal gincommon.Counter
}

// latencyBuckets is 0.5ms .. ~16s (16 exponential buckets, factor 2) —
// prometheus.ExponentialBuckets(0.0005, 2, 16), spelled out so this package
// never imports the Prometheus client (gincommon's metrics API is the only
// entry point, same as iam-org-membership).
var latencyBuckets = func() []float64 {
	b := make([]float64, 16)
	v := 0.0005
	for i := range b {
		b[i] = v
		v *= 2
	}
	return b
}()

// New builds and registers all iam_authz_enrichment_* metrics on reg through
// gincommon's Tier 3 constructors (NewCounterVec / NewCounter /
// NewHistogramVec), which validate every name and label against the
// Platform Observability Registry (iam_authz_enrichment_ prefix, _total /
// _seconds suffixes, no prohibited or centrally injected labels) and attach
// gincommon.MetricsConstLabels() — the same {domain, service, environment}
// as platform-gincommon's own HTTP/gRPC series. reg nil means
// gincommon.MetricsRegisterer(); tests pass an isolated registry.
//
// gincommon's metrics identity must already be initialised
// (ObservabilityMiddlewares or the grpccommon interceptors) — cmd/server
// calls this after ObservabilityMiddlewares. A validation or registration
// failure is returned rather than panicking, so cmd/server reports it like
// any other startup error.
func New(reg gincommon.Registerer) (*Recorder, error) {
	b := builder{reg: reg}
	r := &Recorder{
		decisionsTotal: b.counterVec("iam_authz_enrichment_decisions_total",
			"Total ext_authz decisions, by decision (allow/deny). Exactly one per Check call, including requests with no verified subject.", "decision"),
		denyReasonTotal: b.counterVec("iam_authz_enrichment_deny_reason_total",
			"Total deny decisions, by DenyReason, lowercased for the registry's snake_case reason vocabulary (DENY_SERVICE_UNAVAILABLE is deny_service_unavailable).", "reason"),
		decisionLatency: b.histogram("iam_authz_enrichment_decision_latency_seconds",
			"End-to-end Check() decision latency. Design budget: 15ms p99 (LLD §11.1)."),
		cacheLookups: b.counter("iam_authz_enrichment_cache_lookups_total",
			"Total ae:ctx/ae:tenant lookups. Divide iam_authz_enrichment_cache_hits_total by this for the hit ratio."),
		cacheHits: b.counter("iam_authz_enrichment_cache_hits_total",
			"ae:ctx/ae:tenant lookups that were a fresh hit."),
		negCacheLookups: b.counter("iam_authz_enrichment_negative_cache_lookups_total",
			"Total ae:neg lookups."),
		negCacheHits: b.counter("iam_authz_enrichment_negative_cache_hits_total",
			"ae:neg lookups that hit."),
		staleServedTotal: b.counter("iam_authz_enrichment_stale_if_error_served_total",
			"Requests served from a stale ae:ctx entry under §7's stale-if-error rule. A nonzero rate means a live dependency outage is in progress — page on this."),
		sfCoalescedTotal: b.counter("iam_authz_enrichment_singleflight_coalesced_total",
			"Membership-rebuild calls coalesced by singleflight instead of issued."),
		i8Latency: b.histogram("iam_authz_enrichment_i8_call_latency_seconds",
			"Org & Membership membership-rebuild (I-8) call latency."),
		i12Latency: b.histogram("iam_authz_enrichment_i12_call_latency_seconds",
			"iam-tender-acl TAC-4 (formerly Org & Membership's I-12) tender-ACL call latency; name kept for continuity (LLD §16 AE-19)."),
		i14Latency: b.histogram("iam_authz_enrichment_i14_call_latency_seconds",
			"Org & Membership MFA-freshness (I-14) call latency."),
		residencyUnknownTotal: b.counter("iam_authz_enrichment_residency_unknown_total",
			"Allow decisions where Core returned an unrecognised residency_mode; the fail-safe 'strict' default was applied (LLD §16 AE-40, CD-37). A persistent nonzero rate means Core has not yet deployed the CD-37 field or is sending an unexpected value."),
		tac4ErrorsTotal: b.counter("iam_authz_enrichment_tac4_errors_total",
			"GetTenderACL (TAC-4) errors — iam-tender-acl dependency failures that made the tender-ACL overlay fail closed. Distinct from legitimate DENY_TENDER_ACL_INSUFFICIENT policy denials."),
		evictionErrors: b.counterVec("iam_authz_enrichment_eviction_errors_total",
			"Best-effort cache eviction failures, by event (membership_revoked, user_deleted, tenant_offboarded_restricted, tenant_offboarded_realm). A nonzero rate means evicted entries may persist until their TTL or the next pod restart.", "event"),
		cacheGuardErrors: b.counterVec("iam_authz_enrichment_cache_guard_errors_total",
			"Cache write-guard failures (LLD §16 AE-51), by op: gen_read (an ae:gen/ae:tgen token could not be read, so the matching cache write was skipped) or guarded_write (a guarded cache write failed). A sustained rate means caching has stopped and every miss reaches Org & Membership or iam-tender-acl.", "op"),
		// ADR-0009 Option C (AE-55) — role extraction data-quality signals.
		i8RoleNamesFallbackTotal: b.counter("iam_authz_enrichment_i8_role_names_fallback_total",
			"Total I-8 responses where the backward-compat role_names flat list was used because TenantRoles decoded as empty (ADR-0009 Option C migration window: a sibling rollback or edge case sent an empty roles object array). A sustained rate means Org & Membership is not fully deployed on the Option C object format."),
		i8EmptyRoleNameSkippedTotal: b.counter("iam_authz_enrichment_i8_empty_role_name_skipped_total",
			"Total tenant_roles items skipped because role_name was an empty string (Catalog data-quality: a partially-committed role row). Each increment is one skipped item within one I-8 response, not one I-8 call. A nonzero rate means Catalog has at least one role row without a name and ADR-0009 Option C is surfacing it."),
	}
	if err := errors.Join(b.errs...); err != nil {
		return nil, fmt.Errorf("register iam_authz_enrichment metrics: %w", err)
	}
	return r, nil
}

// builder collects every constructor error so New reports all invalid
// metrics at once instead of only the first.
type builder struct {
	reg  gincommon.Registerer
	errs []error
}

func (b *builder) counterVec(name, help string, labels ...string) *gincommon.CounterVec {
	c, err := gincommon.NewCounterVec(b.reg, name, help, labels...)
	b.add(name, err)
	return c
}

func (b *builder) counter(name, help string) gincommon.Counter {
	c, err := gincommon.NewCounter(b.reg, name, help)
	b.add(name, err)
	return c
}

func (b *builder) histogram(name, help string) *gincommon.HistogramVec {
	h, err := gincommon.NewHistogramVec(b.reg, name, help, latencyBuckets)
	b.add(name, err)
	return h
}

// add records err, prefixed with the metric name — a bare Prometheus
// registration error ("duplicate metrics collector registration attempted")
// doesn't say which collector failed.
func (b *builder) add(name string, err error) {
	if err != nil {
		b.errs = append(b.errs, fmt.Errorf("%s: %w", name, err))
	}
}

func (r *Recorder) ObserveDecision(reason domain.DenyReason, allowed bool) {
	if allowed {
		r.decisionsTotal.WithLabelValues("allow").Inc()
		return
	}
	r.decisionsTotal.WithLabelValues("deny").Inc()
	// The registry's `reason` vocabulary is snake_case
	// (^[a-z][a-z0-9_]{0,63}$), so DENY_SERVICE_UNAVAILABLE is emitted as
	// deny_service_unavailable — alert rules match the lowercased value.
	r.denyReasonTotal.WithLabelValues(strings.ToLower(string(reason))).Inc()
}

func (r *Recorder) ObserveCacheHit(hit bool) {
	r.cacheLookups.Inc()
	if hit {
		r.cacheHits.Inc()
	}
}

func (r *Recorder) ObserveNegativeCacheHit(hit bool) {
	r.negCacheLookups.Inc()
	if hit {
		r.negCacheHits.Inc()
	}
}

func (r *Recorder) ObserveStaleIfErrorServed()    { r.staleServedTotal.Inc() }
func (r *Recorder) ObserveSingleflightCoalesced() { r.sfCoalescedTotal.Inc() }
func (r *Recorder) ObserveTACDependencyError()    { r.tac4ErrorsTotal.Inc() }

func (r *Recorder) ObserveCacheGuardError(op string) {
	r.cacheGuardErrors.WithLabelValues(op).Inc()
}

func (r *Recorder) ObserveEvictionError(event string) {
	r.evictionErrors.WithLabelValues(event).Inc()
}

func (r *Recorder) ObserveI8Latency(d time.Duration) {
	r.i8Latency.WithLabelValues().Observe(d.Seconds())
}
func (r *Recorder) ObserveI12Latency(d time.Duration) {
	r.i12Latency.WithLabelValues().Observe(d.Seconds())
}
func (r *Recorder) ObserveI14Latency(d time.Duration) {
	r.i14Latency.WithLabelValues().Observe(d.Seconds())
}

func (r *Recorder) ObserveDecisionLatency(d time.Duration) {
	r.decisionLatency.WithLabelValues().Observe(d.Seconds())
}

func (r *Recorder) ObserveResidencyUnknown() { r.residencyUnknownTotal.Inc() }

// ObserveI8RoleNamesFallback records one I-8 response that fell back to
// role_names (the backward-compat flat list) because tenant_roles decoded
// as empty (ADR-0009 Option C, AE-55). Satisfies orgmembership.ClientRecorder.
func (r *Recorder) ObserveI8RoleNamesFallback() { r.i8RoleNamesFallbackTotal.Inc() }

// ObserveI8EmptyRoleNameSkipped records one tenant_roles item that was
// dropped because its role_name was empty (Catalog data-quality guard,
// AE-55). Called once per skipped item, not once per I-8 response.
// Satisfies orgmembership.ClientRecorder.
func (r *Recorder) ObserveI8EmptyRoleNameSkipped() { r.i8EmptyRoleNameSkippedTotal.Inc() }
