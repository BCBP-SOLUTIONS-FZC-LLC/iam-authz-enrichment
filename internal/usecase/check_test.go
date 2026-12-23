package usecase_test

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/iam-authz-enrichment/internal/domain"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/iam-authz-enrichment/internal/domain/policy"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/iam-authz-enrichment/internal/usecase"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/iam-authz-enrichment/test/fixtures"
)

const (
	sharedRealmIssuer = "https://kc.example.com/realms/shared-trial"
	dedicatedIssuer   = "https://kc.example.com/realms/acme"
	tenant            = "tenant-acme"
	user              = "alice"
)

func newTestChecker(cache usecase.Cache, org usecase.OrgMembershipClient, restricted *usecase.RestrictedTenderSet) *usecase.Checker {
	realmMap := usecase.NewRealmMap(map[string]string{dedicatedIssuer: tenant}, 5*time.Second)
	if restricted == nil {
		restricted = usecase.NewRestrictedTenderSet(5 * time.Second)
	}
	return usecase.NewChecker(cache, org, realmMap, restricted, fixtures.NoopLogger{}, usecase.NoopRecorder{}, usecase.CheckerConfig{
		SharedRealmIssuer: sharedRealmIssuer,
	})
}

func baseClaims() usecase.Claims {
	return usecase.Claims{Subject: user, Issuer: dedicatedIssuer}
}

func TestCheck_MalformedIdentity_UnknownIssuer_ShortCircuits(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	org := &fixtures.FakeOrgMembershipClient{}
	checker := newTestChecker(cache, org, nil)

	decision := checker.Check(context.Background(), usecase.CheckInput{
		Claims: usecase.Claims{Subject: user, Issuer: "https://kc.example.com/realms/unknown"},
	})

	assert.False(t, decision.Allow)
	assert.Equal(t, domain.DenyMalformedIdentity, decision.Reason)
	assert.Zero(t, org.MembershipCalls, "malformed identity must short-circuit before any sibling call")
}

func TestCheck_SubjectResolution_404_SetNegativeFails_StillDenies(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.SetNegErr = errors.New("valkey down")
	org := &fixtures.FakeOrgMembershipClient{
		GetMembershipsFunc: func(ctx context.Context, tenant, user string) (domain.MembershipContext, domain.TenantContext, error) {
			return domain.MembershipContext{}, domain.TenantContext{}, domain.ErrNotFound
		},
	}
	checker := newTestChecker(cache, org, nil)

	decision := checker.Check(context.Background(), usecase.CheckInput{Claims: baseClaims()})

	assert.False(t, decision.Allow)
	assert.Equal(t, domain.DenyUnresolvableSubject, decision.Reason, "a best-effort SetNegative failure must not change the deny reason")
}

func TestCheck_SubjectResolution_404_DeniesAndNegativeCaches(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	org := &fixtures.FakeOrgMembershipClient{
		GetMembershipsFunc: func(ctx context.Context, tenant, user string) (domain.MembershipContext, domain.TenantContext, error) {
			return domain.MembershipContext{}, domain.TenantContext{}, domain.ErrNotFound
		},
	}
	checker := newTestChecker(cache, org, nil)

	decision := checker.Check(context.Background(), usecase.CheckInput{Claims: baseClaims()})

	assert.False(t, decision.Allow)
	assert.Equal(t, domain.DenyUnresolvableSubject, decision.Reason)
	assert.Contains(t, cache.SortedCalls(), "SetNegative:"+tenant+":"+user)
}

func TestCheck_SubjectResolution_404_EvictsStaleCtx(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.SeedMembershipContext(tenant, user, domain.MembershipContext{Roles: []string{"tenant_admin"}}, domain.CacheStale)
	org := &fixtures.FakeOrgMembershipClient{
		GetMembershipsFunc: func(ctx context.Context, tenant, user string) (domain.MembershipContext, domain.TenantContext, error) {
			return domain.MembershipContext{}, domain.TenantContext{}, domain.ErrNotFound
		},
	}
	checker := newTestChecker(cache, org, nil)

	decision := checker.Check(context.Background(), usecase.CheckInput{Claims: baseClaims()})

	assert.False(t, decision.Allow)
	assert.Equal(t, domain.DenyUnresolvableSubject, decision.Reason)
	assert.Contains(t, cache.SortedCalls(), "EvictMembershipContext:"+tenant+":"+user,
		"AE-47: a non-member answer must drop the old ae:ctx so stale-if-error can't serve its roles")
	_, res, err := cache.GetMembershipContext(context.Background(), tenant, user)
	require.NoError(t, err)
	assert.Equal(t, domain.CacheMiss, res)
}

func TestCheck_SubjectResolution_404_EvictCtxFails_StillDenies(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.SeedMembershipContext(tenant, user, domain.MembershipContext{Roles: []string{"tenant_admin"}}, domain.CacheStale)
	cache.EvictCtxErr = errors.New("valkey down")
	org := &fixtures.FakeOrgMembershipClient{
		GetMembershipsFunc: func(ctx context.Context, tenant, user string) (domain.MembershipContext, domain.TenantContext, error) {
			return domain.MembershipContext{}, domain.TenantContext{}, domain.ErrNotFound
		},
	}
	checker := newTestChecker(cache, org, nil)

	decision := checker.Check(context.Background(), usecase.CheckInput{Claims: baseClaims()})

	assert.False(t, decision.Allow)
	assert.Equal(t, domain.DenyUnresolvableSubject, decision.Reason, "a best-effort ae:ctx eviction failure must not change the deny reason")
}

func TestCheck_NegativeCacheHit_ShortCircuits_NoSiblingCall(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.SeedNegative(tenant, user)
	org := &fixtures.FakeOrgMembershipClient{}
	checker := newTestChecker(cache, org, nil)

	decision := checker.Check(context.Background(), usecase.CheckInput{Claims: baseClaims()})

	assert.False(t, decision.Allow)
	assert.Equal(t, domain.DenyUnresolvableSubject, decision.Reason)
	assert.Zero(t, org.MembershipCalls, "§4.3: a negative-cache hit must collapse the repeat rebuild call")
}

// §16 AE-51: a suspended member (I-8 200, status "suspended") is denied
// DENY_MEMBER_SUSPENDED, not DENY_UNRESOLVABLE_SUBJECT, and the reason is
// negative-cached so the next requests in the 5s window agree.
func TestCheck_SubjectResolution_Suspended_DeniesMemberSuspended(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.SeedMembershipContext(tenant, user, domain.MembershipContext{Roles: []string{"tenant_admin"}}, domain.CacheStale)
	org := &fixtures.FakeOrgMembershipClient{
		GetMembershipsFunc: func(ctx context.Context, tenant, user string) (domain.MembershipContext, domain.TenantContext, error) {
			return domain.MembershipContext{}, domain.TenantContext{}, fmt.Errorf("%w: %w", domain.ErrNotFound, domain.ErrMemberSuspended)
		},
	}
	checker := newTestChecker(cache, org, nil)

	decision := checker.Check(context.Background(), usecase.CheckInput{Claims: baseClaims()})

	assert.False(t, decision.Allow)
	assert.Equal(t, domain.DenyMemberSuspended, decision.Reason)
	assert.Empty(t, decision.Headers)
	assert.Contains(t, cache.SortedCalls(), "EvictMembershipContext:"+tenant+":"+user,
		"a suspended member's stale ae:ctx must go, as for a non-member (AE-47)")

	// The next request hits ae:neg and keeps the suspended reason.
	decision = checker.Check(context.Background(), usecase.CheckInput{Claims: baseClaims()})
	assert.Equal(t, domain.DenyMemberSuspended, decision.Reason)
	assert.Equal(t, int64(1), org.MembershipCalls, "the second request must be served from ae:neg")
}

// An adapter that returns ErrMemberSuspended without ErrNotFound must still
// be denied as suspended, never treated as an outage that serves stale roles.
func TestCheck_SubjectResolution_SuspendedAlone_NeverServesStale(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.SeedMembershipContext(tenant, user, domain.MembershipContext{Roles: []string{"tenant_admin"}}, domain.CacheStale)
	cache.SeedTenantContext(tenant, domain.TenantContext{Plan: "pro", ResidencyMode: "standard"}, domain.CacheStale)
	org := &fixtures.FakeOrgMembershipClient{
		GetMembershipsFunc: func(ctx context.Context, tenant, user string) (domain.MembershipContext, domain.TenantContext, error) {
			return domain.MembershipContext{}, domain.TenantContext{}, domain.ErrMemberSuspended
		},
	}
	checker := newTestChecker(cache, org, nil)

	decision := checker.Check(context.Background(), usecase.CheckInput{Claims: baseClaims()})

	assert.False(t, decision.Allow, "a suspended member must never be allowed from a stale entry")
	assert.Equal(t, domain.DenyMemberSuspended, decision.Reason)
}

// §16 AE-51: a membership event that evicts ae:neg while I-8 is answering
// must win — the older answer is not written back.
func TestCheck_SubjectResolution_EvictionDuringI8_SkipsNegativeWrite(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	org := &fixtures.FakeOrgMembershipClient{
		GetMembershipsFunc: func(ctx context.Context, tn, u string) (domain.MembershipContext, domain.TenantContext, error) {
			require.NoError(t, cache.EvictNegative(ctx, tn, u)) // e.g. TenantRoleGranted consumed now
			return domain.MembershipContext{}, domain.TenantContext{}, fmt.Errorf("%w: %w", domain.ErrNotFound, domain.ErrMemberSuspended)
		},
	}
	checker := newTestChecker(cache, org, nil)

	decision := checker.Check(context.Background(), usecase.CheckInput{Claims: baseClaims()})

	assert.Equal(t, domain.DenyMemberSuspended, decision.Reason, "this request still gets I-8's answer")
	assert.Contains(t, cache.SortedCalls(), "SetNegativeSkipped:"+tenant+":"+user)
	neg, err := cache.GetNegative(context.Background(), tenant, user)
	require.NoError(t, err)
	assert.Empty(t, neg, "the pre-event answer must not be cached")
}

// If the write-guard token cannot be read, neither ae:neg nor ae:ctx is
// written (the write could not be guarded), but the decision is unchanged.
func TestCheck_SubjectResolution_GenReadFails_NoNegativeWrite(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.GenErr = errors.New("valkey blip")
	org := &fixtures.FakeOrgMembershipClient{
		GetMembershipsFunc: func(ctx context.Context, tenant, user string) (domain.MembershipContext, domain.TenantContext, error) {
			return domain.MembershipContext{}, domain.TenantContext{}, domain.ErrNotFound
		},
	}
	checker := newTestChecker(cache, org, nil)

	decision := checker.Check(context.Background(), usecase.CheckInput{Claims: baseClaims()})

	assert.Equal(t, domain.DenyUnresolvableSubject, decision.Reason)
	assert.NotContains(t, cache.SortedCalls(), "SetNegative:"+tenant+":"+user)
}

func TestCheck_Allow_GenReadFails_DoesNotCacheCtx(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.GenErr = errors.New("valkey blip")
	org := &fixtures.FakeOrgMembershipClient{
		GetMembershipsFunc: func(ctx context.Context, tenant, user string) (domain.MembershipContext, domain.TenantContext, error) {
			return domain.MembershipContext{Roles: []string{"tenant_admin"}}, domain.TenantContext{Plan: "pro", ResidencyMode: "standard"}, nil
		},
	}
	checker := newTestChecker(cache, org, nil)

	decision := checker.Check(context.Background(), usecase.CheckInput{Claims: baseClaims()})

	assert.True(t, decision.Allow)
	assert.NotContains(t, cache.SortedCalls(), "SetMembershipContext:"+tenant+":"+user)
}

// §16 AE-51: a revoke event that evicts ae:ctx while I-8 is answering must
// win — the pre-revoke roles are not written back.
func TestCheck_Allow_EvictionDuringI8_SkipsCtxWrite(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	org := &fixtures.FakeOrgMembershipClient{
		GetMembershipsFunc: func(ctx context.Context, tn, u string) (domain.MembershipContext, domain.TenantContext, error) {
			require.NoError(t, cache.EvictMembershipContext(ctx, tn, u)) // TenantRoleRevoked consumed now
			return domain.MembershipContext{Roles: []string{"tenant_admin"}}, domain.TenantContext{Plan: "pro", ResidencyMode: "standard"}, nil
		},
	}
	checker := newTestChecker(cache, org, nil)

	decision := checker.Check(context.Background(), usecase.CheckInput{Claims: baseClaims()})

	assert.True(t, decision.Allow, "this request still gets I-8's answer")
	assert.Contains(t, cache.SortedCalls(), "SetMembershipContextSkipped:"+tenant+":"+user)
	_, res, err := cache.GetMembershipContext(context.Background(), tenant, user)
	require.NoError(t, err)
	assert.Equal(t, domain.CacheMiss, res, "the pre-revoke roles must not be cached")
}

// Only the ae:ctx read failed (a timeout): no blind DEL is sent, so a
// retrying non-member does not cost a Valkey write per request (AE-51). An
// undecodable entry never gets here: the cache deletes it and reads a miss.
func TestCheck_SubjectResolution_CtxReadFailed_NoBlindEvict(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.CtxErr = errors.New("ae:ctx read timed out")
	org := &fixtures.FakeOrgMembershipClient{
		GetMembershipsFunc: func(ctx context.Context, tenant, user string) (domain.MembershipContext, domain.TenantContext, error) {
			return domain.MembershipContext{}, domain.TenantContext{}, domain.ErrNotFound
		},
	}
	checker := newTestChecker(cache, org, nil)

	decision := checker.Check(context.Background(), usecase.CheckInput{Claims: baseClaims()})

	assert.Equal(t, domain.DenyUnresolvableSubject, decision.Reason)
	assert.NotContains(t, cache.SortedCalls(), "EvictMembershipContext:"+tenant+":"+user)
}

// Both reads failed (Valkey down): no eviction attempt, which would only add
// a timeout and a Warn per deny.
func TestCheck_SubjectResolution_ValkeyDown_NoEvictAttempt(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.CtxErr = errors.New("valkey down")
	cache.TenantErr = errors.New("valkey down")
	org := &fixtures.FakeOrgMembershipClient{
		GetMembershipsFunc: func(ctx context.Context, tenant, user string) (domain.MembershipContext, domain.TenantContext, error) {
			return domain.MembershipContext{}, domain.TenantContext{}, domain.ErrNotFound
		},
	}
	checker := newTestChecker(cache, org, nil)

	decision := checker.Check(context.Background(), usecase.CheckInput{Claims: baseClaims()})

	assert.Equal(t, domain.DenyUnresolvableSubject, decision.Reason)
	assert.NotContains(t, cache.SortedCalls(), "EvictMembershipContext:"+tenant+":"+user)
}

// §16 AE-51: when a cache read failed, a suspended answer still tries to
// evict ae:ctx, so a later I-8 outage cannot serve the old roles.
func TestCheck_SubjectResolution_ReadFailed_StillEvictsCtx(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.SeedMembershipContext(tenant, user, domain.MembershipContext{Roles: []string{"tenant_admin"}}, domain.CacheStale)
	cache.TenantErr = errors.New("ae:tenant read timed out")
	org := &fixtures.FakeOrgMembershipClient{
		GetMembershipsFunc: func(ctx context.Context, tenant, user string) (domain.MembershipContext, domain.TenantContext, error) {
			return domain.MembershipContext{}, domain.TenantContext{}, fmt.Errorf("%w: %w", domain.ErrNotFound, domain.ErrMemberSuspended)
		},
	}
	checker := newTestChecker(cache, org, nil)

	decision := checker.Check(context.Background(), usecase.CheckInput{Claims: baseClaims()})

	assert.Equal(t, domain.DenyMemberSuspended, decision.Reason)
	assert.Contains(t, cache.SortedCalls(), "EvictMembershipContext:"+tenant+":"+user,
		"the stale roles must go even though a read failed")
	assert.NotContains(t, cache.SortedCalls(), "SetNegative:"+tenant+":"+user,
		"no guarded write is possible when Valkey looked unreachable")
}

func TestCheck_NegativeCacheHit_Suspended_KeepsReason(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.SeedNegativeReason(tenant, user, domain.DenyMemberSuspended)
	org := &fixtures.FakeOrgMembershipClient{}
	checker := newTestChecker(cache, org, nil)

	decision := checker.Check(context.Background(), usecase.CheckInput{Claims: baseClaims()})

	assert.Equal(t, domain.DenyMemberSuspended, decision.Reason)
	assert.Zero(t, org.MembershipCalls)
}

func TestCheck_FreshCacheHit_Allows_NoSiblingCall(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.SeedMembershipContext(tenant, user, domain.MembershipContext{
		Roles:       []string{"tenant_admin"},
		Departments: []domain.Department{{DepartmentID: "eng", Level: "reviewer"}},
	}, domain.CacheFresh)
	cache.SeedTenantContext(tenant, domain.TenantContext{Plan: "pro", FeatureFlags: []string{"flag-a"}}, domain.CacheFresh)
	org := &fixtures.FakeOrgMembershipClient{}
	checker := newTestChecker(cache, org, nil)

	decision := checker.Check(context.Background(), usecase.CheckInput{
		Claims:  baseClaims(),
		Request: policy.RequestFacts{Method: "GET"},
	})

	require.True(t, decision.Allow)
	assert.Zero(t, org.MembershipCalls, "a fresh cache hit must never call the sibling")
	assert.Equal(t, tenant, decision.Headers[domain.HeaderTenantID])
	assert.Equal(t, user, decision.Headers[domain.HeaderUserID])
	assert.Equal(t, "tenant_admin", decision.Headers[domain.HeaderTenantRoles])
	assert.Equal(t, "eng:reviewer", decision.Headers[domain.HeaderDepartments])
	assert.Equal(t, "pro", decision.Headers[domain.HeaderPlan])
	assert.Equal(t, "flag-a", decision.Headers[domain.HeaderFeatureFlags])
}

func TestCheck_ReadOnlyGate_DeniesMutation_AllowsRead(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.SeedMembershipContext(tenant, user, domain.NewMembershipContext(), domain.CacheFresh)
	cache.SeedTenantContext(tenant, domain.TenantContext{ReadOnly: true, FeatureFlags: []string{}}, domain.CacheFresh)
	checker := newTestChecker(cache, &fixtures.FakeOrgMembershipClient{}, nil)

	mutation := checker.Check(context.Background(), usecase.CheckInput{Claims: baseClaims(), Request: policy.RequestFacts{Method: "POST"}})
	assert.False(t, mutation.Allow)
	assert.Equal(t, domain.DenyTenantReadOnly, mutation.Reason)

	read := checker.Check(context.Background(), usecase.CheckInput{Claims: baseClaims(), Request: policy.RequestFacts{Method: "GET"}})
	assert.True(t, read.Allow, "read methods are never affected by the read-only gate")
}

// AE-52 / Billing hand-off AZ-1: a cancelled (read-only) tenant's owner can
// still reach B-P14 to pay and come back, with the normal headers; every
// other mutation of that tenant is still denied.
func TestCheck_ReadOnlyGate_ReactivateExempt(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	membership := domain.NewMembershipContext()
	membership.Roles = []string{"tenant_owner"}
	cache.SeedMembershipContext(tenant, user, membership, domain.CacheFresh)
	cache.SeedTenantContext(tenant, domain.TenantContext{ReadOnly: true, FeatureFlags: []string{}}, domain.CacheFresh)
	checker := newTestChecker(cache, &fixtures.FakeOrgMembershipClient{}, nil)
	reactivate := "/api/v1/tenants/" + tenant + "/subscription/reactivate"

	allowed := checker.Check(context.Background(), usecase.CheckInput{
		Claims:  baseClaims(),
		Request: policy.RequestFacts{Method: "POST", Path: reactivate},
	})
	require.True(t, allowed.Allow, "B-P14 must pass the read-only gate")
	assert.Equal(t, tenant, allowed.Headers[domain.HeaderTenantID])
	assert.Equal(t, user, allowed.Headers[domain.HeaderUserID])
	assert.Equal(t, "tenant_owner", allowed.Headers[domain.HeaderTenantRoles])
	assert.Equal(t, "read_only", allowed.Headers[domain.HeaderFeatureFlags], "the tenant is still read-only; the sentinel stays")

	for _, req := range []policy.RequestFacts{
		{Method: "POST", Path: "/api/v1/tenants/" + tenant + "/subscription"},
		{Method: "PUT", Path: "/api/v1/tenants/" + tenant + "/billing-contact"},
		{Method: "PUT", Path: reactivate},
		{Method: "POST", Path: "/api/v1/tenants/22222222-2222-2222-2222-222222222222/subscription/reactivate"},
	} {
		denied := checker.Check(context.Background(), usecase.CheckInput{Claims: baseClaims(), Request: req})
		assert.False(t, denied.Allow, "%s %s", req.Method, req.Path)
		assert.Equal(t, domain.DenyTenantReadOnly, denied.Reason, "%s %s", req.Method, req.Path)
	}
}

// C-IAM-11 (AE-54): the five Notification self-service writes pass the
// read-only gate for a member of the (read-only) token tenant; nothing near
// them does.
func TestCheck_ReadOnlyGate_NotificationWritesExempt(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.SeedMembershipContext(tenant, user, domain.NewMembershipContext(), domain.CacheFresh)
	cache.SeedTenantContext(tenant, domain.TenantContext{ReadOnly: true, FeatureFlags: []string{}}, domain.CacheFresh)
	checker := newTestChecker(cache, &fixtures.FakeOrgMembershipClient{}, nil)

	for _, req := range []policy.RequestFacts{
		{Method: "POST", Path: "/api/v1/notifications/n-1/read"},
		{Method: "POST", Path: "/api/v1/notifications/read-all"},
		{Method: "POST", Path: "/api/v1/notifications/n-1/archive"},
		{Method: "POST", Path: "/api/v1/push-devices"},
		{Method: "DELETE", Path: "/api/v1/push-devices/d-1"},
	} {
		d := checker.Check(context.Background(), usecase.CheckInput{Claims: baseClaims(), Request: req})
		require.True(t, d.Allow, "%s %s", req.Method, req.Path)
		assert.Equal(t, tenant, d.Headers[domain.HeaderTenantID])
		assert.Equal(t, user, d.Headers[domain.HeaderUserID])
		assert.Equal(t, "read_only", d.Headers[domain.HeaderFeatureFlags])
	}
	for _, req := range []policy.RequestFacts{
		{Method: "PUT", Path: "/api/v1/notifications/n-1/read"},
		{Method: "POST", Path: "/api/v1/notifications/n-1/read/"},
		{Method: "POST", Path: "/api/v1/notifications/a/b/read"},
		{Method: "POST", Path: "/api/v1/push-devices/d-1"},
		{Method: "DELETE", Path: "/api/v1/push-devices"},
		{Method: "PUT", Path: "/api/v1/tenant/notification-settings"},
	} {
		d := checker.Check(context.Background(), usecase.CheckInput{Claims: baseClaims(), Request: req})
		assert.False(t, d.Allow, "%s %s", req.Method, req.Path)
		assert.Equal(t, domain.DenyTenantReadOnly, d.Reason, "%s %s", req.Method, req.Path)
	}
}

// The exemption skips only the read-only gate: a later check still denies.
func TestCheck_ReadOnlyGate_ReactivateExempt_LaterChecksStillRun(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.SeedMembershipContext(tenant, user, domain.NewMembershipContext(), domain.CacheFresh)
	cache.SeedTenantContext(tenant, domain.TenantContext{ReadOnly: true, FeatureFlags: []string{}}, domain.CacheFresh)
	checker := newTestChecker(cache, &fixtures.FakeOrgMembershipClient{}, nil)

	decision := checker.Check(context.Background(), usecase.CheckInput{
		Claims: baseClaims(),
		Request: policy.RequestFacts{
			Method: "POST",
			Path:   "/api/v1/tenants/" + tenant + "/subscription/reactivate",
			Action: policy.ActionManageDepartmentMemberships,
		},
	})
	assert.False(t, decision.Allow)
	assert.Equal(t, domain.DenyRoleInsufficient, decision.Reason)
}

func TestCheck_BaseRoleInsufficient(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.SeedMembershipContext(tenant, user, domain.NewMembershipContext(), domain.CacheFresh)
	cache.SeedTenantContext(tenant, domain.NewTenantContext(), domain.CacheFresh)
	checker := newTestChecker(cache, &fixtures.FakeOrgMembershipClient{}, nil)

	decision := checker.Check(context.Background(), usecase.CheckInput{
		Claims:  baseClaims(),
		Request: policy.RequestFacts{Method: "POST", Action: policy.ActionManageDepartmentMemberships},
	})

	assert.False(t, decision.Allow)
	assert.Equal(t, domain.DenyRoleInsufficient, decision.Reason)
}

// ADR-0009 Option C: a custom role name from a fresh cache hit must appear
// verbatim in x-tenant-roles — it is passed through, never filtered.
func TestCheck_CustomRole_FreshCache_HeaderContainsCustomRole(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.SeedMembershipContext(tenant, user, domain.MembershipContext{
		Roles:       []string{"director"},
		Departments: []domain.Department{},
	}, domain.CacheFresh)
	cache.SeedTenantContext(tenant, domain.TenantContext{Plan: "enterprise", FeatureFlags: []string{}, ResidencyMode: "standard"}, domain.CacheFresh)
	checker := newTestChecker(cache, &fixtures.FakeOrgMembershipClient{}, nil)

	decision := checker.Check(context.Background(), usecase.CheckInput{
		Claims:  baseClaims(),
		Request: policy.RequestFacts{Method: "GET"},
	})

	require.True(t, decision.Allow)
	assert.Equal(t, "director", decision.Headers[domain.HeaderTenantRoles],
		"custom role name must appear verbatim in x-tenant-roles")
}

// ADR-0009 Option C: when a user holds both platform-default and custom roles,
// all must appear comma-separated in x-tenant-roles in the original order.
func TestCheck_MultipleRoles_PlatformAndCustom_AllInHeader(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.SeedMembershipContext(tenant, user, domain.MembershipContext{
		Roles:       []string{"tenant_admin", "director", "vp_finance"},
		Departments: []domain.Department{},
	}, domain.CacheFresh)
	cache.SeedTenantContext(tenant, domain.TenantContext{Plan: "enterprise", FeatureFlags: []string{}, ResidencyMode: "standard"}, domain.CacheFresh)
	checker := newTestChecker(cache, &fixtures.FakeOrgMembershipClient{}, nil)

	decision := checker.Check(context.Background(), usecase.CheckInput{
		Claims:  baseClaims(),
		Request: policy.RequestFacts{Method: "GET"},
	})

	require.True(t, decision.Allow)
	assert.Equal(t, "tenant_admin,director,vp_finance", decision.Headers[domain.HeaderTenantRoles],
		"all roles must be comma-joined in wire order")
}

// ADR-0009 Option C: a user holding only a custom role must be allowed for a
// generic (no named action) request — custom roles are pass-through, not
// blocking.
func TestCheck_CustomOnlyRole_GenericRequest_Allows(t *testing.T) {
	t.Parallel()
	for _, roles := range [][]string{
		{"director"},
		{"managing_director"},
		{"vp_finance"},
		{"cfo", "regional_head"},
	} {
		cache := fixtures.NewFakeCache()
		cache.SeedMembershipContext(tenant, user, domain.MembershipContext{
			Roles:       roles,
			Departments: []domain.Department{},
		}, domain.CacheFresh)
		cache.SeedTenantContext(tenant, domain.TenantContext{Plan: "pro", FeatureFlags: []string{}, ResidencyMode: "standard"}, domain.CacheFresh)
		checker := newTestChecker(cache, &fixtures.FakeOrgMembershipClient{}, nil)

		decision := checker.Check(context.Background(), usecase.CheckInput{
			Claims:  baseClaims(),
			Request: policy.RequestFacts{Method: "GET"},
		})

		assert.True(t, decision.Allow, "custom-only roles must allow generic requests: %v", roles)
		assert.Equal(t, domain.DenyReason(""), decision.Reason, "no deny reason expected for allowed: %v", roles)
	}
}

// ADR-0009 Option C: a user holding only a custom role (e.g. director) must
// be denied a privileged action that requires a platform default role —
// custom roles are ignored by policy predicates.
func TestCheck_CustomOnlyRole_PrivilegedAction_DeniesRoleInsufficient(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		roles  []string
		action policy.Action
	}{
		{[]string{"director"}, policy.ActionOverrideWorkflowAssignee},
		{[]string{"managing_director"}, policy.ActionOverrideWorkflowAssignee},
		{[]string{"vp_finance"}, policy.ActionManageDepartmentMemberships},
		{[]string{"director", "vp_finance"}, policy.ActionManageDepartmentMemberships},
	} {
		cache := fixtures.NewFakeCache()
		cache.SeedMembershipContext(tenant, user, domain.MembershipContext{
			Roles:       tc.roles,
			Departments: []domain.Department{},
		}, domain.CacheFresh)
		cache.SeedTenantContext(tenant, domain.NewTenantContext(), domain.CacheFresh)
		checker := newTestChecker(cache, &fixtures.FakeOrgMembershipClient{}, nil)

		decision := checker.Check(context.Background(), usecase.CheckInput{
			Claims:  baseClaims(),
			Request: policy.RequestFacts{Method: "POST", Action: tc.action},
		})

		assert.False(t, decision.Allow, "custom role %v must not grant %s", tc.roles, tc.action)
		assert.Equal(t, domain.DenyRoleInsufficient, decision.Reason,
			"custom role %v on action %s must yield DENY_ROLE_INSUFFICIENT, not any other reason", tc.roles, tc.action)
	}
}

// ADR-0009 Option C: on a cache miss, roles from I-8's new tenant_roles format
// flow through the full pipeline and appear in the x-tenant-roles header.
// This exercises the client→domain→cache→header path end-to-end at usecase level.
func TestCheck_CacheMiss_MultipleRoles_AllInHeader(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	org := &fixtures.FakeOrgMembershipClient{
		GetMembershipsFunc: func(ctx context.Context, tn, u string) (domain.MembershipContext, domain.TenantContext, error) {
			return domain.MembershipContext{
				Roles:       []string{"tenant_admin", "director"},
				Departments: []domain.Department{},
			}, domain.TenantContext{Plan: "pro", FeatureFlags: []string{}, ResidencyMode: "standard"}, nil
		},
	}
	checker := newTestChecker(cache, org, nil)

	decision := checker.Check(context.Background(), usecase.CheckInput{
		Claims:  baseClaims(),
		Request: policy.RequestFacts{Method: "GET"},
	})

	require.True(t, decision.Allow)
	assert.Equal(t, "tenant_admin,director", decision.Headers[domain.HeaderTenantRoles])
	assert.EqualValues(t, 1, org.MembershipCalls, "cache was cold — exactly one I-8 call expected")
}

// Precedence-order tests (§3.1/§12): a request that would independently fail
// multiple checks must return the reason the precedence order predicts.

func TestCheck_Precedence_ReadOnlyWinsOverRoleInsufficient(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	// No roles at all (would fail the base policy, step 3) AND read-only
	// (would fail step 2). Step 2 must win.
	cache.SeedMembershipContext(tenant, user, domain.NewMembershipContext(), domain.CacheFresh)
	cache.SeedTenantContext(tenant, domain.TenantContext{ReadOnly: true, FeatureFlags: []string{}}, domain.CacheFresh)
	checker := newTestChecker(cache, &fixtures.FakeOrgMembershipClient{}, nil)

	decision := checker.Check(context.Background(), usecase.CheckInput{
		Claims:  baseClaims(),
		Request: policy.RequestFacts{Method: "POST", Action: policy.ActionManageDepartmentMemberships},
	})

	assert.Equal(t, domain.DenyTenantReadOnly, decision.Reason)
}

func TestCheck_Precedence_RoleInsufficientWinsOverTenderACL(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.SeedMembershipContext(tenant, user, domain.NewMembershipContext(), domain.CacheFresh)
	cache.SeedTenantContext(tenant, domain.NewTenantContext(), domain.CacheFresh)
	restricted := usecase.NewRestrictedTenderSet(5 * time.Second)
	require.NoError(t, restricted.MarkRestricted(context.Background(), tenant, "tender-1"))
	org := &fixtures.FakeOrgMembershipClient{
		GetTenderACLFunc: func(ctx context.Context, tenant, tenderID, user string) (domain.TenderACL, error) {
			return domain.TenderACL{}, nil // no grant -> would deny at step 4 too
		},
	}
	checker := newTestChecker(cache, org, restricted)

	decision := checker.Check(context.Background(), usecase.CheckInput{
		Claims: baseClaims(),
		Request: policy.RequestFacts{
			Method: "POST", Action: policy.ActionManageDepartmentMemberships, // no roles -> fails step 3
			TenderID: "tender-1", RequiredAccessLevel: domain.AccessLevelView,
		},
	})

	assert.Equal(t, domain.DenyRoleInsufficient, decision.Reason)
	assert.Zero(t, org.TenderACLCalls, "step 4 must only run if step 3 would otherwise allow")
}

func TestCheck_Precedence_TenderACLWinsOverMFA(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.SeedMembershipContext(tenant, user, domain.NewMembershipContext(), domain.CacheFresh)
	cache.SeedTenantContext(tenant, domain.NewTenantContext(), domain.CacheFresh)
	restricted := usecase.NewRestrictedTenderSet(5 * time.Second)
	require.NoError(t, restricted.MarkRestricted(context.Background(), tenant, "tender-1"))
	org := &fixtures.FakeOrgMembershipClient{
		GetTenderACLFunc: func(ctx context.Context, tenant, tenderID, user string) (domain.TenderACL, error) {
			return domain.TenderACL{}, nil // insufficient -> denies at step 4
		},
	}
	checker := newTestChecker(cache, org, restricted)

	decision := checker.Check(context.Background(), usecase.CheckInput{
		Claims: usecase.Claims{Subject: user, Issuer: dedicatedIssuer, AuthTime: 0}, // ancient auth_time -> would fail MFA gate too
		Request: policy.RequestFacts{
			Method: "POST", Action: policy.ActionGeneric,
			TenderID: "tender-1", RequiredAccessLevel: domain.AccessLevelView,
			RequiredDepartmentLevel: policy.LevelApprover,
		},
	})

	assert.Equal(t, domain.DenyTenderACLInsufficient, decision.Reason)
	assert.Zero(t, org.MFACalls, "step 5 must only run if steps 1-4 would otherwise allow")
}

func TestCheck_TenderACL_CacheHit_SkipsSiblingCall(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.SeedMembershipContext(tenant, user, domain.NewMembershipContext(), domain.CacheFresh)
	cache.SeedTenantContext(tenant, domain.NewTenantContext(), domain.CacheFresh)
	gen, err := cache.GetSubjectGen(context.Background(), tenant, user)
	require.NoError(t, err)
	require.NoError(t, cache.SetTenderACL(context.Background(), tenant, "tender-1", user, domain.TenderACL{HasAccess: true, AccessLevel: strPtr(domain.AccessLevelApprove)}, gen))
	restricted := usecase.NewRestrictedTenderSet(5 * time.Second)
	require.NoError(t, restricted.MarkRestricted(context.Background(), tenant, "tender-1"))
	org := &fixtures.FakeOrgMembershipClient{}
	checker := newTestChecker(cache, org, restricted)

	decision := checker.Check(context.Background(), usecase.CheckInput{
		Claims:  baseClaims(),
		Request: policy.RequestFacts{Method: "GET", TenderID: "tender-1", RequiredAccessLevel: domain.AccessLevelView},
	})

	assert.True(t, decision.Allow)
	assert.Zero(t, org.TenderACLCalls, "a cache hit must never call the sibling")
}

func TestCheck_TenderACL_SetCacheFails_StillAllowsOnGrant(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.SeedMembershipContext(tenant, user, domain.NewMembershipContext(), domain.CacheFresh)
	cache.SeedTenantContext(tenant, domain.NewTenantContext(), domain.CacheFresh)
	cache.SetTenderACLErr = errors.New("valkey down")
	restricted := usecase.NewRestrictedTenderSet(5 * time.Second)
	require.NoError(t, restricted.MarkRestricted(context.Background(), tenant, "tender-1"))
	org := &fixtures.FakeOrgMembershipClient{
		GetTenderACLFunc: func(ctx context.Context, tenant, tenderID, user string) (domain.TenderACL, error) {
			return domain.TenderACL{HasAccess: true, AccessLevel: strPtr(domain.AccessLevelApprove)}, nil
		},
	}
	checker := newTestChecker(cache, org, restricted)

	decision := checker.Check(context.Background(), usecase.CheckInput{
		Claims:  baseClaims(),
		Request: policy.RequestFacts{Method: "GET", TenderID: "tender-1", RequiredAccessLevel: domain.AccessLevelView},
	})

	assert.True(t, decision.Allow, "a best-effort cache write failure must not affect the decision")
}

func TestCheck_TenderACL_GetCacheErrors_FallsThroughToSibling(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.SeedMembershipContext(tenant, user, domain.NewMembershipContext(), domain.CacheFresh)
	cache.SeedTenantContext(tenant, domain.NewTenantContext(), domain.CacheFresh)
	cache.GetTenderACLErr = errors.New("valkey down")
	restricted := usecase.NewRestrictedTenderSet(5 * time.Second)
	require.NoError(t, restricted.MarkRestricted(context.Background(), tenant, "tender-1"))
	org := &fixtures.FakeOrgMembershipClient{
		GetTenderACLFunc: func(ctx context.Context, tenant, tenderID, user string) (domain.TenderACL, error) {
			return domain.TenderACL{HasAccess: true, AccessLevel: strPtr(domain.AccessLevelApprove)}, nil
		},
	}
	checker := newTestChecker(cache, org, restricted)

	decision := checker.Check(context.Background(), usecase.CheckInput{
		Claims:  baseClaims(),
		Request: policy.RequestFacts{Method: "GET", TenderID: "tender-1", RequiredAccessLevel: domain.AccessLevelView},
	})

	assert.True(t, decision.Allow)
	assert.Equal(t, int64(1), org.TenderACLCalls)
}

// tenderRaceChecker returns a checker whose TAC-4 call runs during(cache)
// before answering with a grant, plus the request facts that reach it.
func tenderRaceChecker(t *testing.T, cache *fixtures.FakeCache, during func()) (*usecase.Checker, policy.RequestFacts) {
	t.Helper()
	cache.SeedMembershipContext(tenant, user, domain.NewMembershipContext(), domain.CacheFresh)
	cache.SeedTenantContext(tenant, domain.NewTenantContext(), domain.CacheFresh)
	restricted := usecase.NewRestrictedTenderSet(5 * time.Second)
	require.NoError(t, restricted.MarkRestricted(context.Background(), tenant, "tender-1"))
	org := &fixtures.FakeOrgMembershipClient{
		GetTenderACLFunc: func(ctx context.Context, tenant, tenderID, user string) (domain.TenderACL, error) {
			during()
			return domain.TenderACL{HasAccess: true, AccessLevel: strPtr(domain.AccessLevelApprove)}, nil
		},
	}
	return newTestChecker(cache, org, restricted), policy.RequestFacts{
		Method: "GET", TenderID: "tender-1", RequiredAccessLevel: domain.AccessLevelView,
	}
}

// §16 AE-51: a tender-access event that evicts while TAC-4 is answering wins.
func TestCheck_TenderACL_EvictionDuringTAC4_SkipsWrite(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	checker, req := tenderRaceChecker(t, cache, func() {
		require.NoError(t, cache.EvictTenderACLForUser(context.Background(), tenant, user))
	})

	decision := checker.Check(context.Background(), usecase.CheckInput{Claims: baseClaims(), Request: req})

	assert.True(t, decision.Allow, "this request still gets TAC-4's answer")
	assert.Contains(t, cache.SortedCalls(), "SetTenderACLSkipped:"+tenant+":tender-1:"+user)
}

func TestCheck_TenderACL_GenReadFails_NoWrite(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.GenErr = errors.New("valkey blip")
	checker, req := tenderRaceChecker(t, cache, func() {})

	decision := checker.Check(context.Background(), usecase.CheckInput{Claims: baseClaims(), Request: req})

	assert.True(t, decision.Allow)
	assert.NotContains(t, cache.SortedCalls(), "SetTenderACL:"+tenant+":tender-1:"+user)
}

// §16 AE-51: a tenant event (e.g. a cancellation turning on read_only) that
// evicts ae:tenant while I-8 is answering is not undone.
func TestCheck_Allow_TenantEvictionDuringI8_SkipsTenantWrite(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	org := &fixtures.FakeOrgMembershipClient{
		GetMembershipsFunc: func(ctx context.Context, tn, u string) (domain.MembershipContext, domain.TenantContext, error) {
			require.NoError(t, cache.EvictTenantContext(ctx, tn))
			return domain.MembershipContext{Roles: []string{"tenant_admin"}}, domain.TenantContext{Plan: "pro", ResidencyMode: "standard"}, nil
		},
	}
	checker := newTestChecker(cache, org, nil)

	decision := checker.Check(context.Background(), usecase.CheckInput{Claims: baseClaims()})

	assert.True(t, decision.Allow)
	assert.Contains(t, cache.SortedCalls(), "SetTenantContextSkipped:"+tenant)
	assert.Contains(t, cache.SortedCalls(), "SetMembershipContext:"+tenant+":"+user)
	assert.NotContains(t, cache.SortedCalls(), "SetMembershipContextSkipped:"+tenant+":"+user,
		"a tenant eviction does not touch the user token")
}

func TestCheck_Allow_TenantGenReadFails_NoTenantWrite(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.TenantGenErr = errors.New("valkey blip")
	org := &fixtures.FakeOrgMembershipClient{
		GetMembershipsFunc: func(ctx context.Context, tenant, user string) (domain.MembershipContext, domain.TenantContext, error) {
			return domain.MembershipContext{Roles: []string{"tenant_admin"}}, domain.TenantContext{Plan: "pro", ResidencyMode: "standard"}, nil
		},
	}
	checker := newTestChecker(cache, org, nil)

	decision := checker.Check(context.Background(), usecase.CheckInput{Claims: baseClaims()})

	assert.True(t, decision.Allow)
	assert.NotContains(t, cache.SortedCalls(), "SetTenantContext:"+tenant)
	assert.Contains(t, cache.SortedCalls(), "SetMembershipContext:"+tenant+":"+user)
}

func TestCheck_TenderACL_Allow_WhenSufficientGrant(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.SeedMembershipContext(tenant, user, domain.NewMembershipContext(), domain.CacheFresh)
	cache.SeedTenantContext(tenant, domain.NewTenantContext(), domain.CacheFresh)
	restricted := usecase.NewRestrictedTenderSet(5 * time.Second)
	require.NoError(t, restricted.MarkRestricted(context.Background(), tenant, "tender-1"))
	org := &fixtures.FakeOrgMembershipClient{
		GetTenderACLFunc: func(ctx context.Context, tenant, tenderID, user string) (domain.TenderACL, error) {
			return domain.TenderACL{HasAccess: true, AccessLevel: strPtr(domain.AccessLevelApprove)}, nil
		},
	}
	checker := newTestChecker(cache, org, restricted)

	decision := checker.Check(context.Background(), usecase.CheckInput{
		Claims: baseClaims(),
		Request: policy.RequestFacts{
			Method: "GET", TenderID: "tender-1", RequiredAccessLevel: domain.AccessLevelView,
		},
	})

	assert.True(t, decision.Allow)
}

func TestCheck_TenderACL_NotRestricted_SkipsOverlayEntirely(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.SeedMembershipContext(tenant, user, domain.NewMembershipContext(), domain.CacheFresh)
	cache.SeedTenantContext(tenant, domain.NewTenantContext(), domain.CacheFresh)
	org := &fixtures.FakeOrgMembershipClient{} // GetTenderACLFunc left nil — must never be needed
	checker := newTestChecker(cache, org, nil) // tender-1 never marked restricted

	decision := checker.Check(context.Background(), usecase.CheckInput{
		Claims:  baseClaims(),
		Request: policy.RequestFacts{Method: "GET", TenderID: "tender-1", RequiredAccessLevel: domain.AccessLevelEdit},
	})

	assert.True(t, decision.Allow, "default department membership is sufficient for a non-restricted tender")
	assert.Zero(t, org.TenderACLCalls)
}

func TestCheck_TenderACLFailure_FailsClosedForOverlayOnly(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.SeedMembershipContext(tenant, user, domain.NewMembershipContext(), domain.CacheFresh)
	cache.SeedTenantContext(tenant, domain.NewTenantContext(), domain.CacheFresh)
	restricted := usecase.NewRestrictedTenderSet(5 * time.Second)
	require.NoError(t, restricted.MarkRestricted(context.Background(), tenant, "tender-1"))
	org := &fixtures.FakeOrgMembershipClient{
		GetTenderACLFunc: func(ctx context.Context, tenant, tenderID, user string) (domain.TenderACL, error) {
			return domain.TenderACL{}, domain.ErrUnavailable
		},
	}
	checker := newTestChecker(cache, org, restricted)

	decision := checker.Check(context.Background(), usecase.CheckInput{
		Claims:  baseClaims(),
		Request: policy.RequestFacts{Method: "GET", TenderID: "tender-1", RequiredAccessLevel: domain.AccessLevelView},
	})

	assert.False(t, decision.Allow)
	assert.Equal(t, domain.DenyTenderACLInsufficient, decision.Reason, "§7 row 4: fails closed for the overlay only, never DENY_SERVICE_UNAVAILABLE")
}

func TestCheck_MFA_FreshAllowsStaleDenies(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	authTime := now.Add(-2 * time.Minute)

	newChecker := func() *usecase.Checker {
		cache := fixtures.NewFakeCache()
		cache.SeedMembershipContext(tenant, user, domain.NewMembershipContext(), domain.CacheFresh)
		cache.SeedTenantContext(tenant, domain.NewTenantContext(), domain.CacheFresh)
		org := &fixtures.FakeOrgMembershipClient{
			GetMFAFreshnessFunc: func(ctx context.Context, tenant string) (time.Duration, error) {
				return 5 * time.Minute, nil
			},
		}
		checker := newTestChecker(cache, org, nil)
		checker.SetClock(func() time.Time { return now })
		return checker
	}

	fresh := newChecker()
	decision := fresh.Check(context.Background(), usecase.CheckInput{
		Claims:  usecase.Claims{Subject: user, Issuer: dedicatedIssuer, AuthTime: authTime.Unix()},
		Request: policy.RequestFacts{Method: "POST", RequiredDepartmentLevel: policy.LevelApprover},
	})
	assert.True(t, decision.Allow, "auth_time within the freshness window must allow")

	staleAuthTime := now.Add(-10 * time.Minute)
	stale := newChecker()
	decision = stale.Check(context.Background(), usecase.CheckInput{
		Claims:  usecase.Claims{Subject: user, Issuer: dedicatedIssuer, AuthTime: staleAuthTime.Unix()},
		Request: policy.RequestFacts{Method: "POST", RequiredDepartmentLevel: policy.LevelApprover},
	})
	assert.False(t, decision.Allow)
	assert.Equal(t, domain.DenyMFAStale, decision.Reason)
}

func TestCheck_MFA_FutureAuthTime_FailsClosed(t *testing.T) {
	t.Parallel()
	// A JWT with auth_time in the future produces a negative duration from
	// now.Sub(future). Without the authTime.After(now) guard, a negative
	// duration is never > window (positive) so the gate would silently allow.
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	futureAuthTime := now.Add(24 * time.Hour) // auth_time one day in the future

	cache := fixtures.NewFakeCache()
	cache.SeedMembershipContext(tenant, user, domain.NewMembershipContext(), domain.CacheFresh)
	cache.SeedTenantContext(tenant, domain.NewTenantContext(), domain.CacheFresh)
	org := &fixtures.FakeOrgMembershipClient{
		GetMFAFreshnessFunc: func(ctx context.Context, _ string) (time.Duration, error) {
			return 5 * time.Minute, nil
		},
	}
	checker := newTestChecker(cache, org, nil)
	checker.SetClock(func() time.Time { return now })

	decision := checker.Check(context.Background(), usecase.CheckInput{
		Claims:  usecase.Claims{Subject: user, Issuer: dedicatedIssuer, AuthTime: futureAuthTime.Unix()},
		Request: policy.RequestFacts{Method: "POST", RequiredDepartmentLevel: policy.LevelApprover},
	})

	assert.False(t, decision.Allow, "a future auth_time must fail closed — it is not a fresh authentication")
	assert.Equal(t, domain.DenyMFAStale, decision.Reason)
}

func TestCheck_TenderACL_MissingTenderID_WithAccessLevel_DeniesMalformedIdentity(t *testing.T) {
	t.Parallel()
	// A route that carries required_access_level but yields no TenderID
	// (e.g. path /tenders/ with trailing slash, or route misconfiguration)
	// must deny rather than silently skip the overlay. Without this guard
	// the tender-ACL step would be bypassed entirely.
	cache := fixtures.NewFakeCache()
	cache.SeedMembershipContext(tenant, user, domain.NewMembershipContext(), domain.CacheFresh)
	cache.SeedTenantContext(tenant, domain.NewTenantContext(), domain.CacheFresh)
	org := &fixtures.FakeOrgMembershipClient{}
	checker := newTestChecker(cache, org, nil)

	decision := checker.Check(context.Background(), usecase.CheckInput{
		Claims: baseClaims(),
		Request: policy.RequestFacts{
			Method:              "GET",
			TenderID:            "",                     // path parsing failed or path is /tenders/
			RequiredAccessLevel: domain.AccessLevelView, // route is meant to be tender-scoped
		},
	})

	assert.False(t, decision.Allow)
	assert.Equal(t, domain.DenyMalformedIdentity, decision.Reason,
		"a tender-scoped route (required_access_level set) with no extractable TenderID must deny, not skip the overlay")
	assert.Zero(t, org.TenderACLCalls, "TAC-4 must never be called when TenderID is empty")
}

func TestCheck_MFA_NotRequired_SkipsFreshnessCallEntirely(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.SeedMembershipContext(tenant, user, domain.NewMembershipContext(), domain.CacheFresh)
	cache.SeedTenantContext(tenant, domain.NewTenantContext(), domain.CacheFresh)
	org := &fixtures.FakeOrgMembershipClient{}
	checker := newTestChecker(cache, org, nil)

	decision := checker.Check(context.Background(), usecase.CheckInput{
		Claims:  baseClaims(),
		Request: policy.RequestFacts{Method: "GET"}, // no RequiredDepartmentLevel
	})

	assert.True(t, decision.Allow)
	assert.Zero(t, org.MFACalls, "§4.4: the MFA-freshness call must only run for the minority of approver-gated requests")
}

func TestCheck_MFAFreshnessCallFails_FailsClosed(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.SeedMembershipContext(tenant, user, domain.NewMembershipContext(), domain.CacheFresh)
	cache.SeedTenantContext(tenant, domain.NewTenantContext(), domain.CacheFresh)
	org := &fixtures.FakeOrgMembershipClient{
		GetMFAFreshnessFunc: func(ctx context.Context, tenant string) (time.Duration, error) {
			return 0, domain.ErrUnavailable
		},
	}
	checker := newTestChecker(cache, org, nil)

	decision := checker.Check(context.Background(), usecase.CheckInput{
		Claims:  baseClaims(),
		Request: policy.RequestFacts{Method: "POST", RequiredDepartmentLevel: policy.LevelApprover},
	})

	assert.False(t, decision.Allow)
	assert.Equal(t, domain.DenyMFAStale, decision.Reason)
}

// MFA freshness must never be cached — a dedicated regression test on top
// of the type-level one in internal/domain (§4.4/§8.3).
func TestCheck_MFAFreshness_NeverWrittenToCache(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.SeedMembershipContext(tenant, user, domain.NewMembershipContext(), domain.CacheFresh)
	cache.SeedTenantContext(tenant, domain.NewTenantContext(), domain.CacheFresh)
	org := &fixtures.FakeOrgMembershipClient{
		GetMFAFreshnessFunc: func(ctx context.Context, tenant string) (time.Duration, error) { return 5 * time.Minute, nil },
	}
	checker := newTestChecker(cache, org, nil)

	checker.Check(context.Background(), usecase.CheckInput{
		Claims:  usecase.Claims{Subject: user, Issuer: dedicatedIssuer, AuthTime: time.Now().Unix()},
		Request: policy.RequestFacts{Method: "POST", RequiredDepartmentLevel: policy.LevelApprover},
	})

	for _, call := range cache.SortedCalls() {
		assert.NotContains(t, call, "SetMembershipContext", "MFA-gated request must not have re-written ae:ctx from a non-rebuild path")
	}
	assert.Equal(t, int64(1), org.MFACalls)
}

// §7 failure-handling matrix, end to end through Checker.

func TestCheck_Row1_ValkeyDown_SiblingHealthy_Bypass(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.CtxErr = errors.New("connection refused")
	cache.TenantErr = errors.New("connection refused")
	org := &fixtures.FakeOrgMembershipClient{
		GetMembershipsFunc: func(ctx context.Context, tenant, user string) (domain.MembershipContext, domain.TenantContext, error) {
			return domain.MembershipContext{Roles: []string{"tenant_admin"}}, domain.NewTenantContext(), nil
		},
	}
	checker := newTestChecker(cache, org, nil)

	decision := checker.Check(context.Background(), usecase.CheckInput{Claims: baseClaims(), Request: policy.RequestFacts{Method: "GET"}})

	assert.True(t, decision.Allow, "§7 row 1: Valkey down must bypass the cache, not fail closed, when the sibling is healthy")
	assert.Equal(t, int64(1), org.MembershipCalls)
}

func TestCheck_Row2_SiblingDown_ValkeyHealthy_ServesStale(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.SeedMembershipContext(tenant, user, domain.MembershipContext{Roles: []string{"stale-role"}}, domain.CacheStale)
	cache.SeedTenantContext(tenant, domain.TenantContext{Plan: "stale-plan", FeatureFlags: []string{}}, domain.CacheStale)
	org := &fixtures.FakeOrgMembershipClient{
		GetMembershipsFunc: func(ctx context.Context, tenant, user string) (domain.MembershipContext, domain.TenantContext, error) {
			return domain.MembershipContext{}, domain.TenantContext{}, domain.ErrUnavailable
		},
	}
	checker := newTestChecker(cache, org, nil)

	decision := checker.Check(context.Background(), usecase.CheckInput{Claims: baseClaims(), Request: policy.RequestFacts{Method: "GET"}})

	require.True(t, decision.Allow, "§7 row 2: a stale entry must be served when the sibling is unreachable")
	assert.Equal(t, "stale-role", decision.Headers[domain.HeaderTenantRoles])
	assert.Equal(t, "stale-plan", decision.Headers[domain.HeaderPlan])
}

func TestCheck_Row2Degenerate_SiblingDown_NoStaleEntry_FailsClosed(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache() // nothing ever cached — a true Miss
	org := &fixtures.FakeOrgMembershipClient{
		GetMembershipsFunc: func(ctx context.Context, tenant, user string) (domain.MembershipContext, domain.TenantContext, error) {
			return domain.MembershipContext{}, domain.TenantContext{}, domain.ErrUnavailable
		},
	}
	checker := newTestChecker(cache, org, nil)

	decision := checker.Check(context.Background(), usecase.CheckInput{Claims: baseClaims()})

	assert.False(t, decision.Allow)
	assert.Equal(t, domain.DenyServiceUnavailable, decision.Reason)
}

func TestCheck_Row3_BothDown_FailsClosed(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.CtxErr = errors.New("connection refused")
	cache.TenantErr = errors.New("connection refused")
	org := &fixtures.FakeOrgMembershipClient{
		GetMembershipsFunc: func(ctx context.Context, tenant, user string) (domain.MembershipContext, domain.TenantContext, error) {
			return domain.MembershipContext{}, domain.TenantContext{}, domain.ErrUnavailable
		},
	}
	checker := newTestChecker(cache, org, nil)

	decision := checker.Check(context.Background(), usecase.CheckInput{Claims: baseClaims()})

	assert.False(t, decision.Allow)
	assert.Equal(t, domain.DenyServiceUnavailable, decision.Reason, "§9: 503-class, distinguishable from a 403 deny")
}

// Convergence-without-events: with the sibling healthy, an entry that has
// aged past its TTL (event delivery totally failed) must self-correct via
// plain read-through — this is a DIFFERENT code path from stale-if-error
// (Row2 above), which only serves stale when the sibling is unreachable.
// The doc is explicit these two must not be conflated.
func TestCheck_ConvergenceWithoutEvents_DistinctFromStaleIfError(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.SeedMembershipContext(tenant, user, domain.MembershipContext{Roles: []string{"stale-role"}}, domain.CacheStale)
	cache.SeedTenantContext(tenant, domain.TenantContext{Plan: "stale-plan", FeatureFlags: []string{}}, domain.CacheStale)
	org := &fixtures.FakeOrgMembershipClient{
		GetMembershipsFunc: func(ctx context.Context, tenant, user string) (domain.MembershipContext, domain.TenantContext, error) {
			return domain.MembershipContext{Roles: []string{"fresh-role"}}, domain.TenantContext{Plan: "fresh-plan", FeatureFlags: []string{}}, nil
		},
	}
	checker := newTestChecker(cache, org, nil)

	decision := checker.Check(context.Background(), usecase.CheckInput{Claims: baseClaims(), Request: policy.RequestFacts{Method: "GET"}})

	require.True(t, decision.Allow)
	assert.Equal(t, "fresh-role", decision.Headers[domain.HeaderTenantRoles], "a healthy sibling must always win over a stale cache entry — TTL expiry alone never triggers stale-if-error serving")
	assert.Equal(t, "fresh-plan", decision.Headers[domain.HeaderPlan])
	assert.Equal(t, int64(1), org.MembershipCalls)
}

func TestCheck_SetCacheFailsAfterSiblingRebuild_StillAllows(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.SetCtxErr = errors.New("valkey down")
	cache.SetTenantErr = errors.New("valkey down")
	org := &fixtures.FakeOrgMembershipClient{
		GetMembershipsFunc: func(ctx context.Context, tenant, user string) (domain.MembershipContext, domain.TenantContext, error) {
			return domain.MembershipContext{Roles: []string{"tenant_admin"}}, domain.NewTenantContext(), nil
		},
	}
	checker := newTestChecker(cache, org, nil)

	decision := checker.Check(context.Background(), usecase.CheckInput{Claims: baseClaims(), Request: policy.RequestFacts{Method: "GET"}})

	assert.True(t, decision.Allow, "a best-effort cache write failure after a successful rebuild must not affect the decision")
}

func TestNoopRecorder_AllMethodsAreSafeNoOps(t *testing.T) {
	t.Parallel()
	var r usecase.NoopRecorder
	r.ObserveDecision(domain.DenyRoleInsufficient, false)
	r.ObserveCacheHit(true)
	r.ObserveNegativeCacheHit(false)
	r.ObserveStaleIfErrorServed()
	r.ObserveSingleflightCoalesced()
	r.ObserveI8Latency(time.Millisecond)
	r.ObserveI12Latency(time.Millisecond)
	r.ObserveI14Latency(time.Millisecond)
	r.ObserveDecisionLatency(time.Millisecond)
}

func TestCheck_Singleflight_CoalescesConcurrentMisses(t *testing.T) {
	cache := fixtures.NewFakeCache()
	release := make(chan struct{})
	var callCount int64
	var mu sync.Mutex
	org := &fixtures.FakeOrgMembershipClient{
		GetMembershipsFunc: func(ctx context.Context, tenant, user string) (domain.MembershipContext, domain.TenantContext, error) {
			mu.Lock()
			callCount++
			mu.Unlock()
			<-release
			return domain.NewMembershipContext(), domain.NewTenantContext(), nil
		},
	}
	checker := newTestChecker(cache, org, nil)

	const n = 20
	var wg sync.WaitGroup
	wg.Add(n)
	for i := 0; i < n; i++ {
		go func() {
			defer wg.Done()
			checker.Check(context.Background(), usecase.CheckInput{Claims: baseClaims(), Request: policy.RequestFacts{Method: "GET"}})
		}()
	}
	// Give every goroutine a chance to reach the in-flight rebuild call
	// before releasing it, so singleflight actually has something to coalesce.
	time.Sleep(50 * time.Millisecond)
	close(release)
	wg.Wait()

	mu.Lock()
	defer mu.Unlock()
	assert.Less(t, callCount, int64(n), "singleflight must coalesce concurrent rebuild calls for the same (tenant,user)")
}

func strPtr(s string) *string { return &s }

// countingRecorder records only what TestCheck_MissingSubject_IsRecorded asserts.
type countingRecorder struct {
	usecase.NoopRecorder
	mu      sync.Mutex
	reasons []domain.DenyReason
}

func (r *countingRecorder) ObserveDecision(reason domain.DenyReason, allowed bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !allowed {
		r.reasons = append(r.reasons, reason)
	}
}

// A request with no verified subject is denied inside Check — not in the gRPC
// adapter — so it is counted in iam_authz_enrichment_decisions_total like
// every other decision.
func TestCheck_MissingSubject_IsRecorded(t *testing.T) {
	t.Parallel()
	rec := &countingRecorder{}
	org := &fixtures.FakeOrgMembershipClient{}
	checker := usecase.NewChecker(fixtures.NewFakeCache(), org,
		usecase.NewRealmMap(map[string]string{dedicatedIssuer: tenant}, 5*time.Second),
		usecase.NewRestrictedTenderSet(5*time.Second), fixtures.NoopLogger{}, rec, usecase.CheckerConfig{})

	decision := checker.Check(context.Background(), usecase.CheckInput{Claims: usecase.Claims{Issuer: dedicatedIssuer}})

	assert.False(t, decision.Allow)
	assert.Equal(t, domain.DenyMalformedIdentity, decision.Reason)
	assert.Equal(t, []domain.DenyReason{domain.DenyMalformedIdentity}, rec.reasons)
	assert.Zero(t, org.MembershipCalls)
}

// Regression: a coalesced I-8 call must not inherit the first caller's
// cancellation. Request A is cancelled (e.g. Envoy's deadline) while B waits
// on the same singleflight key; B must still get A's successful result.
func TestCheck_Singleflight_FirstCallerCancelled_OthersUnaffected(t *testing.T) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	org := &fixtures.FakeOrgMembershipClient{
		GetMembershipsFunc: func(ctx context.Context, _, _ string) (domain.MembershipContext, domain.TenantContext, error) {
			started <- struct{}{}
			select {
			case <-ctx.Done(): // the real HTTP client aborts on a cancelled request context
				return domain.MembershipContext{}, domain.TenantContext{}, domain.ErrUnavailable
			case <-release:
				return domain.MembershipContext{Roles: []string{"approver"}}, domain.TenantContext{Plan: "pro"}, nil
			}
		},
	}
	checker := newTestChecker(fixtures.NewFakeCache(), org, nil)

	ctxA, cancelA := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	var decB domain.Decision
	wg.Add(2)
	go func() { defer wg.Done(); checker.Check(ctxA, usecase.CheckInput{Claims: baseClaims()}) }()
	<-started
	go func() {
		defer wg.Done()
		decB = checker.Check(context.Background(), usecase.CheckInput{Claims: baseClaims()})
	}()
	time.Sleep(50 * time.Millisecond) // B joins A's in-flight call
	cancelA()
	time.Sleep(20 * time.Millisecond)
	close(release)
	wg.Wait()

	assert.NotEqual(t, domain.DenyServiceUnavailable, decB.Reason, "a healthy request must not fail because another caller was cancelled")
	assert.Equal(t, int64(1), atomic.LoadInt64(&org.MembershipCalls), "still one coalesced I-8 call")
}

// §16 AE-51: a request that starts after a revocation evicted ae:ctx must
// not join an I-8 call that started before it — that call may return the
// revoked roles. The write-guard token is part of the singleflight key, so B
// (which read the new token) makes its own call and gets the fresh answer.
func TestCheck_Singleflight_EvictionBetweenCallers_DoesNotShare(t *testing.T) {
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	var calls int64
	cache := fixtures.NewFakeCache()
	org := &fixtures.FakeOrgMembershipClient{
		GetMembershipsFunc: func(ctx context.Context, _, _ string) (domain.MembershipContext, domain.TenantContext, error) {
			tc := domain.TenantContext{Plan: "pro", ResidencyMode: "standard"}
			if atomic.AddInt64(&calls, 1) == 1 {
				started <- struct{}{}
				<-release
				return domain.MembershipContext{Roles: []string{"tenant_admin"}}, tc, nil // pre-revoke
			}
			return domain.MembershipContext{Roles: []string{"member"}}, tc, nil // post-revoke
		},
	}
	checker := newTestChecker(cache, org, nil)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); checker.Check(context.Background(), usecase.CheckInput{Claims: baseClaims()}) }()
	<-started
	require.NoError(t, cache.EvictMembershipContext(context.Background(), tenant, user)) // TenantRoleRevoked

	decB := checker.Check(context.Background(), usecase.CheckInput{Claims: baseClaims()})
	close(release)
	wg.Wait()

	require.True(t, decB.Allow)
	assert.Equal(t, "member", decB.Headers[domain.HeaderTenantRoles], "B must not get the pre-revoke roles")
	assert.Equal(t, int64(2), atomic.LoadInt64(&calls), "B made its own I-8 call")
}

// ─── read_only in x-feature-flags (§4.6 gap-closure contract) ───────────────

// A cancelled-grace-period tenant: reads are allowed and x-feature-flags must
// carry "read_only" so downstream services (LLM, Workflow, Tender) can adapt
// their UI without a separate API call (IAM-to-Commercial §4.6).
func TestCheck_Allow_ReadOnly_AppendsToFeatureFlags(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.SeedMembershipContext(tenant, user, domain.NewMembershipContext(), domain.CacheFresh)
	cache.SeedTenantContext(tenant, domain.TenantContext{
		Plan:          "pro",
		FeatureFlags:  []string{"sso_enabled"},
		ReadOnly:      true,
		ResidencyMode: "standard",
	}, domain.CacheFresh)
	checker := newTestChecker(cache, &fixtures.FakeOrgMembershipClient{}, nil)

	decision := checker.Check(context.Background(), usecase.CheckInput{
		Claims:  baseClaims(),
		Request: policy.RequestFacts{Method: "GET"},
	})

	require.True(t, decision.Allow)
	assert.Equal(t, "sso_enabled,read_only", decision.Headers[domain.HeaderFeatureFlags],
		"read_only sentinel must be appended to feature_flags on an allowed read for a cancelled-grace tenant")
}

// A non-cancelled tenant must never see "read_only" in x-feature-flags.
func TestCheck_Allow_NotReadOnly_NoSentinelInFeatureFlags(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.SeedMembershipContext(tenant, user, domain.NewMembershipContext(), domain.CacheFresh)
	cache.SeedTenantContext(tenant, domain.TenantContext{
		Plan:          "pro",
		FeatureFlags:  []string{"sso_enabled"},
		ReadOnly:      false,
		ResidencyMode: "standard",
	}, domain.CacheFresh)
	checker := newTestChecker(cache, &fixtures.FakeOrgMembershipClient{}, nil)

	decision := checker.Check(context.Background(), usecase.CheckInput{
		Claims:  baseClaims(),
		Request: policy.RequestFacts{Method: "GET"},
	})

	require.True(t, decision.Allow)
	assert.NotContains(t, decision.Headers[domain.HeaderFeatureFlags], "read_only",
		"non-cancelled tenant must never have read_only in x-feature-flags")
}

// ─── CD-37: x-residency-mode header (LLD §16 AE-40) ─────────────────────────

// residencyCountingRecorder counts ObserveResidencyUnknown calls; all other
// methods are no-ops via the embedded NoopRecorder.
type residencyCountingRecorder struct {
	usecase.NoopRecorder
	mu    sync.Mutex
	count int
}

func (r *residencyCountingRecorder) ObserveResidencyUnknown() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.count++
}

func (r *residencyCountingRecorder) residencyUnknownCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.count
}

func allowedCheckWithResidency(residencyMode string) domain.Decision {
	cache := fixtures.NewFakeCache()
	cache.SeedMembershipContext(tenant, user, domain.NewMembershipContext(), domain.CacheFresh)
	cache.SeedTenantContext(tenant, domain.TenantContext{
		Plan:          "enterprise",
		FeatureFlags:  []string{},
		ResidencyMode: residencyMode,
	}, domain.CacheFresh)
	checker := newTestChecker(cache, &fixtures.FakeOrgMembershipClient{}, nil)
	return checker.Check(context.Background(), usecase.CheckInput{
		Claims:  baseClaims(),
		Request: policy.RequestFacts{Method: "GET"},
	})
}

func TestCheck_Allow_StandardResidency_HeaderInjected(t *testing.T) {
	t.Parallel()
	decision := allowedCheckWithResidency("standard")
	require.True(t, decision.Allow)
	assert.Equal(t, "standard", decision.Headers[domain.HeaderResidencyMode],
		"x-residency-mode must carry the tenant's value when it is 'standard'")
}

func TestCheck_Allow_StrictResidency_HeaderInjected(t *testing.T) {
	t.Parallel()
	decision := allowedCheckWithResidency("strict")
	require.True(t, decision.Allow)
	assert.Equal(t, "strict", decision.Headers[domain.HeaderResidencyMode],
		"x-residency-mode must carry the tenant's value when it is 'strict'")
}

// TestCheck_Allow_UnknownResidency_CacheHit_DefaultsToStrict_Silent verifies
// that a cache hit with an unknown residency_mode is normalised to "strict" at
// the decode layer (GetTenantContext → NormaliseResidencyMode) without
// incrementing the metric. The metric fires only on the fresh I-8 path where
// Core can be actively sending a bad value worth alerting on; silent
// normalisation of stale cached entries avoids alert fatigue on redeploys.
func TestCheck_Allow_UnknownResidency_CacheHit_DefaultsToStrict_Silent(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.SeedMembershipContext(tenant, user, domain.NewMembershipContext(), domain.CacheFresh)
	// Empty ResidencyMode simulates a pre-CD-37 Core or a stale cache entry.
	cache.SeedTenantContext(tenant, domain.TenantContext{FeatureFlags: []string{}}, domain.CacheFresh)

	rec := &residencyCountingRecorder{}
	realmMap := usecase.NewRealmMap(map[string]string{dedicatedIssuer: tenant}, 5*time.Second)
	checker := usecase.NewChecker(cache, &fixtures.FakeOrgMembershipClient{}, realmMap,
		usecase.NewRestrictedTenderSet(5*time.Second), fixtures.NoopLogger{}, rec,
		usecase.CheckerConfig{SharedRealmIssuer: sharedRealmIssuer})

	decision := checker.Check(context.Background(), usecase.CheckInput{
		Claims:  baseClaims(),
		Request: policy.RequestFacts{Method: "GET"},
	})

	require.True(t, decision.Allow)
	assert.Equal(t, "strict", decision.Headers[domain.HeaderResidencyMode],
		"unknown residency_mode must fail-safe to strict via decode-layer normalisation")
	assert.Equal(t, 0, rec.residencyUnknownCount(),
		"cache-hit normalisation is silent — metric fires only on fresh I-8 reads")
}

func TestCheck_Allow_UnknownResidency_ExplicitlyBadValue_DefaultsToStrict(t *testing.T) {
	t.Parallel()
	// A future Core revision sends an unrecognised value — still must be
	// treated as unknown and default to strict.
	decision := allowedCheckWithResidency("lax")
	require.True(t, decision.Allow)
	assert.Equal(t, "strict", decision.Headers[domain.HeaderResidencyMode])
}

func TestCheck_Deny_NoResidencyHeader(t *testing.T) {
	t.Parallel()
	// On a Deny path, buildHeaders is never called — no x-residency-mode must
	// appear in the decision's header map.
	cache := fixtures.NewFakeCache()
	cache.SeedMembershipContext(tenant, user, domain.NewMembershipContext(), domain.CacheFresh)
	cache.SeedTenantContext(tenant, domain.TenantContext{ReadOnly: true, FeatureFlags: []string{}, ResidencyMode: "strict"}, domain.CacheFresh)
	checker := newTestChecker(cache, &fixtures.FakeOrgMembershipClient{}, nil)

	decision := checker.Check(context.Background(), usecase.CheckInput{
		Claims:  baseClaims(),
		Request: policy.RequestFacts{Method: "POST"},
	})

	assert.False(t, decision.Allow)
	assert.Equal(t, domain.DenyTenantReadOnly, decision.Reason)
	assert.Empty(t, decision.Headers, "deny decisions must carry no injected headers")
}

// ─── CD-28: dedicated_workflow_queue in x-feature-flags (LLD §16 AE-41) ─────

// No new infrastructure is needed: flags arrive from Core's feature_flags[]
// slice and flow through the existing x-feature-flags header unchanged.
// This test pins that a tenant with the flag gets it in the header.
func TestCheck_Allow_DedicatedWorkflowQueue_InFeatureFlags(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.SeedMembershipContext(tenant, user, domain.NewMembershipContext(), domain.CacheFresh)
	cache.SeedTenantContext(tenant, domain.TenantContext{
		Plan:          "enterprise",
		FeatureFlags:  []string{"sso_enabled", "dedicated_workflow_queue"},
		ResidencyMode: "standard",
	}, domain.CacheFresh)
	checker := newTestChecker(cache, &fixtures.FakeOrgMembershipClient{}, nil)

	decision := checker.Check(context.Background(), usecase.CheckInput{
		Claims:  baseClaims(),
		Request: policy.RequestFacts{Method: "GET"},
	})

	require.True(t, decision.Allow)
	flags := decision.Headers[domain.HeaderFeatureFlags]
	assert.Contains(t, flags, "dedicated_workflow_queue",
		"an enterprise tenant with dedicated_workflow_queue grant must see it in x-feature-flags")
	assert.Contains(t, flags, "sso_enabled", "other flags must also be present")
}

// ─── AE-TND-F1: x-auth-time header (LLD §16 AE-49) ──────────────────────────

func TestCheck_Allow_AuthTime_NonZero_HeaderInjected(t *testing.T) {
	t.Parallel()
	// When the JWT contains a non-zero auth_time claim, x-auth-time must be
	// injected as an RFC 3339 UTC string so Tender Service can populate
	// mfa_verified_at in approval evidence and TenderDeliverableApproved events.
	cache := fixtures.NewFakeCache()
	cache.SeedMembershipContext(tenant, user, domain.NewMembershipContext(), domain.CacheFresh)
	cache.SeedTenantContext(tenant, domain.TenantContext{
		Plan:          "pro",
		FeatureFlags:  []string{},
		ResidencyMode: "standard",
	}, domain.CacheFresh)
	checker := newTestChecker(cache, &fixtures.FakeOrgMembershipClient{}, nil)

	authTime := time.Date(2026, 10, 29, 14, 32, 0, 0, time.UTC)
	decision := checker.Check(context.Background(), usecase.CheckInput{
		Claims:  usecase.Claims{Subject: user, Issuer: dedicatedIssuer, AuthTime: authTime.Unix()},
		Request: policy.RequestFacts{Method: "GET"},
	})

	require.True(t, decision.Allow)
	assert.Equal(t, "2026-10-29T14:32:00Z", decision.Headers[domain.HeaderAuthTime],
		"x-auth-time must be RFC 3339 UTC when JWT auth_time is non-zero")
}

func TestCheck_Allow_AuthTime_Zero_HeaderAbsent(t *testing.T) {
	t.Parallel()
	// When auth_time is zero (claim absent or epoch), x-auth-time must be omitted
	// entirely — not set to the empty string or "1970-01-01T00:00:00Z".
	cache := fixtures.NewFakeCache()
	cache.SeedMembershipContext(tenant, user, domain.NewMembershipContext(), domain.CacheFresh)
	cache.SeedTenantContext(tenant, domain.TenantContext{
		Plan:          "pro",
		FeatureFlags:  []string{},
		ResidencyMode: "standard",
	}, domain.CacheFresh)
	checker := newTestChecker(cache, &fixtures.FakeOrgMembershipClient{}, nil)

	decision := checker.Check(context.Background(), usecase.CheckInput{
		Claims:  usecase.Claims{Subject: user, Issuer: dedicatedIssuer, AuthTime: 0},
		Request: policy.RequestFacts{Method: "GET"},
	})

	require.True(t, decision.Allow)
	_, hasAuthTime := decision.Headers[domain.HeaderAuthTime]
	assert.False(t, hasAuthTime, "x-auth-time must be absent from Allow headers when auth_time is zero")
}

// ─── CD-31: deny-code stability (LLD §16 AE-42) ──────────────────────────────

// Pin the exact wire strings for every DenyReason. A future RFC 9457 migration
// (CD-31) must not change these values — they are part of this service's
// versioned runtime contract (VERSIONING.md).
func TestDenyCodes_Pinned(t *testing.T) {
	t.Parallel()
	cases := []struct {
		reason domain.DenyReason
		want   string
		status int
	}{
		{domain.DenyUnresolvableSubject, "DENY_UNRESOLVABLE_SUBJECT", 403},
		{domain.DenyMemberSuspended, "DENY_MEMBER_SUSPENDED", 403},
		{domain.DenyTenantReadOnly, "DENY_TENANT_READ_ONLY", 403},
		{domain.DenyMFAStale, "DENY_MFA_STALE", 403},
		{domain.DenyTenderACLInsufficient, "DENY_TENDER_ACL_INSUFFICIENT", 403},
		{domain.DenyRoleInsufficient, "DENY_ROLE_INSUFFICIENT", 403},
		{domain.DenyServiceUnavailable, "DENY_SERVICE_UNAVAILABLE", 503},
		{domain.DenyMalformedIdentity, "DENY_MALFORMED_IDENTITY", 401},
	}
	for _, tc := range cases {
		t.Run(string(tc.reason), func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, string(tc.reason),
				"DenyReason wire value is part of the versioned contract and must not change")
			assert.Equal(t, tc.status, tc.reason.HTTPStatus(),
				"HTTP status mapping for %s must not change", tc.reason)
		})
	}
}

// AE-48: a miss with no stale entry gets the longer cold deadline, so a
// slow (cold) sibling answers instead of a certain DENY_SERVICE_UNAVAILABLE.
func TestCheck_I8Deadline_ColdMissWaitsForSlowSibling(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache() // a true miss: nothing stale to serve
	org := &fixtures.FakeOrgMembershipClient{GetMembershipsFunc: slowSibling(60 * time.Millisecond)}
	checker := newDeadlineChecker(cache, org)

	decision := checker.Check(context.Background(), usecase.CheckInput{Claims: baseClaims(), Request: policy.RequestFacts{Method: "GET"}})

	assert.True(t, decision.Allow, "a 60ms I-8 must answer under the 500ms cold deadline, not time out at 20ms")
}

// AE-48: with a stale entry to fall back on, I-8 keeps the short deadline
// and §7 row 2 serves the stale entry rather than waiting.
func TestCheck_I8Deadline_StaleAvailableKeepsShortDeadline(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.SeedMembershipContext(tenant, user, domain.MembershipContext{Roles: []string{"stale-role"}}, domain.CacheStale)
	cache.SeedTenantContext(tenant, domain.TenantContext{Plan: "stale-plan", FeatureFlags: []string{}}, domain.CacheStale)
	org := &fixtures.FakeOrgMembershipClient{GetMembershipsFunc: slowSibling(time.Second)}
	checker := newDeadlineChecker(cache, org)

	start := time.Now()
	decision := checker.Check(context.Background(), usecase.CheckInput{Claims: baseClaims(), Request: policy.RequestFacts{Method: "GET"}})

	require.True(t, decision.Allow)
	assert.Equal(t, "stale-role", decision.Headers[domain.HeaderTenantRoles])
	assert.Less(t, time.Since(start), 400*time.Millisecond, "the warm deadline (20ms), not the cold one (500ms), must bound the call")
}

// AE-48: I-14 keeps the short deadline; its failure is a scoped deny either way.
func TestCheck_I14Deadline_IsTheShortOne(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.SeedMembershipContext(tenant, user, domain.NewMembershipContext(), domain.CacheFresh)
	cache.SeedTenantContext(tenant, domain.NewTenantContext(), domain.CacheFresh)
	var remaining time.Duration
	org := &fixtures.FakeOrgMembershipClient{
		GetMFAFreshnessFunc: func(ctx context.Context, tenant string) (time.Duration, error) {
			deadline, ok := ctx.Deadline()
			require.True(t, ok, "I-14 must carry a deadline")
			remaining = time.Until(deadline)
			return 5 * time.Minute, nil
		},
	}
	checker := newDeadlineChecker(cache, org)

	checker.Check(context.Background(), usecase.CheckInput{
		Claims:  usecase.Claims{Subject: user, Issuer: dedicatedIssuer, AuthTime: time.Now().Unix()},
		Request: policy.RequestFacts{Method: "POST", RequiredDepartmentLevel: policy.LevelApprover},
	})

	assert.Positive(t, remaining)
	assert.LessOrEqual(t, remaining, 20*time.Millisecond)
}

func newDeadlineChecker(cache usecase.Cache, org usecase.OrgMembershipClient) *usecase.Checker {
	realmMap := usecase.NewRealmMap(map[string]string{dedicatedIssuer: tenant}, 5*time.Second)
	return usecase.NewChecker(cache, org, realmMap, usecase.NewRestrictedTenderSet(5*time.Second), fixtures.NoopLogger{}, usecase.NoopRecorder{}, usecase.CheckerConfig{
		SharedRealmIssuer: sharedRealmIssuer,
		I8Timeout:         20 * time.Millisecond,
		I8ColdTimeout:     500 * time.Millisecond,
	})
}

// slowSibling answers I-8 after delay, or fails as the HTTP client would
// once the call's deadline passes.
func slowSibling(delay time.Duration) func(context.Context, string, string) (domain.MembershipContext, domain.TenantContext, error) {
	return func(ctx context.Context, _, _ string) (domain.MembershipContext, domain.TenantContext, error) {
		select {
		case <-time.After(delay):
			return domain.NewMembershipContext(), domain.NewTenantContext(), nil
		case <-ctx.Done():
			return domain.MembershipContext{}, domain.TenantContext{}, domain.ErrUnavailable
		}
	}
}
