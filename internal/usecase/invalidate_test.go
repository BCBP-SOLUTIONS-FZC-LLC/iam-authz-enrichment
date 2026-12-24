package usecase_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/iam-authz-enrichment/internal/usecase"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/iam-authz-enrichment/test/fixtures"
)

// One test per §5 event type, asserting the *correct* key (or tenant-scoped
// slice) is evicted and nothing else.

func TestInvalidator_MembershipEvent_EvictsCtxAndNegative(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	inv := usecase.NewInvalidator(cache, usecase.NewRealmMap(nil, 5*time.Second), usecase.NewRestrictedTenderSet(5*time.Second), fixtures.NoopLogger{})

	err := inv.HandleMembershipEvent(context.Background(), "tenant-1", usecase.MembershipEventPayload{UserID: "alice"})

	require.NoError(t, err)
	assert.Equal(t, []string{
		"EvictMembershipContext:tenant-1:alice",
		"EvictNegative:tenant-1:alice",
	}, cache.SortedCalls())
}

func TestInvalidator_MembershipEvent_EvictCtxError_Propagates(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.EvictCtxErr = errors.New("valkey down")
	inv := usecase.NewInvalidator(cache, usecase.NewRealmMap(nil, 5*time.Second), usecase.NewRestrictedTenderSet(5*time.Second), fixtures.NoopLogger{})

	err := inv.HandleMembershipEvent(context.Background(), "tenant-1", usecase.MembershipEventPayload{UserID: "alice"})

	require.Error(t, err)
}

func TestInvalidator_MembershipEvent_EvictNegError_Propagates(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.EvictNegErr = errors.New("valkey down")
	inv := usecase.NewInvalidator(cache, usecase.NewRealmMap(nil, 5*time.Second), usecase.NewRestrictedTenderSet(5*time.Second), fixtures.NoopLogger{})

	err := inv.HandleMembershipEvent(context.Background(), "tenant-1", usecase.MembershipEventPayload{UserID: "alice"})

	require.Error(t, err)
}

func TestInvalidator_MembershipRevoked_EvictCtxError_ShortCircuitsBeforeTenderACL(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.EvictCtxErr = errors.New("valkey down")
	inv := usecase.NewInvalidator(cache, usecase.NewRealmMap(nil, 5*time.Second), usecase.NewRestrictedTenderSet(5*time.Second), fixtures.NoopLogger{})

	err := inv.HandleMembershipRevoked(context.Background(), "tenant-1", usecase.MembershipEventPayload{UserID: "alice"})

	require.Error(t, err)
	assert.NotContains(t, cache.SortedCalls(), "EvictTenderACLForUser:tenant-1:alice")
}

func TestInvalidator_MembershipRevoked_EvictNegError_Propagates(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.EvictNegErr = errors.New("valkey down")
	inv := usecase.NewInvalidator(cache, usecase.NewRealmMap(nil, 5*time.Second), usecase.NewRestrictedTenderSet(5*time.Second), fixtures.NoopLogger{})

	err := inv.HandleMembershipRevoked(context.Background(), "tenant-1", usecase.MembershipEventPayload{UserID: "alice"})

	require.Error(t, err)
}

func TestInvalidator_MembershipRevoked_TenderACLEvictionFails_BestEffortDoesNotPropagate(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.EvictTACLScanErr = errors.New("valkey down")
	inv := usecase.NewInvalidator(cache, usecase.NewRealmMap(nil, 5*time.Second), usecase.NewRestrictedTenderSet(5*time.Second), fixtures.NoopLogger{})

	err := inv.HandleMembershipRevoked(context.Background(), "tenant-1", usecase.MembershipEventPayload{UserID: "alice"})

	require.NoError(t, err, "§16 AE-20: the tender-ACL eviction is best-effort — its failure must not fail the whole event")
}

func TestInvalidator_MembershipRevoked_EvictsCtxNegativeAndTenderACL(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	inv := usecase.NewInvalidator(cache, usecase.NewRealmMap(nil, 5*time.Second), usecase.NewRestrictedTenderSet(5*time.Second), fixtures.NoopLogger{})

	err := inv.HandleMembershipRevoked(context.Background(), "tenant-1", usecase.MembershipEventPayload{UserID: "alice"})

	require.NoError(t, err)
	assert.Equal(t, []string{
		"EvictMembershipContext:tenant-1:alice",
		"EvictNegative:tenant-1:alice",
		"EvictTenderACLForUser:tenant-1:alice",
	}, cache.SortedCalls())
}

func TestInvalidator_UserUpdated_OtherChange_IsNoOp(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	inv := usecase.NewInvalidator(cache, usecase.NewRealmMap(nil, 5*time.Second), usecase.NewRestrictedTenderSet(5*time.Second), fixtures.NoopLogger{})

	err := inv.HandleUserUpdated(context.Background(), "tenant-1", usecase.UserEventPayload{
		UserID: "alice", ChangedFields: []string{"display_name", "job_title", "timezone"},
	})
	require.NoError(t, err)
	assert.Empty(t, cache.SortedCalls(), "a change to a non-eviction field must be a no-op (§5)")
}

func TestInvalidator_UserUpdated_EmailChange_Evicts(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	inv := usecase.NewInvalidator(cache, usecase.NewRealmMap(nil, 5*time.Second), usecase.NewRestrictedTenderSet(5*time.Second), fixtures.NoopLogger{})

	err := inv.HandleUserUpdated(context.Background(), "tenant-1", usecase.UserEventPayload{
		UserID: "alice", ChangedFields: []string{"display_name", "email"},
	})
	require.NoError(t, err)
	assert.Equal(t, []string{
		"EvictMembershipContext:tenant-1:alice",
		"EvictNegative:tenant-1:alice",
	}, cache.SortedCalls())
}

// TestInvalidator_UserUpdated_StatusChange_Evicts is the regression test for
// UP-AE-GAP-001: when a user is disabled, iam-user-profile fires UserUpdated
// with changed_fields=["status"] (alongside UserStatusChanged, which
// user-authz-q does not subscribe to). Without evicting on "status", the
// ae:ctx entry would serve stale Allow decisions for up to AE_CTX_TTL.
func TestInvalidator_UserUpdated_StatusChange_Evicts(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	inv := usecase.NewInvalidator(cache, usecase.NewRealmMap(nil, 5*time.Second), usecase.NewRestrictedTenderSet(5*time.Second), fixtures.NoopLogger{})

	err := inv.HandleUserUpdated(context.Background(), "tenant-1", usecase.UserEventPayload{
		UserID: "alice", ChangedFields: []string{"status"},
	})
	require.NoError(t, err)
	assert.Equal(t, []string{
		"EvictMembershipContext:tenant-1:alice",
		"EvictNegative:tenant-1:alice",
	}, cache.SortedCalls(), "a status change (user disabled/re-enabled) must evict ae:ctx")
}

func TestInvalidator_UserUpdated_StatusAndEmailChange_Evicts(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	inv := usecase.NewInvalidator(cache, usecase.NewRealmMap(nil, 5*time.Second), usecase.NewRestrictedTenderSet(5*time.Second), fixtures.NoopLogger{})

	err := inv.HandleUserUpdated(context.Background(), "tenant-1", usecase.UserEventPayload{
		UserID: "alice", ChangedFields: []string{"status", "email"},
	})
	require.NoError(t, err)
	assert.Equal(t, []string{
		"EvictMembershipContext:tenant-1:alice",
		"EvictNegative:tenant-1:alice",
	}, cache.SortedCalls(), "eviction fires once regardless of how many trigger fields are present")
}

func TestInvalidator_UserAvailabilityChanged_Evicts(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	inv := usecase.NewInvalidator(cache, usecase.NewRealmMap(nil, 5*time.Second), usecase.NewRestrictedTenderSet(5*time.Second), fixtures.NoopLogger{})

	err := inv.HandleUserAvailabilityChanged(context.Background(), "tenant-1", usecase.UserEventPayload{UserID: "alice"})

	require.NoError(t, err)
	assert.Equal(t, []string{
		"EvictMembershipContext:tenant-1:alice",
		"EvictNegative:tenant-1:alice",
	}, cache.SortedCalls())
}

func TestInvalidator_UserAvailabilityChanged_EvictCtxError_Propagates(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.EvictCtxErr = errors.New("valkey down")
	inv := usecase.NewInvalidator(cache, usecase.NewRealmMap(nil, 5*time.Second), usecase.NewRestrictedTenderSet(5*time.Second), fixtures.NoopLogger{})

	err := inv.HandleUserAvailabilityChanged(context.Background(), "tenant-1", usecase.UserEventPayload{UserID: "alice"})

	require.Error(t, err)
}

func TestInvalidator_UserAvailabilityChanged_EvictNegError_Propagates(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.EvictNegErr = errors.New("valkey down")
	inv := usecase.NewInvalidator(cache, usecase.NewRealmMap(nil, 5*time.Second), usecase.NewRestrictedTenderSet(5*time.Second), fixtures.NoopLogger{})

	err := inv.HandleUserAvailabilityChanged(context.Background(), "tenant-1", usecase.UserEventPayload{UserID: "alice"})

	require.Error(t, err)
}

func TestInvalidator_UserDeleted_EvictCtxError_ShortCircuitsBeforeTenderACL(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.EvictCtxErr = errors.New("valkey down")
	inv := usecase.NewInvalidator(cache, usecase.NewRealmMap(nil, 5*time.Second), usecase.NewRestrictedTenderSet(5*time.Second), fixtures.NoopLogger{})

	err := inv.HandleUserDeleted(context.Background(), "tenant-1", usecase.UserEventPayload{UserID: "alice"})

	require.Error(t, err)
	assert.NotContains(t, cache.SortedCalls(), "EvictTenderACLForUser:tenant-1:alice")
}

func TestInvalidator_UserDeleted_TenderACLEvictionFails_BestEffortDoesNotPropagate(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.EvictTACLScanErr = errors.New("valkey down")
	inv := usecase.NewInvalidator(cache, usecase.NewRealmMap(nil, 5*time.Second), usecase.NewRestrictedTenderSet(5*time.Second), fixtures.NoopLogger{})

	err := inv.HandleUserDeleted(context.Background(), "tenant-1", usecase.UserEventPayload{UserID: "alice"})

	require.NoError(t, err, "§5: the tender-ACL eviction is best-effort — its failure must not fail the whole event")
}

func TestInvalidator_UserDeleted_EvictsCtxNegativeAndTenderACL(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	inv := usecase.NewInvalidator(cache, usecase.NewRealmMap(nil, 5*time.Second), usecase.NewRestrictedTenderSet(5*time.Second), fixtures.NoopLogger{})

	err := inv.HandleUserDeleted(context.Background(), "tenant-1", usecase.UserEventPayload{UserID: "alice"})

	require.NoError(t, err)
	assert.Equal(t, []string{
		"EvictMembershipContext:tenant-1:alice",
		"EvictNegative:tenant-1:alice",
		"EvictTenderACLForUser:tenant-1:alice",
	}, cache.SortedCalls())
}

func TestInvalidator_BillingEvent_EvictsTenantSliceOnly(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	inv := usecase.NewInvalidator(cache, usecase.NewRealmMap(nil, 5*time.Second), usecase.NewRestrictedTenderSet(5*time.Second), fixtures.NoopLogger{})

	err := inv.HandleBillingEvent(context.Background(), "tenant-1")

	require.NoError(t, err)
	assert.Equal(t, []string{"EvictTenantContext:tenant-1"}, cache.SortedCalls(),
		"a tenant-wide billing event must be a single-key eviction, never touching per-user ae:ctx")
}

func TestInvalidator_TenantConverted_EvictsTenantSliceAndRefreshesRealmMap(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	realmMap := usecase.NewRealmMap(nil, 5*time.Second)
	inv := usecase.NewInvalidator(cache, realmMap, usecase.NewRestrictedTenderSet(5*time.Second), fixtures.NoopLogger{})

	err := inv.HandleTenantConverted(context.Background(), "tenant-1", usecase.TenantRealmEventPayload{Issuer: "realm-1"})

	require.NoError(t, err)
	assert.Equal(t, []string{"EvictTenantContext:tenant-1"}, cache.SortedCalls())
	tenant, ok := realmMap.Lookup(context.Background(), "realm-1")
	assert.True(t, ok)
	assert.Equal(t, "tenant-1", tenant)
}

func TestInvalidator_TenantRealmReady_RefreshesRealmMapOnly_NoEviction(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	realmMap := usecase.NewRealmMap(nil, 5*time.Second)
	inv := usecase.NewInvalidator(cache, realmMap, usecase.NewRestrictedTenderSet(5*time.Second), fixtures.NoopLogger{})

	require.NoError(t, inv.HandleTenantRealmReady(context.Background(), "tenant-direct-paid", usecase.TenantRealmEventPayload{Issuer: "realm-direct-paid"}))

	assert.Empty(t, cache.SortedCalls(), "§5: TenantRealmReady must NOT evict ae:ctx")
	tenant, ok := realmMap.Lookup(context.Background(), "realm-direct-paid")
	assert.True(t, ok, "the direct-paid-signup case: only TenantRealmReady fires, and it must still update the realm map")
	assert.Equal(t, "tenant-direct-paid", tenant)
}

func TestInvalidator_TenderRestricted_FlipsInMemoryFact_NoEviction(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cache := fixtures.NewFakeCache()
	restricted := usecase.NewRestrictedTenderSet(5 * time.Second)
	inv := usecase.NewInvalidator(cache, usecase.NewRealmMap(nil, 5*time.Second), restricted, fixtures.NoopLogger{})

	assert.False(t, restricted.IsRestricted(ctx, "tenant-1", "tender-9"))
	require.NoError(t, inv.HandleTenderRestricted(ctx, "tenant-1", usecase.TenderRestrictedPayload{TenderID: "tender-9"}))

	assert.Empty(t, cache.SortedCalls(), "§5: TenderRestricted is not a cache eviction")
	assert.True(t, restricted.IsRestricted(ctx, "tenant-1", "tender-9"))
	assert.False(t, restricted.IsRestricted(ctx, "tenant-2", "tender-9"), "restriction is tenant-scoped")
}

// TestInvalidator_TenderRestricted_EmptyTenderID_ReturnsError guards against
// writing ae:restricted:{tenant}: (empty-key corruption) when the producer
// renames or omits tender_id. Must return an error so the platform retries
// and DLQs the message rather than silently corrupting state (AE-TAC-GAP-001).
func TestInvalidator_TenderRestricted_EmptyTenantID_ReturnsError(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	restricted := usecase.NewRestrictedTenderSet(5 * time.Second)
	inv := usecase.NewInvalidator(cache, usecase.NewRealmMap(nil, 5*time.Second), restricted, fixtures.NoopLogger{})

	err := inv.HandleTenderRestricted(context.Background(), "", usecase.TenderRestrictedPayload{TenderID: "tender-9"})

	require.Error(t, err, "empty tenant must be rejected to prevent writing ae:restricted::tender-9 (never matched by real-tenant IsRestricted)")
	assert.Empty(t, cache.SortedCalls(), "no cache writes must occur on validation failure")
}

func TestInvalidator_TenderRestricted_EmptyTenderID_ReturnsError(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cache := fixtures.NewFakeCache()
	restricted := usecase.NewRestrictedTenderSet(5 * time.Second)
	inv := usecase.NewInvalidator(cache, usecase.NewRealmMap(nil, 5*time.Second), restricted, fixtures.NoopLogger{})

	err := inv.HandleTenderRestricted(ctx, "tenant-1", usecase.TenderRestrictedPayload{TenderID: ""})

	require.Error(t, err, "empty TenderID must be rejected to prevent ae:restricted:tenant-1: corruption")
	assert.Empty(t, cache.SortedCalls(), "no cache writes must occur on validation failure")
}

func TestInvalidator_BillingEvent_EvictError_Propagates(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.EvictTenantErr = errors.New("valkey down")
	inv := usecase.NewInvalidator(cache, usecase.NewRealmMap(nil, 5*time.Second), usecase.NewRestrictedTenderSet(5*time.Second), fixtures.NoopLogger{})

	err := inv.HandleBillingEvent(context.Background(), "tenant-1")

	require.Error(t, err)
}

func TestInvalidator_TenantConverted_StoreError(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.SetRealmErr = assert.AnError
	realmMap := usecase.NewRealmMap(nil, 5*time.Second)
	realmMap.BindStore(cache)
	inv := usecase.NewInvalidator(cache, realmMap, usecase.NewRestrictedTenderSet(5*time.Second), fixtures.NoopLogger{})

	err := inv.HandleTenantConverted(context.Background(), "tenant-1", usecase.TenantRealmEventPayload{Issuer: "realm-1"})
	require.Error(t, err)
}

func TestInvalidator_TenantRealmReady_StoreError(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.SetRealmErr = assert.AnError
	realmMap := usecase.NewRealmMap(nil, 5*time.Second)
	realmMap.BindStore(cache)
	inv := usecase.NewInvalidator(cache, realmMap, usecase.NewRestrictedTenderSet(5*time.Second), fixtures.NoopLogger{})

	err := inv.HandleTenantRealmReady(context.Background(), "tenant-1", usecase.TenantRealmEventPayload{Issuer: "realm-1"})
	require.Error(t, err)
}

// CD-37 / §16 AE-40: TenantSettingChanged evicts ae:tenant so residency_mode
// and other tenant settings propagate without waiting for the TTL.
func TestInvalidator_TenantSettingChanged_EvictsTenantSliceOnly(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	inv := usecase.NewInvalidator(cache, usecase.NewRealmMap(nil, 5*time.Second), usecase.NewRestrictedTenderSet(5*time.Second), fixtures.NoopLogger{})

	err := inv.HandleTenantSettingChanged(context.Background(), "tenant-1")

	require.NoError(t, err)
	assert.Equal(t, []string{"EvictTenantContext:tenant-1"}, cache.SortedCalls(),
		"a TenantSettingChanged event must evict only the tenant-scoped cache slice, never per-user ae:ctx")
}

// §5 / AE-RP-GAP-002..006: lifecycle events from Realm Provisioner (TenantSuspended,
// TenantReactivated operator-sourced, TrialExpired, TrialReactivated) must all
// evict ae:tenant and nothing else. TenantOffboarded is handled separately by
// HandleTenantOffboarded (LLD §16 AE-17).
func TestInvalidator_TenantLifecycleEvent_EvictsTenantSliceOnly(t *testing.T) {
	t.Parallel()
	for _, eventType := range []string{
		"TenantSuspended", "TenantReactivated", "TrialExpired", "TrialReactivated",
	} {
		t.Run(eventType, func(t *testing.T) {
			t.Parallel()
			cache := fixtures.NewFakeCache()
			inv := usecase.NewInvalidator(cache, usecase.NewRealmMap(nil, 5*time.Second), usecase.NewRestrictedTenderSet(5*time.Second), fixtures.NoopLogger{})

			err := inv.HandleTenantLifecycleEvent(context.Background(), "tenant-1")

			require.NoError(t, err)
			assert.Equal(t, []string{"EvictTenantContext:tenant-1"}, cache.SortedCalls(),
				"%s must be a single ae:tenant eviction — never touching ae:realm or ae:restricted", eventType)
		})
	}
}

func TestInvalidator_TenantLifecycleEvent_EvictError_Propagates(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.EvictTenantErr = errors.New("valkey down")
	inv := usecase.NewInvalidator(cache, usecase.NewRealmMap(nil, 5*time.Second), usecase.NewRestrictedTenderSet(5*time.Second), fixtures.NoopLogger{})

	err := inv.HandleTenantLifecycleEvent(context.Background(), "tenant-1")

	require.Error(t, err)
}

// AE-17: TenantOffboarded must evict ae:tenant, ae:restricted:*, ae:realm, and
// the in-process L1 caches — ae:realm and ae:restricted have no TTL and would
// otherwise persist indefinitely after offboarding.
func TestInvalidator_TenantOffboarded_EvictsAll(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	_ = cache.SetRealm(context.Background(), "https://kc.example.com/realms/tenant-1", "tenant-1")
	_ = cache.SetRestricted(context.Background(), "tenant-1", "tender-a")
	_ = cache.SetRestricted(context.Background(), "tenant-1", "tender-b")
	_ = cache.SetRestricted(context.Background(), "tenant-2", "tender-c") // different tenant — must survive

	realmMap := usecase.NewRealmMap(nil, 5*time.Second)
	realmMap.BindStore(cache)
	_ = realmMap.Set(context.Background(), "https://kc.example.com/realms/tenant-1", "tenant-1")

	restricted := usecase.NewRestrictedTenderSet(5 * time.Second)
	restricted.BindStore(cache)
	_ = restricted.MarkRestricted(context.Background(), "tenant-1", "tender-a")
	cache.Calls = nil // reset after seeding

	inv := usecase.NewInvalidator(cache, realmMap, restricted, fixtures.NoopLogger{})

	err := inv.HandleTenantOffboarded(context.Background(), "tenant-1")

	require.NoError(t, err)
	// ae:tenant evicted
	assert.Contains(t, cache.SortedCalls(), "EvictTenantContext:tenant-1")
	// ae:restricted and ae:realm cleared
	assert.Contains(t, cache.SortedCalls(), "EvictRestrictedByTenant:tenant-1")
	assert.Contains(t, cache.SortedCalls(), "EvictRealmsByTenant:tenant-1")
	// ae:restricted entries for tenant-1 gone; tenant-2 untouched
	ok, _ := cache.GetRestricted(context.Background(), "tenant-1", "tender-a")
	assert.False(t, ok, "tenant-1 restricted tender must be cleared")
	ok, _ = cache.GetRestricted(context.Background(), "tenant-2", "tender-c")
	assert.True(t, ok, "tenant-2 restricted tender must be untouched")
	// ae:realm entry gone
	_, ok, _ = cache.GetRealm(context.Background(), "https://kc.example.com/realms/tenant-1")
	assert.False(t, ok, "tenant-1 realm must be cleared")
	// L1 RealmMap cleared
	_, found := realmMap.Lookup(context.Background(), "https://kc.example.com/realms/tenant-1")
	assert.False(t, found, "L1 RealmMap entry for tenant-1 must be cleared")
	// L1 RestrictedTenderSet cleared
	assert.False(t, restricted.IsRestricted(context.Background(), "tenant-1", "tender-a"),
		"L1 RestrictedTenderSet entry for tenant-1 must be cleared")
}

func TestInvalidator_TenantOffboarded_TenantEvictError_Propagates(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.EvictTenantErr = errors.New("valkey down")
	inv := usecase.NewInvalidator(cache, usecase.NewRealmMap(nil, 5*time.Second), usecase.NewRestrictedTenderSet(5*time.Second), fixtures.NoopLogger{})

	err := inv.HandleTenantOffboarded(context.Background(), "tenant-1")

	require.Error(t, err)
}

func TestInvalidator_TenantOffboarded_BestEffortErrors_DoNotPropagate(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.EvictRestrictedByTenantErr = errors.New("scan failed")
	cache.EvictRealmsByTenantErr = errors.New("scan failed")
	inv := usecase.NewInvalidator(cache, usecase.NewRealmMap(nil, 5*time.Second), usecase.NewRestrictedTenderSet(5*time.Second), fixtures.NoopLogger{})

	err := inv.HandleTenantOffboarded(context.Background(), "tenant-1")

	require.NoError(t, err, "best-effort restricted/realm eviction errors must not propagate")
}

func TestInvalidator_TenderRestricted_StoreError(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.SetRestrictedErr = assert.AnError
	restricted := usecase.NewRestrictedTenderSet(5 * time.Second)
	restricted.BindStore(cache)
	inv := usecase.NewInvalidator(cache, usecase.NewRealmMap(nil, 5*time.Second), restricted, fixtures.NoopLogger{})

	err := inv.HandleTenderRestricted(context.Background(), "tenant-1", usecase.TenderRestrictedPayload{TenderID: "tender-9"})
	require.Error(t, err)
}

// TestInvalidator_TenderAccessGranted_* covers §16 AE-TND-G1: the handler must
// evict the exact ae:tender_acl entry for the (tenant, tender, user) triple so
// that a newly-granted user is not denied for up to 15 s.

func TestInvalidator_TenderAccessGranted_LogsSuccessForOperabilityVerification(t *testing.T) {
	t.Parallel()
	// Verifies that HandleTenderAccessGranted emits a "tender_acl_evicted" Info
	// log on success. Ops use this log line to confirm C1/TND-Q2 is live and
	// events are flowing (runbook.md §"Dependencies to track").
	cache := fixtures.NewFakeCache()
	log := &fixtures.InfoCapturingLogger{}
	inv := usecase.NewInvalidator(cache, usecase.NewRealmMap(nil, 5*time.Second), usecase.NewRestrictedTenderSet(5*time.Second), log)

	err := inv.HandleTenderAccessGranted(context.Background(), "tenant-1", usecase.TenderAccessGrantedPayload{
		UserID:   "alice",
		TenderID: "tender-9",
	})

	require.NoError(t, err)
	logs := log.InfoLogs()
	require.Len(t, logs, 1, "exactly one Info log on success (ops use 'tender_acl_evicted' to confirm C1/TND-Q2 is live)")
	assert.Equal(t, "tenant-1", logs[0]["tenant"])
	assert.Equal(t, "tender-9", logs[0]["tender_id"])
	assert.Equal(t, "alice", logs[0]["user_id"])
}

func TestInvalidator_TenderAccessGranted_EvictsExactKey(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	inv := usecase.NewInvalidator(cache, usecase.NewRealmMap(nil, 5*time.Second), usecase.NewRestrictedTenderSet(5*time.Second), fixtures.NoopLogger{})

	err := inv.HandleTenderAccessGranted(context.Background(), "tenant-1", usecase.TenderAccessGrantedPayload{
		UserID:   "alice",
		TenderID: "tender-9",
	})

	require.NoError(t, err)
	assert.Equal(t, []string{"EvictTenderACL:tenant-1:tender-9:alice"}, cache.SortedCalls(),
		"§16 AE-TND-G1: must evict exactly the one ae:tender_acl entry for the granted (tenant,tender,user) triple")
}

func TestInvalidator_TenderAccessGranted_EmptyUserID_ReturnsError(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	inv := usecase.NewInvalidator(cache, usecase.NewRealmMap(nil, 5*time.Second), usecase.NewRestrictedTenderSet(5*time.Second), fixtures.NoopLogger{})

	err := inv.HandleTenderAccessGranted(context.Background(), "tenant-1", usecase.TenderAccessGrantedPayload{
		UserID:   "",
		TenderID: "tender-9",
	})

	require.Error(t, err, "empty UserID must be rejected to prevent evicting ae:tender_acl:tenant-1:tender-9: (no-op DEL on wrong key)")
	assert.Empty(t, cache.SortedCalls(), "no cache writes must occur on validation failure")
}

func TestInvalidator_TenderAccessGranted_EmptyTenderID_ReturnsError(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	inv := usecase.NewInvalidator(cache, usecase.NewRealmMap(nil, 5*time.Second), usecase.NewRestrictedTenderSet(5*time.Second), fixtures.NoopLogger{})

	err := inv.HandleTenderAccessGranted(context.Background(), "tenant-1", usecase.TenderAccessGrantedPayload{
		UserID:   "alice",
		TenderID: "",
	})

	require.Error(t, err, "empty TenderID must be rejected to prevent evicting ae:tender_acl:tenant-1::alice (wrong key)")
	assert.Empty(t, cache.SortedCalls(), "no cache writes must occur on validation failure")
}

func TestInvalidator_TenderAccessGranted_EmptyTenantID_ReturnsError(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	inv := usecase.NewInvalidator(cache, usecase.NewRealmMap(nil, 5*time.Second), usecase.NewRestrictedTenderSet(5*time.Second), fixtures.NoopLogger{})

	err := inv.HandleTenderAccessGranted(context.Background(), "", usecase.TenderAccessGrantedPayload{
		UserID:   "alice",
		TenderID: "tender-9",
	})

	require.Error(t, err, "empty tenant must be rejected to prevent a silent no-op DEL that leaves the stale deny intact (AE-TND-G1)")
	assert.Empty(t, cache.SortedCalls(), "no cache writes must occur on validation failure")
}

func TestInvalidator_TenderAccessGranted_EvictError_Propagates(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.EvictTACLSingleErr = errors.New("valkey down")
	inv := usecase.NewInvalidator(cache, usecase.NewRealmMap(nil, 5*time.Second), usecase.NewRestrictedTenderSet(5*time.Second), fixtures.NoopLogger{})

	err := inv.HandleTenderAccessGranted(context.Background(), "tenant-1", usecase.TenderAccessGrantedPayload{
		UserID:   "alice",
		TenderID: "tender-9",
	})

	require.Error(t, err, "a Valkey error must propagate so the platform retries rather than leaving the user denied until TTL")
}

func TestNewInvalidator_WithRecorder_UsesIt(t *testing.T) {
	t.Parallel()
	// Exercises the len(recorder)>0 && recorder[0]!=nil branch in NewInvalidator.
	cache := fixtures.NewFakeCache()
	cache.EvictTACLScanErr = errors.New("scan failed")
	rec := usecase.NoopRecorder{}
	inv := usecase.NewInvalidator(
		cache,
		usecase.NewRealmMap(nil, 5*time.Second),
		usecase.NewRestrictedTenderSet(5*time.Second),
		fixtures.NoopLogger{},
		rec, // explicit non-nil recorder — exercises the assignment branch
	)

	// HandleUserDeleted triggers EvictTenderACLForUser; the error is best-effort
	// (log + ObserveEvictionError) and never returned, so Handle succeeds.
	err := inv.HandleUserDeleted(context.Background(), "tenant-1", usecase.UserEventPayload{UserID: "alice"})
	require.NoError(t, err)
}
