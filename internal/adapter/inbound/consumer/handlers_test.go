package consumer

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-events/v2/pkg/events"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/iam-authz-enrichment/internal/usecase"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/iam-authz-enrichment/test/fixtures"
)

func testDeps(cache *fixtures.FakeCache) Deps {
	inv := usecase.NewInvalidator(cache, usecase.NewRealmMap(nil, 5*time.Second), usecase.NewRestrictedTenderSet(5*time.Second), fixtures.NoopLogger{})
	return Deps{Cache: cache, Log: fixtures.NoopLogger{}, Invalidator: inv}
}

func envelope(t *testing.T, eventType, tenantID string, payload any) events.Envelope[json.RawMessage] {
	t.Helper()
	b, err := json.Marshal(payload)
	require.NoError(t, err)
	return events.Envelope[json.RawMessage]{ID: "evt-1", Type: eventType, TenantID: tenantID, Payload: json.RawMessage(b)}
}

func TestMembershipHandler_KnownType_Evicts(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	deps := testDeps(cache)
	handler := membershipHandler(deps)

	err := handler(context.Background(), envelope(t, "DepartmentMembershipGranted", "tenant-1", map[string]string{"user_id": "alice"}))

	require.NoError(t, err)
	assert.Contains(t, cache.SortedCalls(), "EvictMembershipContext:tenant-1:alice")
}

func TestMembershipHandler_MembershipRevoked_EvictsTenderACLToo(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	deps := testDeps(cache)
	handler := membershipHandler(deps)

	err := handler(context.Background(), envelope(t, "MembershipRevoked", "tenant-1", map[string]string{"user_id": "alice"}))

	require.NoError(t, err)
	assert.Equal(t, []string{
		"EvictMembershipContext:tenant-1:alice",
		"EvictNegative:tenant-1:alice",
		"EvictTenderACLForUser:tenant-1:alice",
	}, cache.SortedCalls())
}

func badPayloadEnvelope(eventType string) events.Envelope[json.RawMessage] {
	return events.Envelope[json.RawMessage]{ID: "evt-1", Type: eventType, TenantID: "tenant-1", Payload: json.RawMessage(`"not-an-object"`)}
}

func TestMembershipHandler_DecodeError(t *testing.T) {
	t.Parallel()
	handler := membershipHandler(testDeps(fixtures.NewFakeCache()))

	err := handler(context.Background(), badPayloadEnvelope("DepartmentMembershipGranted"))

	assert.Error(t, err)
}

func TestMembershipHandler_UnknownType_NoOp(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	handler := membershipHandler(testDeps(cache))

	err := handler(context.Background(), envelope(t, "SomeUnrelatedEvent", "tenant-1", map[string]string{"user_id": "alice"}))

	require.NoError(t, err)
	assert.Empty(t, cache.SortedCalls())
}

func TestUserHandler_UserUpdated_NonEvictionField_IsNoOp(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	handler := userHandler(testDeps(cache))

	err := handler(context.Background(), envelope(t, "UserUpdated", "tenant-1", map[string]any{
		"user_id": "alice", "changed_fields": []string{"display_name"},
	}))
	require.NoError(t, err)
	assert.Empty(t, cache.SortedCalls(), "non-eviction field change must be a no-op")
}

func TestUserHandler_UserUpdated_EmailChange_Evicts(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	handler := userHandler(testDeps(cache))

	err := handler(context.Background(), envelope(t, "UserUpdated", "tenant-1", map[string]any{
		"user_id": "alice", "changed_fields": []string{"email"},
	}))
	require.NoError(t, err)
	assert.Contains(t, cache.SortedCalls(), "EvictMembershipContext:tenant-1:alice")
}

// TestUserHandler_UserUpdated_StatusChange_Evicts guards against UP-AE-GAP-001:
// a user-disable fires UserUpdated with changed_fields=["status"]; without this
// eviction the ae:ctx entry serves stale Allow decisions for up to AE_CTX_TTL.
func TestUserHandler_UserUpdated_StatusChange_Evicts(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	handler := userHandler(testDeps(cache))

	err := handler(context.Background(), envelope(t, "UserUpdated", "tenant-1", map[string]any{
		"user_id": "alice", "changed_fields": []string{"status"},
	}))
	require.NoError(t, err)
	assert.Contains(t, cache.SortedCalls(), "EvictMembershipContext:tenant-1:alice",
		"a user-disable fires UserUpdated with status in changed_fields — must evict to close the stale-Allow window")
}

func TestUserHandler_DecodeError(t *testing.T) {
	t.Parallel()
	handler := userHandler(testDeps(fixtures.NewFakeCache()))

	err := handler(context.Background(), badPayloadEnvelope("UserUpdated"))

	assert.Error(t, err)
}

func TestUserHandler_UnknownType_NoOp(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	handler := userHandler(testDeps(cache))

	err := handler(context.Background(), envelope(t, "SomeUnrelatedEvent", "tenant-1", map[string]string{"user_id": "alice"}))

	require.NoError(t, err)
	assert.Empty(t, cache.SortedCalls())
}

func TestUserHandler_UserAvailabilityChanged_Evicts(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	handler := userHandler(testDeps(cache))

	err := handler(context.Background(), envelope(t, "UserAvailabilityChanged", "tenant-1", map[string]string{"user_id": "alice"}))

	require.NoError(t, err)
	assert.Contains(t, cache.SortedCalls(), "EvictMembershipContext:tenant-1:alice")
}

func TestUserHandler_UserDeleted_EvictsTenderACL(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	handler := userHandler(testDeps(cache))

	err := handler(context.Background(), envelope(t, "UserDeleted", "tenant-1", map[string]string{"user_id": "alice"}))

	require.NoError(t, err)
	assert.Contains(t, cache.SortedCalls(), "EvictTenderACLForUser:tenant-1:alice")
}

func TestBillingHandler_KnownTypes_EvictTenant(t *testing.T) {
	t.Parallel()
	for _, eventType := range []string{"TenantPlanChanged", "TenantSubscriptionCancelled", "TenantReactivated"} {
		cache := fixtures.NewFakeCache()
		handler := billingHandler(testDeps(cache))

		err := handler(context.Background(), envelope(t, eventType, "tenant-1", map[string]string{}))

		require.NoError(t, err)
		assert.Equal(t, []string{"EvictTenantContext:tenant-1"}, cache.SortedCalls(), eventType)
	}
}

func TestBillingHandler_UnknownType_NoOp(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	handler := billingHandler(testDeps(cache))

	err := handler(context.Background(), envelope(t, "SomeUnrelatedEvent", "tenant-1", map[string]string{}))

	require.NoError(t, err)
	assert.Empty(t, cache.SortedCalls())
}

func TestTenantHandler_DecodeError(t *testing.T) {
	t.Parallel()
	handler := tenantHandler(testDeps(fixtures.NewFakeCache()))

	err := handler(context.Background(), badPayloadEnvelope("TenantConverted"))

	assert.Error(t, err)
}

func TestTenantHandler_UnknownType_NoOp(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	realmMap := usecase.NewRealmMap(nil, 5*time.Second)
	inv := usecase.NewInvalidator(cache, realmMap, usecase.NewRestrictedTenderSet(5*time.Second), fixtures.NoopLogger{})
	handler := tenantHandler(Deps{Cache: cache, Log: fixtures.NoopLogger{}, Invalidator: inv})

	err := handler(context.Background(), envelope(t, "SomeUnrelatedEvent", "tenant-1", map[string]string{"issuer": "realm-1"}))

	require.NoError(t, err)
	assert.Empty(t, cache.SortedCalls())
	_, ok := realmMap.Lookup(context.Background(), "realm-1")
	assert.False(t, ok)
}

func TestTenantHandler_TenantConverted_EvictsAndRefreshesRealmMap(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	realmMap := usecase.NewRealmMap(nil, 5*time.Second)
	inv := usecase.NewInvalidator(cache, realmMap, usecase.NewRestrictedTenderSet(5*time.Second), fixtures.NoopLogger{})
	deps := Deps{Cache: cache, Log: fixtures.NoopLogger{}, Invalidator: inv}
	handler := tenantHandler(deps)

	err := handler(context.Background(), envelope(t, "TenantConverted", "tenant-1", map[string]string{"issuer": "realm-1"}))

	require.NoError(t, err)
	assert.Equal(t, []string{"EvictTenantContext:tenant-1"}, cache.SortedCalls())
	tenant, ok := realmMap.Lookup(context.Background(), "realm-1")
	assert.True(t, ok)
	assert.Equal(t, "tenant-1", tenant)
}

func TestTenantHandler_TenantRealmReady_NoEviction(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	realmMap := usecase.NewRealmMap(nil, 5*time.Second)
	inv := usecase.NewInvalidator(cache, realmMap, usecase.NewRestrictedTenderSet(5*time.Second), fixtures.NoopLogger{})
	deps := Deps{Cache: cache, Log: fixtures.NoopLogger{}, Invalidator: inv}
	handler := tenantHandler(deps)

	err := handler(context.Background(), envelope(t, "TenantRealmReady", "tenant-direct-paid", map[string]string{"issuer": "realm-direct-paid"}))

	require.NoError(t, err)
	assert.Empty(t, cache.SortedCalls())
	tenant, ok := realmMap.Lookup(context.Background(), "realm-direct-paid")
	assert.True(t, ok)
	assert.Equal(t, "tenant-direct-paid", tenant)
}

// CD-37 / §16 AE-40: TenantSettingChanged must route to
// HandleTenantSettingChanged and evict ae:tenant only.
func TestTenantHandler_TenantSettingChanged_EvictsTenantSliceOnly(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	handler := tenantHandler(testDeps(cache))

	err := handler(context.Background(), envelope(t, "TenantSettingChanged", "tenant-1", map[string]string{}))

	require.NoError(t, err)
	assert.Equal(t, []string{"EvictTenantContext:tenant-1"}, cache.SortedCalls())
}

// §5 / AE-RP-GAP-002..006: Realm Provisioner lifecycle events must route to
// HandleTenantLifecycleEvent and evict ae:tenant only — no realm map update,
// no restricted-tender eviction. TenantOffboarded is handled separately.
func TestTenantHandler_LifecycleEvents_EvictTenantSliceOnly(t *testing.T) {
	t.Parallel()
	for _, eventType := range []string{
		"TenantSuspended", "TenantReactivated", "TrialExpired", "TrialReactivated",
	} {
		t.Run(eventType, func(t *testing.T) {
			t.Parallel()
			cache := fixtures.NewFakeCache()
			realmMap := usecase.NewRealmMap(nil, 5*time.Second)
			inv := usecase.NewInvalidator(cache, realmMap, usecase.NewRestrictedTenderSet(5*time.Second), fixtures.NoopLogger{})
			handler := tenantHandler(Deps{Cache: cache, Log: fixtures.NoopLogger{}, Invalidator: inv})

			err := handler(context.Background(), envelope(t, eventType, "tenant-1", map[string]string{}))

			require.NoError(t, err)
			assert.Equal(t, []string{"EvictTenantContext:tenant-1"}, cache.SortedCalls(),
				"%s must evict ae:tenant only — no realm map update, no per-user eviction", eventType)
			_, ok := realmMap.Lookup(context.Background(), "realm-1")
			assert.False(t, ok, "%s must not modify the realm map", eventType)
		})
	}
}

// AE-17: TenantOffboarded routes to HandleTenantOffboarded which clears
// ae:tenant + ae:restricted + ae:realm (no-TTL keys).
func TestTenantHandler_TenantOffboarded_EvictsAll(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	_ = cache.SetRealm(context.Background(), "https://kc.example.com/realms/tenant-1", "tenant-1")
	_ = cache.SetRestricted(context.Background(), "tenant-1", "tender-a")
	realmMap := usecase.NewRealmMap(nil, 5*time.Second)
	realmMap.BindStore(cache)
	_ = realmMap.Set(context.Background(), "https://kc.example.com/realms/tenant-1", "tenant-1")
	restricted := usecase.NewRestrictedTenderSet(5 * time.Second)
	restricted.BindStore(cache)
	_ = restricted.MarkRestricted(context.Background(), "tenant-1", "tender-a")
	cache.Calls = nil

	inv := usecase.NewInvalidator(cache, realmMap, restricted, fixtures.NoopLogger{})
	handler := tenantHandler(Deps{Cache: cache, Log: fixtures.NoopLogger{}, Invalidator: inv})

	err := handler(context.Background(), envelope(t, "TenantOffboarded", "tenant-1", map[string]string{}))

	require.NoError(t, err)
	assert.Contains(t, cache.SortedCalls(), "EvictTenantContext:tenant-1")
	assert.Contains(t, cache.SortedCalls(), "EvictRestrictedByTenant:tenant-1")
	assert.Contains(t, cache.SortedCalls(), "EvictRealmsByTenant:tenant-1")
}

func TestTenderHandler_TenderRestricted_FlipsFact(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	restricted := usecase.NewRestrictedTenderSet(5 * time.Second)
	inv := usecase.NewInvalidator(cache, usecase.NewRealmMap(nil, 5*time.Second), restricted, fixtures.NoopLogger{})
	deps := Deps{Cache: cache, Log: fixtures.NoopLogger{}, Invalidator: inv}
	handler := tenderHandler(deps)

	err := handler(context.Background(), envelope(t, "TenderRestricted", "tenant-1", map[string]string{"tender_id": "tender-9"}))

	require.NoError(t, err)
	assert.Empty(t, cache.SortedCalls())
	assert.True(t, restricted.IsRestricted(context.Background(), "tenant-1", "tender-9"))
}

func TestTenderHandler_UnknownType_NoOp(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	restricted := usecase.NewRestrictedTenderSet(5 * time.Second)
	inv := usecase.NewInvalidator(cache, usecase.NewRealmMap(nil, 5*time.Second), restricted, fixtures.NoopLogger{})
	handler := tenderHandler(Deps{Cache: cache, Log: fixtures.NoopLogger{}, Invalidator: inv})

	err := handler(context.Background(), envelope(t, "SomeUnrelatedEvent", "tenant-1", map[string]string{"tender_id": "tender-9"}))

	require.NoError(t, err)
	assert.False(t, restricted.IsRestricted(context.Background(), "tenant-1", "tender-9"))
}

func TestTenderHandler_DecodeError(t *testing.T) {
	t.Parallel()
	handler := tenderHandler(testDeps(fixtures.NewFakeCache()))

	err := handler(context.Background(), badPayloadEnvelope("TenderRestricted"))

	assert.Error(t, err)
}

// TestTenderHandler_TenderRestricted_ContractFixture pins the wire payload shape
// this service expects from Tender Service (AE-TAC-GAP-001). The raw JSON
// string is the exact payload after the Glue header is stripped by
// platform-events. If Tender Service renames "tender_id" this test will catch
// the schema drift before it silently corrupts ae:restricted keys.
// Additional unknown fields must be ignored (open-schema contract).
func TestTenderHandler_TenderRestricted_ContractFixture(t *testing.T) {
	t.Parallel()
	const rawPayload = `{"tender_id":"018f4c3e-a1b2-7000-9d3e-4f8c1a2b3d99","future_field":"ignored"}`

	cache := fixtures.NewFakeCache()
	restricted := usecase.NewRestrictedTenderSet(5 * time.Second)
	inv := usecase.NewInvalidator(cache, usecase.NewRealmMap(nil, 5*time.Second), restricted, fixtures.NoopLogger{})
	handler := tenderHandler(Deps{Cache: cache, Log: fixtures.NoopLogger{}, Invalidator: inv})

	env := events.Envelope[json.RawMessage]{
		ID:       "018f4c3e-a1b2-7000-9d3e-4f8c1a2b3d00",
		Type:     "TenderRestricted",
		TenantID: "tenant-abc",
		Payload:  json.RawMessage(rawPayload),
	}

	require.NoError(t, handler(context.Background(), env))
	assert.True(t, restricted.IsRestricted(context.Background(), "tenant-abc", "018f4c3e-a1b2-7000-9d3e-4f8c1a2b3d99"),
		"tender_id must be extracted from raw wire payload and registered as restricted")
	assert.Empty(t, cache.SortedCalls(), "TenderRestricted must not touch the eviction cache")
}

// TestTenderHandler_TenderRestricted_MissingTenderID_ReturnsError guards against
// silent schema drift: if Tender Service renames tender_id (e.g. to tdr_id),
// JSON unmarshal succeeds but TenderID is "". Without this check the handler
// would write ae:restricted:{tenant}: (empty key) and mark ALL tenders as
// restricted. The fix (AE-TAC-GAP-001) returns an error so platform-events
// retries and eventually DLQs the malformed message.
func TestTenderHandler_TenderRestricted_MissingTenderID_ReturnsError(t *testing.T) {
	t.Parallel()
	const rawPayload = `{"tdr_id":"018f4c3e-a1b2-7000-9d3e-4f8c1a2b3d99"}` // renamed field

	handler := tenderHandler(testDeps(fixtures.NewFakeCache()))
	env := events.Envelope[json.RawMessage]{
		ID:       "evt-drift",
		Type:     "TenderRestricted",
		TenantID: "tenant-abc",
		Payload:  json.RawMessage(rawPayload),
	}

	err := handler(context.Background(), env)
	assert.Error(t, err, "renamed/missing tender_id must return an error, not write ae:restricted:tenant-abc:")
}

// TenderAccessGranted handler tests — §16 AE-TND-G1.

func TestTenderHandler_TenderAccessGranted_EvictsACLEntry(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	restricted := usecase.NewRestrictedTenderSet(5 * time.Second)
	inv := usecase.NewInvalidator(cache, usecase.NewRealmMap(nil, 5*time.Second), restricted, fixtures.NoopLogger{})
	handler := tenderHandler(Deps{Cache: cache, Log: fixtures.NoopLogger{}, Invalidator: inv})

	err := handler(context.Background(), envelope(t, "TenderAccessGranted", "tenant-1",
		map[string]string{"user_id": "alice", "tender_id": "tender-9"}))

	require.NoError(t, err)
	assert.Equal(t, []string{"EvictTenderACL:tenant-1:tender-9:alice"}, cache.SortedCalls(),
		"TenderAccessGranted must evict exactly the one ae:tender_acl entry for the granted triple")
	assert.False(t, restricted.IsRestricted(context.Background(), "tenant-1", "tender-9"),
		"TenderAccessGranted must not touch the restricted set")
}

// TestTenderHandler_TenderAccessGranted_ContractFixture pins the wire payload
// shape this service expects from Tender Service (§16 AE-TND-G1). Unknown
// fields must be ignored (open-schema contract). If Tender Service renames
// user_id or tender_id this test will catch schema drift before it silently
// evicts the wrong key.
func TestTenderHandler_TenderAccessGranted_ContractFixture(t *testing.T) {
	t.Parallel()
	const rawPayload = `{"user_id":"018f4c3e-a1b2-7000-9d3e-000000000001","tender_id":"018f4c3e-a1b2-7000-9d3e-4f8c1a2b3d99","future_field":"ignored"}`

	cache := fixtures.NewFakeCache()
	inv := usecase.NewInvalidator(cache, usecase.NewRealmMap(nil, 5*time.Second), usecase.NewRestrictedTenderSet(5*time.Second), fixtures.NoopLogger{})
	handler := tenderHandler(Deps{Cache: cache, Log: fixtures.NoopLogger{}, Invalidator: inv})

	env := events.Envelope[json.RawMessage]{
		ID:       "018f4c3e-a1b2-7000-9d3e-4f8c1a2b3d00",
		Type:     "TenderAccessGranted",
		TenantID: "tenant-abc",
		Payload:  json.RawMessage(rawPayload),
	}

	require.NoError(t, handler(context.Background(), env))
	assert.Equal(t,
		[]string{"EvictTenderACL:tenant-abc:018f4c3e-a1b2-7000-9d3e-4f8c1a2b3d99:018f4c3e-a1b2-7000-9d3e-000000000001"},
		cache.SortedCalls(),
		"user_id and tender_id must be extracted from the raw wire payload and used to evict the exact cache key")
}

func TestTenderHandler_TenderAccessGranted_MissingUserID_ReturnsError(t *testing.T) {
	t.Parallel()
	const rawPayload = `{"usr_id":"018f4c3e-a1b2-7000-9d3e-000000000001","tender_id":"tender-9"}` // renamed field

	handler := tenderHandler(testDeps(fixtures.NewFakeCache()))
	env := events.Envelope[json.RawMessage]{
		ID: "evt-drift", Type: "TenderAccessGranted", TenantID: "tenant-abc",
		Payload: json.RawMessage(rawPayload),
	}

	err := handler(context.Background(), env)
	assert.Error(t, err, "renamed/missing user_id must return an error so the message retries and eventually DLQs")
}

func TestTenderHandler_TenderAccessGranted_MissingTenderID_ReturnsError(t *testing.T) {
	t.Parallel()
	const rawPayload = `{"user_id":"018f4c3e-a1b2-7000-9d3e-000000000001","tdr_id":"tender-9"}` // renamed field

	handler := tenderHandler(testDeps(fixtures.NewFakeCache()))
	env := events.Envelope[json.RawMessage]{
		ID: "evt-drift", Type: "TenderAccessGranted", TenantID: "tenant-abc",
		Payload: json.RawMessage(rawPayload),
	}

	err := handler(context.Background(), env)
	assert.Error(t, err, "renamed/missing tender_id must return an error so the message retries and eventually DLQs")
}

func TestTenderHandler_TenderAccessGranted_DecodeError(t *testing.T) {
	t.Parallel()
	handler := tenderHandler(testDeps(fixtures.NewFakeCache()))

	err := handler(context.Background(), badPayloadEnvelope("TenderAccessGranted"))

	assert.Error(t, err)
}

func TestDedupingHandler_RetriesAfterHandlerFailure(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	var calls int
	inner := func(context.Context, events.Envelope[json.RawMessage]) error {
		calls++
		if calls == 1 {
			return assert.AnError
		}
		return nil
	}
	deps := Deps{Cache: cache, Log: fixtures.NoopLogger{}}
	wrapped := processedHandler(deps, inner)

	env := envelope(t, "AnyType", "tenant-1", map[string]string{})
	err := wrapped(context.Background(), env)
	require.Error(t, err, "a failed handler must propagate its error so SQS redelivers")

	err = wrapped(context.Background(), env)
	require.NoError(t, err, "the redelivery must be a real retry, not a false-positive dedup skip")
	assert.Equal(t, 2, calls, "a message that failed must not be silently swallowed on retry — it must reach the DLQ after enough failures, not get falsely acked")
}

func TestDedupingHandler_SkipsAlreadyProcessedEvent(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	var calls int
	inner := func(context.Context, events.Envelope[json.RawMessage]) error {
		calls++
		return nil
	}
	deps := Deps{Cache: cache, Log: fixtures.NoopLogger{}}
	wrapped := processedHandler(deps, inner)

	env := envelope(t, "AnyType", "tenant-1", map[string]string{})
	require.NoError(t, wrapped(context.Background(), env))
	require.NoError(t, wrapped(context.Background(), env))

	assert.Equal(t, 1, calls, "a redelivered event ID must not be processed twice")
}
