package usecase_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/iam-authz-enrichment/internal/usecase"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/iam-authz-enrichment/test/fixtures"
)

// A dedicated-realm token's iss is the realm's full issuer URL, not the realm
// name. After consuming Realm Provisioner's event, which carries both (§16
// AE-57), a token from that realm must resolve to the tenant.
func TestResolveTenant_DedicatedRealmFromProducerEvent(t *testing.T) {
	t.Parallel()

	const (
		tenantID = "0b7c2c1e-5d0a-4d5f-9a2b-3f6f4c1a9e10"
		issuer   = "https://auth.bcbpsolutions.com/realms/tenant-acme"
		// data of a TenantConverted / TenantRealmReady event, as published.
		data = `{"tenant_id":"` + tenantID + `","realm":"tenant-acme","issuer":"` + issuer + `"}`
	)

	handlers := map[string]func(*usecase.Invalidator, context.Context, string, usecase.TenantRealmEventPayload) error{
		"TenantConverted":  (*usecase.Invalidator).HandleTenantConverted,
		"TenantRealmReady": (*usecase.Invalidator).HandleTenantRealmReady,
	}

	for event, handle := range handlers {
		t.Run(event, func(t *testing.T) {
			t.Parallel()
			realmMap := usecase.NewRealmMap(nil, 5*time.Second)
			inv := usecase.NewInvalidator(fixtures.NewFakeCache(), realmMap, usecase.NewRestrictedTenderSet(5*time.Second), fixtures.NoopLogger{})

			var payload usecase.TenantRealmEventPayload
			require.NoError(t, json.Unmarshal([]byte(data), &payload))
			require.NoError(t, handle(inv, context.Background(), tenantID, payload))

			got, ok := usecase.ResolveTenant(context.Background(), usecase.Claims{Subject: "alice", Issuer: issuer}, realmMap, "https://auth.bcbpsolutions.com/realms/trial")

			assert.True(t, ok, "issuer %q did not resolve after %s; Check would deny DENY_MALFORMED_IDENTITY", issuer, event)
			assert.Equal(t, tenantID, got)
		})
	}
}

// An event with the realm name only cannot be mapped: it must fail, not store
// an entry no token will ever match.
func TestInvalidator_RealmEventWithoutIssuer_Fails(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	inv := usecase.NewInvalidator(cache, usecase.NewRealmMap(nil, 5*time.Second), usecase.NewRestrictedTenderSet(5*time.Second), fixtures.NoopLogger{})

	require.Error(t, inv.HandleTenantConverted(context.Background(), "tenant-1", usecase.TenantRealmEventPayload{}))
	require.Error(t, inv.HandleTenantRealmReady(context.Background(), "tenant-1", usecase.TenantRealmEventPayload{}))
	assert.Empty(t, cache.SortedCalls())
}
