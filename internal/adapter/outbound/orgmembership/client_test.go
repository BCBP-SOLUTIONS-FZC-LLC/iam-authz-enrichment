package orgmembership_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/platform-gincommon/v2/pkg/gincommon"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/iam-authz-enrichment/internal/adapter/outbound/orgmembership"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/iam-authz-enrichment/internal/domain"
)

// Contract test (§12): I-8's response must deserialize with list fields as
// an empty array, never null, even when the sibling service's JSON omits
// them entirely.
func TestGetMemberships_EmptyArraysNeverNull(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"status": "active",
			"plan": "pro",
			"subscription_status": "active",
			"read_only": false,
			"mfa_freshness_seconds": 300
		}`))
	}))
	defer srv.Close()

	client := orgmembership.New(srv.URL, time.Second, srv.URL, time.Second)
	membership, tenantCtx, err := client.GetMemberships(context.Background(), "tenant-1", "user-1")

	require.NoError(t, err)
	assert.NotNil(t, membership.Roles)
	assert.NotNil(t, membership.Departments)
	assert.Empty(t, membership.Roles)
	assert.Empty(t, membership.Departments)
	assert.NotNil(t, tenantCtx.FeatureFlags)
	assert.Empty(t, tenantCtx.FeatureFlags)
	assert.Equal(t, "pro", tenantCtx.Plan)
}

func TestGetMemberships_FullResponse_DecodesCorrectly(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"status": "active",
			"roles": [{"role_id": "11111111-1111-1111-1111-111111111111", "role_name": "tenant_admin", "role_display_name": "Tenant Admin", "requires_mfa": true}],
			"departments": [{"department_id": "eng", "role_level": "approver"}],
			"plan": "enterprise",
			"feature_flags": ["flag-a", "flag-b"],
			"subscription_status": "active",
			"read_only": false,
			"mfa_freshness_seconds": 300
		}`))
	}))
	defer srv.Close()

	client := orgmembership.New(srv.URL, time.Second, srv.URL, time.Second)
	membership, tenantCtx, err := client.GetMemberships(context.Background(), "tenant-1", "user-1")

	require.NoError(t, err)
	assert.Equal(t, []string{"tenant_admin"}, membership.Roles)
	assert.Equal(t, []domain.Department{{DepartmentID: "eng", Level: "approver"}}, membership.Departments)
	assert.Equal(t, "enterprise", tenantCtx.Plan)
	assert.Equal(t, []string{"flag-a", "flag-b"}, tenantCtx.FeatureFlags)
}

// ADR-0009 Option C: role_name is extracted from tenant_roles objects; unknown
// custom role names appear in x-tenant-roles and are passed through unchanged.
func TestGetMemberships_CustomRoles_RoleNameExtracted(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"status": "active",
			"roles": [
				{"role_id": "11111111-1111-1111-1111-111111111111", "role_name": "tenant_admin", "role_display_name": "Tenant Admin", "requires_mfa": true},
				{"role_id": "22222222-2222-2222-2222-222222222222", "role_name": "director", "role_display_name": "Director", "requires_mfa": true}
			],
			"departments": [],
			"plan": "enterprise",
			"feature_flags": [],
			"subscription_status": "active",
			"read_only": false,
			"mfa_freshness_seconds": 300
		}`))
	}))
	defer srv.Close()

	client := orgmembership.New(srv.URL, time.Second, srv.URL, time.Second)
	membership, _, err := client.GetMemberships(context.Background(), "tenant-1", "user-1")

	require.NoError(t, err)
	assert.Equal(t, []string{"tenant_admin", "director"}, membership.Roles)
}

// ADR-0009 Option C — all five platform default role names are present on the
// wire as tenant_roles objects; all five must appear in domain.MembershipContext.Roles.
func TestGetMemberships_AllPlatformDefaultRoles_AllExtracted(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"status": "active",
			"roles": [
				{"role_id": "11111111-1111-1111-1111-111111111111", "role_name": "tenant_owner",      "role_display_name": "Tenant Owner",      "requires_mfa": true},
				{"role_id": "22222222-2222-2222-2222-222222222222", "role_name": "tenant_admin",      "role_display_name": "Tenant Admin",      "requires_mfa": true},
				{"role_id": "33333333-3333-3333-3333-333333333333", "role_name": "tender_admin",      "role_display_name": "Tender Admin",      "requires_mfa": false},
				{"role_id": "44444444-4444-4444-4444-444444444444", "role_name": "director",          "role_display_name": "Director",          "requires_mfa": true},
				{"role_id": "55555555-5555-5555-5555-555555555555", "role_name": "managing_director", "role_display_name": "Managing Director", "requires_mfa": true}
			],
			"departments": [],
			"plan": "enterprise",
			"feature_flags": [],
			"subscription_status": "active",
			"read_only": false,
			"mfa_freshness_seconds": 300
		}`))
	}))
	defer srv.Close()

	client := orgmembership.New(srv.URL, time.Second, srv.URL, time.Second)
	membership, _, err := client.GetMemberships(context.Background(), "tenant-1", "user-1")

	require.NoError(t, err)
	assert.Equal(t,
		[]string{"tenant_owner", "tenant_admin", "tender_admin", "director", "managing_director"},
		membership.Roles)
}

// ADR-0009 Option C: tenant_roles insertion order is preserved in the domain
// slice (wire order → x-tenant-roles order).
func TestGetMemberships_TenantRoles_InsertionOrderPreserved(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"status": "active",
			"roles": [
				{"role_id": "aa", "role_name": "vp_finance",    "role_display_name": "VP Finance",    "requires_mfa": false},
				{"role_id": "bb", "role_name": "tenant_admin",  "role_display_name": "Tenant Admin",  "requires_mfa": true},
				{"role_id": "cc", "role_name": "regional_head", "role_display_name": "Regional Head", "requires_mfa": false}
			],
			"departments": [],
			"plan": "pro",
			"feature_flags": [],
			"subscription_status": "active",
			"read_only": false,
			"mfa_freshness_seconds": 300
		}`))
	}))
	defer srv.Close()

	client := orgmembership.New(srv.URL, time.Second, srv.URL, time.Second)
	membership, _, err := client.GetMemberships(context.Background(), "tenant-1", "user-1")

	require.NoError(t, err)
	assert.Equal(t, []string{"vp_finance", "tenant_admin", "regional_head"}, membership.Roles,
		"wire order must be preserved — x-tenant-roles comma-join depends on it")
}

// ADR-0009 Option C: an explicit empty tenant_roles array must still produce a
// non-nil domain Roles slice (§12 "empty array, never null" contract).
func TestGetMemberships_EmptyTenantRolesArray_RolesNeverNull(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"status": "active",
			"roles": [],
			"departments": [],
			"plan": "pro",
			"feature_flags": [],
			"subscription_status": "active",
			"read_only": false,
			"mfa_freshness_seconds": 300
		}`))
	}))
	defer srv.Close()

	client := orgmembership.New(srv.URL, time.Second, srv.URL, time.Second)
	membership, _, err := client.GetMemberships(context.Background(), "tenant-1", "user-1")

	require.NoError(t, err)
	assert.NotNil(t, membership.Roles, "empty tenant_roles array must yield a non-nil Roles slice")
	assert.Empty(t, membership.Roles)
}

// ADR-0009 Option C: a user may hold only tenant-defined custom roles with no
// platform defaults; all must be extracted verbatim.
func TestGetMemberships_OnlyCustomRoles_Extracted(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"status": "active",
			"roles": [
				{"role_id": "aa", "role_name": "cfo",          "role_display_name": "CFO",           "requires_mfa": true},
				{"role_id": "bb", "role_name": "regional_head","role_display_name": "Regional Head",  "requires_mfa": false},
				{"role_id": "cc", "role_name": "vp_finance",   "role_display_name": "VP Finance",    "requires_mfa": false}
			],
			"departments": [],
			"plan": "enterprise",
			"feature_flags": [],
			"subscription_status": "active",
			"read_only": false,
			"mfa_freshness_seconds": 300
		}`))
	}))
	defer srv.Close()

	client := orgmembership.New(srv.URL, time.Second, srv.URL, time.Second)
	membership, _, err := client.GetMemberships(context.Background(), "tenant-1", "user-1")

	require.NoError(t, err)
	assert.Equal(t, []string{"cfo", "regional_head", "vp_finance"}, membership.Roles)
}

// ADR-0009 Option C: role_id, role_display_name and requires_mfa are present
// on the wire but must NOT appear in domain.MembershipContext.Roles — only
// role_name flows into the domain.
func TestGetMemberships_TenantRoles_NonRoleNameFields_NotInDomain(t *testing.T) {
	t.Parallel()
	const roleID = "deadbeef-dead-beef-dead-beefdeadbeef"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"status": "active",
			"roles": [{"role_id": "` + roleID + `", "role_name": "tenant_admin", "role_display_name": "Tenant Admin", "requires_mfa": true}],
			"departments": [],
			"plan": "pro",
			"feature_flags": [],
			"subscription_status": "active",
			"read_only": false,
			"mfa_freshness_seconds": 300
		}`))
	}))
	defer srv.Close()

	client := orgmembership.New(srv.URL, time.Second, srv.URL, time.Second)
	membership, _, err := client.GetMemberships(context.Background(), "tenant-1", "user-1")

	require.NoError(t, err)
	require.Equal(t, []string{"tenant_admin"}, membership.Roles)
	for _, r := range membership.Roles {
		assert.NotContains(t, r, roleID, "role_id must never appear in domain.Roles")
		assert.NotContains(t, r, "Tenant Admin", "role_display_name must never appear in domain.Roles")
		assert.NotContains(t, r, "true", "requires_mfa must never appear in domain.Roles")
	}
}

// ADR-0009 Option C: role_name is extracted regardless of requires_mfa value;
// a role that does not require MFA is still a valid role.
func TestGetMemberships_TenantRoles_RequiresMFAFalse_StillExtracted(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"status": "active",
			"roles": [
				{"role_id": "aa", "role_name": "tender_admin", "role_display_name": "Tender Admin", "requires_mfa": false},
				{"role_id": "bb", "role_name": "vp_finance",   "role_display_name": "VP Finance",   "requires_mfa": false}
			],
			"departments": [],
			"plan": "pro",
			"feature_flags": [],
			"subscription_status": "active",
			"read_only": false,
			"mfa_freshness_seconds": 300
		}`))
	}))
	defer srv.Close()

	client := orgmembership.New(srv.URL, time.Second, srv.URL, time.Second)
	membership, _, err := client.GetMemberships(context.Background(), "tenant-1", "user-1")

	require.NoError(t, err)
	assert.Equal(t, []string{"tender_admin", "vp_finance"}, membership.Roles)
}

// ADR-0009 Option C: a tenant_roles item whose role_name is an empty string
// (a Catalog bug or partially-committed row) must be silently skipped —
// an empty string must never appear in domain.Roles or x-tenant-roles.
func TestGetMemberships_TenantRoles_EmptyRoleName_Skipped(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"status": "active",
			"roles": [
				{"role_id": "aa", "role_name": "tenant_admin", "role_display_name": "Tenant Admin", "requires_mfa": true},
				{"role_id": "bb", "role_name": "",             "role_display_name": "Ghost Role",   "requires_mfa": false},
				{"role_id": "cc", "role_name": "director",     "role_display_name": "Director",     "requires_mfa": true}
			],
			"departments": [],
			"plan": "pro",
			"feature_flags": [],
			"subscription_status": "active",
			"read_only": false,
			"mfa_freshness_seconds": 300
		}`))
	}))
	defer srv.Close()

	client := orgmembership.New(srv.URL, time.Second, srv.URL, time.Second)
	membership, _, err := client.GetMemberships(context.Background(), "tenant-1", "user-1")

	require.NoError(t, err)
	assert.Equal(t, []string{"tenant_admin", "director"}, membership.Roles,
		"empty role_name must be silently skipped — it must not appear in domain.Roles or x-tenant-roles")
	for _, r := range membership.Roles {
		assert.NotEmpty(t, r, "domain.Roles must never contain an empty string")
	}
}

// ADR-0009 Option C: tenant_roles items with unknown extra fields (e.g. a
// future "permissions" key) must be tolerated — forward-compat wire tolerance.
func TestGetMemberships_TenantRoles_UnknownExtraFields_Tolerated(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"status": "active",
			"roles": [
				{
					"role_id": "aa",
					"role_name": "tenant_admin",
					"role_display_name": "Tenant Admin",
					"requires_mfa": true,
					"future_field": "some_value",
					"permissions": ["read", "write"]
				}
			],
			"departments": [],
			"plan": "pro",
			"feature_flags": [],
			"subscription_status": "active",
			"read_only": false,
			"mfa_freshness_seconds": 300
		}`))
	}))
	defer srv.Close()

	client := orgmembership.New(srv.URL, time.Second, srv.URL, time.Second)
	membership, _, err := client.GetMemberships(context.Background(), "tenant-1", "user-1")

	require.NoError(t, err)
	assert.Equal(t, []string{"tenant_admin"}, membership.Roles)
}

// spyRecorder implements orgmembership.ClientRecorder and counts each call, so
// tests can assert that the recorder hooks fire at the right frequency.
type spyRecorder struct {
	fallbackCalls int
	skippedCalls  int
}

func (s *spyRecorder) ObserveI8RoleNamesFallback()    { s.fallbackCalls++ }
func (s *spyRecorder) ObserveI8EmptyRoleNameSkipped() { s.skippedCalls++ }

// ADR-0009 Option C (AE-55): role_names fallback fires the recorder exactly
// once per I-8 response that uses it, not once per role name in the flat list.
func TestGetMemberships_RoleNamesFallback_RecorderFiredOnce(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"status": "active",
			"roles": [],
			"role_names": ["tenant_admin", "director"],
			"departments": [],
			"plan": "pro",
			"feature_flags": [],
			"subscription_status": "active",
			"read_only": false,
			"mfa_freshness_seconds": 300
		}`))
	}))
	defer srv.Close()

	spy := &spyRecorder{}
	client := orgmembership.New(srv.URL, time.Second, srv.URL, time.Second, orgmembership.WithRecorder(spy))
	membership, _, err := client.GetMemberships(context.Background(), "tenant-1", "user-1")

	require.NoError(t, err)
	assert.Equal(t, []string{"tenant_admin", "director"}, membership.Roles)
	assert.Equal(t, 1, spy.fallbackCalls,
		"ObserveI8RoleNamesFallback must fire once per I-8 response that uses the fallback, not once per role name")
	assert.Equal(t, 0, spy.skippedCalls)
}

// ADR-0009 Option C (AE-55): empty role_name items fire the recorder once per
// skipped item, not once per I-8 response.
func TestGetMemberships_EmptyRoleName_RecorderFiredPerItem(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"status": "active",
			"roles": [
				{"role_id": "aa", "role_name": "tenant_admin", "role_display_name": "Tenant Admin", "requires_mfa": true},
				{"role_id": "bb", "role_name": "",             "role_display_name": "Ghost Role",   "requires_mfa": false},
				{"role_id": "cc", "role_name": "",             "role_display_name": "Ghost Role 2", "requires_mfa": false},
				{"role_id": "dd", "role_name": "director",     "role_display_name": "Director",     "requires_mfa": true}
			],
			"departments": [],
			"plan": "pro",
			"feature_flags": [],
			"subscription_status": "active",
			"read_only": false,
			"mfa_freshness_seconds": 300
		}`))
	}))
	defer srv.Close()

	spy := &spyRecorder{}
	client := orgmembership.New(srv.URL, time.Second, srv.URL, time.Second, orgmembership.WithRecorder(spy))
	membership, _, err := client.GetMemberships(context.Background(), "tenant-1", "user-1")

	require.NoError(t, err)
	assert.Equal(t, []string{"tenant_admin", "director"}, membership.Roles)
	assert.Equal(t, 2, spy.skippedCalls,
		"ObserveI8EmptyRoleNameSkipped must fire once per skipped item — two empty names → two calls")
	assert.Equal(t, 0, spy.fallbackCalls)
}

// ADR-0009 Option C (AE-55): without WithRecorder the client runs with a nil
// recorder; both observable paths must not panic.
func TestGetMemberships_NoRecorder_NoPanic(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// Triggers both paths: one empty-name item + empty roles array → fallback.
		_, _ = w.Write([]byte(`{
			"status": "active",
			"roles": [{"role_id": "aa", "role_name": "", "role_display_name": "Ghost", "requires_mfa": false}],
			"role_names": ["tenant_admin"],
			"departments": [],
			"plan": "pro",
			"feature_flags": [],
			"subscription_status": "active",
			"read_only": false,
			"mfa_freshness_seconds": 300
		}`))
	}))
	defer srv.Close()

	client := orgmembership.New(srv.URL, time.Second, srv.URL, time.Second) // no WithRecorder
	assert.NotPanics(t, func() {
		_, _, _ = client.GetMemberships(context.Background(), "tenant-1", "user-1")
	})
}

// IAPI-5 / ADR-0009 Option C: role_names fallback — when the sibling sends an
// empty "roles" object array alongside a populated "role_names" flat list (e.g.
// a future Catalog edge case or a partially-deployed sibling), role_names is
// used to recover the names so no roles are silently lost.
// Note: a sibling rollback sending "roles":["tenant_admin"] (plain strings)
// causes a JSON decode error (ErrUnavailable) — that path is handled by §9.2
// stale-if-error, not this fallback.
func TestGetMemberships_RoleNames_FallbackUsedWhenRolesArrayEmpty(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// Sibling sends empty object array + populated flat fallback.
		_, _ = w.Write([]byte(`{
			"status": "active",
			"roles": [],
			"role_names": ["tenant_admin", "director"],
			"departments": [],
			"plan": "pro",
			"feature_flags": [],
			"subscription_status": "active",
			"read_only": false,
			"mfa_freshness_seconds": 300
		}`))
	}))
	defer srv.Close()

	client := orgmembership.New(srv.URL, time.Second, srv.URL, time.Second)
	membership, _, err := client.GetMemberships(context.Background(), "tenant-1", "user-1")

	require.NoError(t, err)
	assert.Equal(t, []string{"tenant_admin", "director"}, membership.Roles,
		"role_names fallback must recover roles when roles object array is empty")
}

// IAPI-5: a sibling rollback that sends "roles" as a flat string array causes
// a JSON decode error (ErrUnavailable), not silent data loss. §9.2 stale-if-error
// handles the degraded path; the role_names fallback cannot help here because
// the error occurs before MembershipContext() is called.
func TestGetMemberships_SiblingRollback_FlatStringRoles_ReturnsErrUnavailable(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// Pre-ADR-0009 sibling (or rollback): plain string array under "roles".
		_, _ = w.Write([]byte(`{
			"status": "active",
			"roles": ["tenant_admin", "director"],
			"plan": "pro",
			"feature_flags": [],
			"subscription_status": "active",
			"read_only": false,
			"mfa_freshness_seconds": 300
		}`))
	}))
	defer srv.Close()

	client := orgmembership.New(srv.URL, time.Second, srv.URL, time.Second)
	_, _, err := client.GetMemberships(context.Background(), "tenant-1", "user-1")

	assert.ErrorIs(t, err, domain.ErrUnavailable,
		"flat-string roles array is a JSON type mismatch — must surface as ErrUnavailable so §9.2 stale-if-error can activate")
}

// IAPI-5 contract: I-8's exact current wire shape from Org & Membership
// (ADR-0009 Option C, authz_service.go MembershipProjection) — objects under
// "roles" key plus flat strings under "role_names". Both paths must yield the
// same domain.Roles slice.
func TestGetMemberships_SiblingWireShape_ObjectsPlusFlatFallback(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// Exact shape Org & Membership sends after ADR-0009 (authz_service.go:70,75):
		// "roles" is []TenantRoleView objects; "role_names" is []string backward-compat.
		_, _ = w.Write([]byte(`{
			"status": "active",
			"roles": [
				{"role_id": "11111111-1111-1111-1111-111111111111", "role_name": "member",       "role_display_name": "Member",       "requires_mfa": false},
				{"role_id": "22222222-2222-2222-2222-222222222222", "role_name": "tenant_admin", "role_display_name": "Tenant Admin", "requires_mfa": true}
			],
			"role_names": ["member", "tenant_admin"],
			"departments": [{"department_id": "eng", "role_level": "approver"}],
			"plan": "enterprise",
			"feature_flags": ["sso_enabled"],
			"subscription_status": "active",
			"read_only": false,
			"mfa_freshness_seconds": 300,
			"residency_mode": "standard"
		}`))
	}))
	defer srv.Close()

	client := orgmembership.New(srv.URL, time.Second, srv.URL, time.Second)
	membership, tenantCtx, err := client.GetMemberships(context.Background(), "tenant-1", "user-1")

	require.NoError(t, err)
	// Primary path (objects) wins — role_names fallback is not used.
	assert.Equal(t, []string{"member", "tenant_admin"}, membership.Roles)
	assert.Equal(t, []domain.Department{{DepartmentID: "eng", Level: "approver"}}, membership.Departments)
	assert.Equal(t, "enterprise", tenantCtx.Plan)
	assert.Equal(t, "standard", tenantCtx.ResidencyMode)
}

// AUTH-9 / AE-56: an automation service account returns is_automation_principal:true
// with an empty status. GetMemberships must return ErrNotFound (fail closed →
// DENY_UNRESOLVABLE_SUBJECT) rather than silently falling through to the
// "status is not active" branch with an opaque error message.
func TestGetMemberships_AutomationPrincipal_ReturnsErrNotFound(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"status": "",
			"is_automation_principal": true,
			"roles": [],
			"departments": [],
			"plan": "",
			"feature_flags": [],
			"subscription_status": "",
			"read_only": false,
			"mfa_freshness_seconds": 0
		}`))
	}))
	defer srv.Close()

	client := orgmembership.New(srv.URL, time.Second, srv.URL, time.Second)
	_, _, err := client.GetMemberships(context.Background(), "tenant-1", "user-1")

	assert.ErrorIs(t, err, domain.ErrNotFound,
		"automation principal must be denied via ErrNotFound (→ DENY_UNRESOLVABLE_SUBJECT) until AE-56 is implemented")
	assert.NotErrorIs(t, err, domain.ErrMemberSuspended,
		"automation principal must not be misclassified as a suspended member")
}

func TestGetMemberships_404_ReturnsErrNotFound(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	client := orgmembership.New(srv.URL, time.Second, srv.URL, time.Second)
	_, _, err := client.GetMemberships(context.Background(), "tenant-1", "user-1")

	assert.ErrorIs(t, err, domain.ErrNotFound)
}

func TestGetMemberships_ServerError_ReturnsErrUnavailable(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	client := orgmembership.New(srv.URL, time.Second, srv.URL, time.Second)
	_, _, err := client.GetMemberships(context.Background(), "tenant-1", "user-1")

	assert.ErrorIs(t, err, domain.ErrUnavailable)
}

func TestGetMemberships_Timeout_ReturnsErrUnavailable(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(50 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	client := orgmembership.New(srv.URL, 5*time.Millisecond, srv.URL, 5*time.Millisecond)
	_, _, err := client.GetMemberships(context.Background(), "tenant-1", "user-1")

	assert.ErrorIs(t, err, domain.ErrUnavailable)
}

// TenderACL (I-12) never returns 404 — absence of a grant is HasAccess:
// false, a normal decoded response, not an error.
func TestGetTenderACL_NoGrant_IsNotAnError(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(domain.TenderACL{HasAccess: false})
	}))
	defer srv.Close()

	client := orgmembership.New(srv.URL, time.Second, srv.URL, time.Second)
	acl, err := client.GetTenderACL(context.Background(), "tenant-1", "tender-1", "user-1")

	require.NoError(t, err)
	assert.False(t, acl.HasAccess)
}

func TestGetTenderACL_ServerError_ReturnsErrUnavailable(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	client := orgmembership.New(srv.URL, time.Second, srv.URL, time.Second)
	_, err := client.GetTenderACL(context.Background(), "tenant-1", "tender-1", "user-1")

	assert.ErrorIs(t, err, domain.ErrUnavailable)
}

func TestGetTenderACL_Timeout_ReturnsErrUnavailable(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(50 * time.Millisecond)
	}))
	defer srv.Close()

	client := orgmembership.New(srv.URL, 5*time.Millisecond, srv.URL, 5*time.Millisecond)
	_, err := client.GetTenderACL(context.Background(), "tenant-1", "tender-1", "user-1")

	assert.ErrorIs(t, err, domain.ErrUnavailable)
}

func TestGetMFAFreshness_ServerError_ReturnsErrUnavailable(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	client := orgmembership.New(srv.URL, time.Second, srv.URL, time.Second)
	_, err := client.GetMFAFreshness(context.Background(), "tenant-1")

	assert.ErrorIs(t, err, domain.ErrUnavailable)
}

func TestGetMFAFreshness_Timeout_ReturnsErrUnavailable(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(50 * time.Millisecond)
	}))
	defer srv.Close()

	client := orgmembership.New(srv.URL, 5*time.Millisecond, srv.URL, 5*time.Millisecond)
	_, err := client.GetMFAFreshness(context.Background(), "tenant-1")

	assert.ErrorIs(t, err, domain.ErrUnavailable)
}

func TestGetMemberships_MalformedBaseURL_RequestBuildError(t *testing.T) {
	t.Parallel()
	// A malformed base URL (invalid percent-encoding) makes
	// http.NewRequestWithContext itself fail, exercising getJSON's "build
	// request" error branch — distinct from a network/timeout failure.
	client := orgmembership.New("http://%zz", time.Second, "http://%zz", time.Second)
	_, _, err := client.GetMemberships(context.Background(), "tenant-1", "user-1")

	assert.ErrorIs(t, err, domain.ErrUnavailable)
}

func TestGetTenderACL_MalformedBaseURL_RequestBuildError(t *testing.T) {
	t.Parallel()
	// Mirrors TestGetMemberships_MalformedBaseURL_RequestBuildError above,
	// but for getJSONWith's own "build request" branch (GetTenderACL is
	// the only caller that goes through getJSONWith directly rather than
	// getJSON).
	client := orgmembership.New("http://%zz", time.Second, "http://%zz", time.Second)
	_, err := client.GetTenderACL(context.Background(), "tenant-1", "tender-1", "user-1")

	assert.ErrorIs(t, err, domain.ErrUnavailable)
}

func TestGetMemberships_MalformedJSONResponse_ReturnsErrUnavailable(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("not-json"))
	}))
	defer srv.Close()

	client := orgmembership.New(srv.URL, time.Second, srv.URL, time.Second)
	_, _, err := client.GetMemberships(context.Background(), "tenant-1", "user-1")

	assert.ErrorIs(t, err, domain.ErrUnavailable)
}

func TestGetMemberships_PropagatesTraceparent(t *testing.T) {
	t.Parallel()
	shutdown := gincommon.InitTracingFromEnv()
	t.Cleanup(shutdown)

	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("traceparent")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"active","plan":"pro","subscription_status":"active","read_only":false,"mfa_freshness_seconds":300}`))
	}))
	defer srv.Close()

	traceID, _ := trace.TraceIDFromHex("0102030405060708090a0b0c0d0e0f10")
	spanID, _ := trace.SpanIDFromHex("1112131415161718")
	ctx := trace.ContextWithSpanContext(context.Background(), trace.NewSpanContext(trace.SpanContextConfig{
		TraceID:    traceID,
		SpanID:     spanID,
		TraceFlags: trace.FlagsSampled,
		Remote:     true,
	}))

	client := orgmembership.New(srv.URL, time.Second, srv.URL, time.Second)
	_, _, err := client.GetMemberships(ctx, "tenant-1", "user-1")

	require.NoError(t, err)
	require.NotEmpty(t, got, "W3C traceparent must be injected via gincommon's propagator / otelhttp")
	assert.Contains(t, got, "0102030405060708090a0b0c0d0e0f10",
		"trace id must propagate; span id may be the otelhttp client span, not the parent")
}

// Org & Membership's /internal/* routes are gated by an application-level
// RequireSystemRole check requiring these three headers — without them,
// every real GetMemberships/GetMFAFreshness call 403s before ever reaching
// the handler, regardless of network/mTLS trust. This is the same
// "iam-system" convention every one of that service's own outbound
// sibling clients (catalogadmin, groupmappingclient, delegationcheck,
// workflow, realmprovisioner) uses.
func TestGetMemberships_SetsOrgMembershipInternalIdentityHeaders(t *testing.T) {
	t.Parallel()
	var userID, tenantID, tenantRoles string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		userID = r.Header.Get("x-user-id")
		tenantID = r.Header.Get("x-tenant-id")
		tenantRoles = r.Header.Get("x-tenant-roles")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"active","plan":"pro","subscription_status":"active","read_only":false,"mfa_freshness_seconds":300}`))
	}))
	defer srv.Close()

	client := orgmembership.New(srv.URL, time.Second, srv.URL, time.Second)
	_, _, err := client.GetMemberships(context.Background(), "tenant-acme", "alice")

	require.NoError(t, err)
	assert.Equal(t, "iam-system", userID)
	assert.Equal(t, "tenant-acme", tenantID)
	assert.Equal(t, "iam-system", tenantRoles)
}

func TestGetMFAFreshness_SetsOrgMembershipInternalIdentityHeaders(t *testing.T) {
	t.Parallel()
	var userID, tenantID, tenantRoles string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		userID = r.Header.Get("x-user-id")
		tenantID = r.Header.Get("x-tenant-id")
		tenantRoles = r.Header.Get("x-tenant-roles")
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"mfa_freshness_seconds":300}`))
	}))
	defer srv.Close()

	client := orgmembership.New(srv.URL, time.Second, srv.URL, time.Second)
	_, err := client.GetMFAFreshness(context.Background(), "tenant-acme")

	require.NoError(t, err)
	assert.Equal(t, "iam-system", userID)
	assert.Equal(t, "tenant-acme", tenantID)
	assert.Equal(t, "iam-system", tenantRoles)
}

// GetTenderACL (TAC-4) is mesh-only/no-RBAC on iam-tender-acl's side — it
// must NOT send these headers, so a future change can't accidentally imply
// TAC-4 has the same RBAC requirement Org & Membership's internal routes do.
func TestGetTenderACL_DoesNotSetOrgMembershipInternalIdentityHeaders(t *testing.T) {
	t.Parallel()
	var sawAny bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawAny = r.Header.Get("x-user-id") != "" || r.Header.Get("x-tenant-roles") != ""
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"has_access":false}`))
	}))
	defer srv.Close()

	client := orgmembership.New(srv.URL, time.Second, srv.URL, time.Second)
	_, err := client.GetTenderACL(context.Background(), "tenant-acme", "tender-1", "alice")

	require.NoError(t, err)
	assert.False(t, sawAny, "TAC-4 is mesh-only/no-RBAC — it must never receive Org & Membership's internal-identity headers")
}

func TestGetMFAFreshness_DecodesSeconds(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"mfa_freshness_seconds": 300}`))
	}))
	defer srv.Close()

	client := orgmembership.New(srv.URL, time.Second, srv.URL, time.Second)
	d, err := client.GetMFAFreshness(context.Background(), "tenant-1")

	require.NoError(t, err)
	assert.Equal(t, 5*time.Minute, d)
}

// GetTenderACL (TAC-4) resilience: iam-tender-acl omits expires_at when a
// grant has no expiry, but a misconfigured test double or future wire edge
// case might send "". The custom UnmarshalJSON on domain.TenderACL must treat
// that as zero time rather than a decode error that fails closed to
// DENY_TENDER_ACL_INSUFFICIENT on an otherwise-valid grant.
func TestGetTenderACL_EmptyExpiresAt_DoesNotError(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"has_access":true,"access_level":"view","expires_at":""}`))
	}))
	defer srv.Close()

	client := orgmembership.New(srv.URL, time.Second, srv.URL, time.Second)
	acl, err := client.GetTenderACL(context.Background(), "tenant-1", "tender-1", "user-1")

	require.NoError(t, err)
	assert.True(t, acl.HasAccess)
	require.NotNil(t, acl.AccessLevel)
	assert.Equal(t, "view", *acl.AccessLevel)
	assert.True(t, acl.ExpiresAt.IsZero(), "empty expires_at must decode as zero time, not an error")
}

func TestGetTenderACL_NullExpiresAt_DoesNotError(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"has_access":true,"access_level":"approve","expires_at":null}`))
	}))
	defer srv.Close()

	client := orgmembership.New(srv.URL, time.Second, srv.URL, time.Second)
	acl, err := client.GetTenderACL(context.Background(), "tenant-1", "tender-1", "user-1")

	require.NoError(t, err)
	assert.True(t, acl.HasAccess)
	assert.True(t, acl.ExpiresAt.IsZero(), "null expires_at must decode as zero time")
}

func TestGetTenderACL_WithExpiresAt_DecodesTime(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"has_access":true,"access_level":"edit","expires_at":"2026-12-31T23:59:59Z"}`))
	}))
	defer srv.Close()

	client := orgmembership.New(srv.URL, time.Second, srv.URL, time.Second)
	acl, err := client.GetTenderACL(context.Background(), "tenant-1", "tender-1", "user-1")

	require.NoError(t, err)
	assert.True(t, acl.HasAccess)
	require.NotNil(t, acl.AccessLevel)
	assert.Equal(t, "edit", *acl.AccessLevel)
	assert.Equal(t, 2026, acl.ExpiresAt.Year())
}

// TAC-5 (GetBatchTenderACL) tests.
func TestGetBatchTenderACL_HappyPath(t *testing.T) {
	t.Parallel()
	var gotMethod, gotPath, gotContentType string
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod = r.Method
		gotPath = r.URL.Path
		gotContentType = r.Header.Get("Content-Type")
		gotBody, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		// Real iam-tender-acl sends access_level omitempty — absent for no-grant,
		// present for has_access:true. expires_at uses RFC3339Nano format.
		_, _ = w.Write([]byte(`{"results":[
			{"tender_id":"t1","user_id":"u1","has_access":true,"access_level":"approve","expires_at":"2026-12-31T00:00:00.123456789Z"},
			{"tender_id":"t2","user_id":"u1","has_access":false,"expires_at":""}
		]}`))
	}))
	defer srv.Close()

	client := orgmembership.New(srv.URL, time.Second, srv.URL, time.Second)
	results, err := client.GetBatchTenderACL(context.Background(), "tenant-acme", []domain.BatchTenderACLItem{
		{TenderID: "t1", UserID: "u1"},
		{TenderID: "t2", UserID: "u1"},
	})

	require.NoError(t, err)
	assert.Equal(t, http.MethodPost, gotMethod)
	assert.Equal(t, "/internal/tenants/tenant-acme/acl/batch-check", gotPath)
	assert.Equal(t, "application/json", gotContentType)
	assert.Contains(t, string(gotBody), `"tender_id":"t1"`)

	require.Len(t, results, 2)
	assert.True(t, results[0].HasAccess)
	require.NotNil(t, results[0].AccessLevel, "access_level must be non-nil for a has_access:true result")
	assert.Equal(t, "approve", *results[0].AccessLevel)
	assert.Equal(t, 2026, results[0].ExpiresAt.Year())
	assert.Equal(t, 123456789, results[0].ExpiresAt.Nanosecond(), "RFC3339Nano sub-second precision must be preserved")

	assert.False(t, results[1].HasAccess)
	assert.Nil(t, results[1].AccessLevel, "access_level must be nil when field is absent on the wire (has_access:false)")
	assert.True(t, results[1].ExpiresAt.IsZero(), "empty expires_at in batch result must be zero time")
}

func TestGetBatchTenderACL_ServerError_ReturnsErrUnavailable(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	client := orgmembership.New(srv.URL, time.Second, srv.URL, time.Second)
	_, err := client.GetBatchTenderACL(context.Background(), "tenant-1", []domain.BatchTenderACLItem{
		{TenderID: "t1", UserID: "u1"},
	})

	assert.ErrorIs(t, err, domain.ErrUnavailable)
}

func TestGetBatchTenderACL_Timeout_ReturnsErrUnavailable(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(50 * time.Millisecond)
	}))
	defer srv.Close()

	client := orgmembership.New(srv.URL, 5*time.Millisecond, srv.URL, 5*time.Millisecond)
	_, err := client.GetBatchTenderACL(context.Background(), "tenant-1", []domain.BatchTenderACLItem{
		{TenderID: "t1", UserID: "u1"},
	})

	assert.ErrorIs(t, err, domain.ErrUnavailable)
}

func TestGetBatchTenderACL_MalformedResponse_ReturnsErrUnavailable(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("not-json"))
	}))
	defer srv.Close()

	client := orgmembership.New(srv.URL, time.Second, srv.URL, time.Second)
	_, err := client.GetBatchTenderACL(context.Background(), "tenant-1", []domain.BatchTenderACLItem{
		{TenderID: "t1", UserID: "u1"},
	})

	assert.ErrorIs(t, err, domain.ErrUnavailable)
}

func TestGetBatchTenderACL_MalformedResponse_ReturnsErrUnavailableInline(t *testing.T) {
	t.Parallel()
	// Exercises the json.NewDecoder.Decode error path added when GetBatchTenderACL
	// gained its own inline status classification (the decode error branch
	// is separate from the existing TestGetBatchTenderACL_MalformedResponse test
	// only in code-path terms — this exercises the same decode branch but
	// after the new 400/non-2xx checks, confirming decode errors still map
	// to ErrUnavailable).
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("not-json"))
	}))
	defer srv.Close()

	client := orgmembership.New(srv.URL, time.Second, srv.URL, time.Second)
	_, err := client.GetBatchTenderACL(context.Background(), "tenant-1", []domain.BatchTenderACLItem{
		{TenderID: "t1", UserID: "u1"},
	})

	assert.ErrorIs(t, err, domain.ErrUnavailable)
}

func TestGetBatchTenderACL_InvalidExpiresAtInResult_ReturnsErrUnavailable(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"results":[
			{"tender_id":"t1","user_id":"u1","has_access":true,"expires_at":"not-a-timestamp"}
		]}`))
	}))
	defer srv.Close()

	client := orgmembership.New(srv.URL, time.Second, srv.URL, time.Second)
	_, err := client.GetBatchTenderACL(context.Background(), "tenant-1", []domain.BatchTenderACLItem{
		{TenderID: "t1", UserID: "u1"},
	})

	assert.ErrorIs(t, err, domain.ErrUnavailable)
}

func TestGetBatchTenderACL_MalformedBaseURL_RequestBuildError(t *testing.T) {
	t.Parallel()
	// Mirrors TestGetTenderACL_MalformedBaseURL_RequestBuildError for the
	// batch path — exercises the http.NewRequestWithContext "build batch-check
	// request" error branch in GetBatchTenderACL.
	client := orgmembership.New("http://%zz", time.Second, "http://%zz", time.Second)
	_, err := client.GetBatchTenderACL(context.Background(), "tenant-1", []domain.BatchTenderACLItem{
		{TenderID: "t1", UserID: "u1"},
	})

	assert.ErrorIs(t, err, domain.ErrUnavailable)
}

func TestGetBatchTenderACL_DoesNotSetOrgMembershipInternalIdentityHeaders(t *testing.T) {
	t.Parallel()
	var sawAny bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawAny = r.Header.Get("x-user-id") != "" || r.Header.Get("x-tenant-roles") != ""
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"results":[]}`))
	}))
	defer srv.Close()

	client := orgmembership.New(srv.URL, time.Second, srv.URL, time.Second)
	_, err := client.GetBatchTenderACL(context.Background(), "tenant-acme", []domain.BatchTenderACLItem{
		{TenderID: "t1", UserID: "u1"},
	})

	require.NoError(t, err)
	assert.False(t, sawAny, "TAC-5 is mesh-only/no-RBAC — it must never receive Org & Membership's internal-identity headers")
}

// TAC-GAP-001: iam-tender-acl sends access_level with omitempty, so it is
// absent from the JSON when HasAccess is false. The decoded TenderACL must
// have a nil AccessLevel pointer (not an empty string) so the "no level
// granted" case is unambiguous and callers that inspect the pointer can
// distinguish absent from explicitly empty.
func TestGetTenderACL_MalformedJSONResponse_ReturnsErrUnavailable(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte("not-json"))
	}))
	defer srv.Close()

	client := orgmembership.New(srv.URL, time.Second, srv.URL, time.Second)
	_, err := client.GetTenderACL(context.Background(), "tenant-1", "tender-1", "user-1")

	assert.ErrorIs(t, err, domain.ErrUnavailable)
}

func TestGetBatchTenderACL_400BadRequest_ReturnsErrNotFound(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer srv.Close()

	client := orgmembership.New(srv.URL, time.Second, srv.URL, time.Second)
	_, err := client.GetBatchTenderACL(context.Background(), "tenant-1", []domain.BatchTenderACLItem{
		{TenderID: "t1", UserID: "u1"},
	})

	assert.ErrorIs(t, err, domain.ErrNotFound,
		"TAC-5 400 must map to ErrNotFound (same as TAC-4) — stale-if-error must not activate for a caller-side error")
}

func TestGetTenderACL_AbsentAccessLevel_IsNil(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// TAC-4 wire shape when no grant: has_access false, access_level absent.
		_, _ = w.Write([]byte(`{"has_access":false}`))
	}))
	defer srv.Close()

	client := orgmembership.New(srv.URL, time.Second, srv.URL, time.Second)
	acl, err := client.GetTenderACL(context.Background(), "tenant-1", "tender-1", "user-1")

	require.NoError(t, err)
	assert.False(t, acl.HasAccess)
	assert.Nil(t, acl.AccessLevel, "absent access_level on the wire must decode as nil, not empty string (TAC-GAP-001)")
	assert.False(t, acl.Satisfies(domain.AccessLevelView), "nil AccessLevel must never satisfy any level")
}

// TAC-GAP-005: a TAC-4 HTTP 400 (invalid UUID / bad request) is a caller-side
// bug, not a transient outage. It must map to ErrNotFound so the §7
// stale-if-error path is not activated — stale-if-error is for transient
// dependency outages (ErrUnavailable), not for protocol errors caused by
// a malformed request from this service.
func TestGetTenderACL_400BadRequest_ReturnsErrNotFound(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer srv.Close()

	client := orgmembership.New(srv.URL, time.Second, srv.URL, time.Second)
	_, err := client.GetTenderACL(context.Background(), "tenant-1", "tender-1", "user-1")

	assert.ErrorIs(t, err, domain.ErrNotFound,
		"TAC-4 400 must map to ErrNotFound, not ErrUnavailable — stale-if-error must not activate for a caller-side error")
}

func TestGetTenderACL_503ServiceUnavailable_ReturnsErrUnavailable(t *testing.T) {
	t.Parallel()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	client := orgmembership.New(srv.URL, time.Second, srv.URL, time.Second)
	_, err := client.GetTenderACL(context.Background(), "tenant-1", "tender-1", "user-1")

	assert.ErrorIs(t, err, domain.ErrUnavailable,
		"TAC-4 503 must map to ErrUnavailable so §7 stale-if-error can activate for a real dependency outage")
}

// §8.2.1 / Core TM-9: I-8 returns a suspended (or otherwise non-active) row
// with 200. The client turns anything but "active", a missing status
// included, into ErrNotFound, so the caller negative-caches and denies it
// like a 404 and never caches the member's roles.
func TestGetMemberships_NonActiveStatus_IsNotFound(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		body          string
		wantSuspended bool
	}{
		{`{"status":"suspended","roles":[{"role_id":"11111111-1111-1111-1111-111111111111","role_name":"tenant_admin","role_display_name":"Tenant Admin","requires_mfa":true}],"plan":"pro","subscription_status":"active"}`, true},
		{`{"status":"Suspended","roles":[],"plan":"pro","subscription_status":"active"}`, false},
		{`{"status":"ACTIVE","roles":[{"role_id":"11111111-1111-1111-1111-111111111111","role_name":"tenant_admin","role_display_name":"Tenant Admin","requires_mfa":true}],"plan":"pro","subscription_status":"active"}`, false},
		{`{"status":"left","roles":[],"plan":"pro","subscription_status":"active"}`, false},
		{`{"status":"left","roles":[],"plan":"pro","subscription_status":"suspended"}`, false},
		{`{"roles":[{"role_id":"11111111-1111-1111-1111-111111111111","role_name":"tenant_admin","role_display_name":"Tenant Admin","requires_mfa":true}],"plan":"pro","subscription_status":"active"}`, false},
	} {
		body := tc.body
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(body))
		}))
		client := orgmembership.New(srv.URL, time.Second, srv.URL, time.Second)
		m, _, err := client.GetMemberships(context.Background(), "tenant-1", "user-1")
		srv.Close()
		require.ErrorIs(t, err, domain.ErrNotFound, body)
		assert.Equal(t, tc.wantSuspended, errors.Is(err, domain.ErrMemberSuspended),
			"only status suspended carries ErrMemberSuspended (AE-51): %s", body)
		assert.Empty(t, m.Roles, body)
	}
}
