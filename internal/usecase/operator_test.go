package usecase_test

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/iam-authz-enrichment/internal/domain"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/iam-authz-enrichment/internal/domain/policy"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/iam-authz-enrichment/internal/usecase"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/iam-authz-enrichment/test/fixtures"
)

// CD-52 operator path (LLD §8.9).

const (
	operatorIssuer = "https://kc.example.com/realms/platform"
	operatorSub    = "7f1c2a9e-0b6d-4c3e-9a51-2f8e4d6b1c07"
	targetTenant   = "3b9d6c2e-5a14-4f7b-8e21-9c0a7d3f6e58"
)

type capturingLogger struct {
	mu    sync.Mutex
	infos []map[string]interface{}
}

func (l *capturingLogger) Debug(string, map[string]interface{}) {}
func (l *capturingLogger) Warn(string, map[string]interface{})  {}
func (l *capturingLogger) Error(string, map[string]interface{}) {}
func (l *capturingLogger) Info(msg string, fields map[string]interface{}) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if msg == "operator_access" {
		l.infos = append(l.infos, fields)
	}
}

func newOperatorChecker(org usecase.OrgMembershipClient, log usecase.Logger, operatorIssuerCfg string) *usecase.Checker {
	realmMap := usecase.NewRealmMap(map[string]string{dedicatedIssuer: tenant}, 5*time.Second)
	return usecase.NewChecker(fixtures.NewFakeCache(), org, realmMap, usecase.NewRestrictedTenderSet(5*time.Second),
		log, usecase.NoopRecorder{}, usecase.CheckerConfig{
			SharedRealmIssuer: sharedRealmIssuer,
			OperatorIssuer:    operatorIssuerCfg,
		})
}

func operatorInput(method, path string, roles ...string) usecase.CheckInput {
	return usecase.CheckInput{
		Claims:  usecase.Claims{Subject: operatorSub, Issuer: operatorIssuer, Roles: roles},
		Request: policy.RequestFacts{Method: method, Path: path},
	}
}

func TestOperator_TenantRoute_AllowedWithPathTenantAndRole(t *testing.T) {
	t.Parallel()
	org := &fixtures.FakeOrgMembershipClient{}
	log := &capturingLogger{}
	checker := newOperatorChecker(org, log, operatorIssuer)

	d := checker.Check(context.Background(),
		operatorInput("PUT", "/api/v1/operator/tenants/"+targetTenant+"/trial-profile?x=1", domain.PlatformOperatorRole, "offline_access"))

	require.True(t, d.Allow)
	assert.Equal(t, map[string]string{
		domain.HeaderTenantID:      targetTenant,
		domain.HeaderUserID:        operatorSub,
		domain.HeaderTenantRoles:   domain.PlatformOperatorRole + ",offline_access",
		domain.HeaderDepartments:   "",
		domain.HeaderPlan:          "",
		domain.HeaderFeatureFlags:  "",
		domain.HeaderResidencyMode: "",
	}, d.Headers, "all seven trusted headers set; all platform-realm roles forwarded in x-tenant-roles (A-10)")
	assert.Zero(t, org.MembershipCalls, "an operator is not a tenant member — no I-8 lookup")

	require.Len(t, log.infos, 1, "every operator decision is audit-logged")
	assert.Equal(t, operatorSub, log.infos[0]["operator_sub"])
	assert.Equal(t, targetTenant, log.infos[0]["tenant"])
	assert.Equal(t, "/api/v1/operator/tenants/"+targetTenant+"/trial-profile", log.infos[0]["path"], "query string not logged")
}

func TestOperator_RouteWithoutTenant_GetsNilTenant(t *testing.T) {
	t.Parallel()
	checker := newOperatorChecker(&fixtures.FakeOrgMembershipClient{}, fixtures.NoopLogger{}, operatorIssuer)

	for _, path := range []string{
		"/api/v1/operator/billing/reconciliation-runs",
		"/api/v1/operator/plans/pro",
		"/api/v1/operator/tenants",
	} {
		d := checker.Check(context.Background(), operatorInput("POST", path, domain.PlatformOperatorRole))
		require.True(t, d.Allow, path)
		assert.Equal(t, domain.NilTenantID, d.Headers[domain.HeaderTenantID], path)
	}
}

func TestOperator_DeniedOutsideOperatorRoutes(t *testing.T) {
	t.Parallel()
	log := &capturingLogger{}
	checker := newOperatorChecker(&fixtures.FakeOrgMembershipClient{}, log, operatorIssuer)

	for _, path := range []string{
		"/api/v1/tenants/" + targetTenant + "/members",
		"/api/v1/internal/tenants/" + targetTenant + "/seat-usage",
		"/api/v1/operatorX/tenants/" + targetTenant,
		"/api/v1/operator",
	} {
		d := checker.Check(context.Background(), operatorInput("GET", path, domain.PlatformOperatorRole))
		assert.False(t, d.Allow, path)
		assert.Equal(t, domain.DenyRoleInsufficient, d.Reason, path)
	}
	assert.Len(t, log.infos, 4, "denials are audit-logged too")
	assert.Equal(t, string(domain.DenyRoleInsufficient), log.infos[0]["reason"])
}

func TestOperator_WithoutPlatformOperatorRole_Denied(t *testing.T) {
	t.Parallel()
	checker := newOperatorChecker(&fixtures.FakeOrgMembershipClient{}, fixtures.NoopLogger{}, operatorIssuer)

	for name, roles := range map[string][]string{
		"no_roles":   nil,
		"other_role": {"commercial_trial_manager", "offline_access"},
	} {
		d := checker.Check(context.Background(), operatorInput("PUT", "/api/v1/operator/tenants/"+targetTenant+"/trial-profile", roles...))
		assert.False(t, d.Allow, name)
		assert.Equal(t, domain.DenyRoleInsufficient, d.Reason, name)
	}
}

func TestOperator_MalformedSubjectOrTenantSegment_Denied(t *testing.T) {
	t.Parallel()
	checker := newOperatorChecker(&fixtures.FakeOrgMembershipClient{}, fixtures.NoopLogger{}, operatorIssuer)

	in := operatorInput("GET", "/api/v1/operator/tenants/"+targetTenant+"/entitlements", domain.PlatformOperatorRole)
	in.Claims.Subject = "not-a-uuid"
	assert.Equal(t, domain.DenyMalformedIdentity, checker.Check(context.Background(), in).Reason)

	for _, seg := range []string{"acme", "", domain.NilTenantID} {
		d := checker.Check(context.Background(), operatorInput("GET", "/api/v1/operator/tenants/"+seg+"/entitlements", domain.PlatformOperatorRole))
		assert.Equal(t, domain.DenyMalformedIdentity, d.Reason, "tenant segment %q", seg)
	}
}

// A tenant token on an operator route gains nothing: only the operator path
// ever injects platform_operator, and a tenant token never takes it — even
// if the token itself claims the role.
func TestOperator_TenantTokenOnOperatorRoute_NeverGetsOperatorRole(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.SeedMembershipContext(tenant, user, domain.MembershipContext{Roles: []string{"tenant_admin"}}, domain.CacheFresh)
	cache.SeedTenantContext(tenant, domain.TenantContext{Plan: "pro", ResidencyMode: "standard"}, domain.CacheFresh)
	checker := usecase.NewChecker(cache, &fixtures.FakeOrgMembershipClient{},
		usecase.NewRealmMap(map[string]string{dedicatedIssuer: tenant}, 5*time.Second),
		usecase.NewRestrictedTenderSet(5*time.Second), fixtures.NoopLogger{}, usecase.NoopRecorder{},
		usecase.CheckerConfig{SharedRealmIssuer: sharedRealmIssuer, OperatorIssuer: operatorIssuer})

	d := checker.Check(context.Background(), usecase.CheckInput{
		Claims:  usecase.Claims{Subject: user, Issuer: dedicatedIssuer, Roles: []string{domain.PlatformOperatorRole}},
		Request: policy.RequestFacts{Method: "PUT", Path: "/api/v1/operator/tenants/" + targetTenant + "/trial-profile"},
	})
	if d.Allow {
		assert.NotContains(t, d.Headers[domain.HeaderTenantRoles], domain.PlatformOperatorRole)
		assert.Equal(t, tenant, d.Headers[domain.HeaderTenantID], "tenant token keeps its own tenant, not the path's")
	}
}

// AE-TND-F1 / §16 AE-49: operator tokens must inject x-auth-time the same way
// tenant tokens do so downstream services (e.g. Tender Service reading
// mfa_verified_at) receive a consistent header on both paths.

func TestOperator_AuthTime_NonZero_HeaderInjected(t *testing.T) {
	t.Parallel()
	checker := newOperatorChecker(&fixtures.FakeOrgMembershipClient{}, fixtures.NoopLogger{}, operatorIssuer)

	const authTime int64 = 1699000000
	in := usecase.CheckInput{
		Claims: usecase.Claims{
			Subject:  operatorSub,
			Issuer:   operatorIssuer,
			Roles:    []string{domain.PlatformOperatorRole},
			AuthTime: authTime,
		},
		Request: policy.RequestFacts{Method: "GET", Path: "/api/v1/operator/tenants/" + targetTenant + "/entitlements"},
	}
	d := checker.Check(context.Background(), in)

	require.True(t, d.Allow)
	want := time.Unix(authTime, 0).UTC().Format(time.RFC3339)
	assert.Equal(t, want, d.Headers[domain.HeaderAuthTime],
		"x-auth-time must be injected as RFC 3339 UTC for operator tokens with non-zero auth_time (AE-TND-F1)")
}

// OP-5 (LLD §8.9, AE-53): the operator path has no MFA-freshness gate. A stale
// auth_time is allowed and forwarded; no I-14 call is made. If an owner-approved
// window is added (LLD §8.9.2), this test must change with it.
func TestOperator_StaleAuthTime_NotGated(t *testing.T) {
	t.Parallel()
	checker := newOperatorChecker(&fixtures.FakeOrgMembershipClient{}, fixtures.NoopLogger{}, operatorIssuer)

	const staleAuthTime int64 = 1000000000 // years old
	in := usecase.CheckInput{
		Claims: usecase.Claims{
			Subject:  operatorSub,
			Issuer:   operatorIssuer,
			Roles:    []string{domain.PlatformOperatorRole},
			AuthTime: staleAuthTime,
		},
		Request: policy.RequestFacts{Method: "PATCH", Path: "/api/v1/operator/tenants/" + targetTenant + "/entitlement-overrides/x"},
	}
	d := checker.Check(context.Background(), in)

	require.True(t, d.Allow, "operator mutations are not freshness-gated (OP-5, LLD §8.9.2): if an owner-approved window (OPERATOR_MFA_FRESHNESS_SECONDS, option B) was added, update this test and LLD §8.9.2 together; otherwise a stale auth_time started being refused by mistake")
	assert.Equal(t, time.Unix(staleAuthTime, 0).UTC().Format(time.RFC3339), d.Headers[domain.HeaderAuthTime])
}

func TestOperator_AuthTime_Zero_HeaderAbsent(t *testing.T) {
	t.Parallel()
	checker := newOperatorChecker(&fixtures.FakeOrgMembershipClient{}, fixtures.NoopLogger{}, operatorIssuer)

	in := usecase.CheckInput{
		Claims: usecase.Claims{
			Subject:  operatorSub,
			Issuer:   operatorIssuer,
			Roles:    []string{domain.PlatformOperatorRole},
			AuthTime: 0,
		},
		Request: policy.RequestFacts{Method: "GET", Path: "/api/v1/operator/tenants/" + targetTenant + "/entitlements"},
	}
	d := checker.Check(context.Background(), in)

	require.True(t, d.Allow)
	_, hasAuthTime := d.Headers[domain.HeaderAuthTime]
	assert.False(t, hasAuthTime, "x-auth-time must be absent when auth_time is zero")
}

func TestOperator_PathDisabled_OperatorTokenDeniedAsBefore(t *testing.T) {
	t.Parallel()
	checker := newOperatorChecker(&fixtures.FakeOrgMembershipClient{}, fixtures.NoopLogger{}, "")

	d := checker.Check(context.Background(), operatorInput("GET", "/api/v1/operator/plans", domain.PlatformOperatorRole))
	assert.False(t, d.Allow)
	assert.Equal(t, domain.DenyMalformedIdentity, d.Reason)
}

// billingOperatorRoutes are Commercial Billing's operator routes B-O1..B-O19
// (Billing LLD §5.3; BL-OQ-9, B-O16 BL-OQ-25, B-O17 BL-OQ-26, B-O18 BL-OQ-31,
// B-O19 AZ-2). AuthZ admits the whole /api/v1/operator/ prefix, so no route list
// exists here: these tests pin that every Billing path is admitted with the right
// tenant header and refused without the role.
var billingOperatorRoutes = []struct {
	id, method, path string
	tenantInPath     bool
}{
	{"B-O1", "POST", "/api/v1/operator/tenants/" + targetTenant + "/conversions", true},
	{"B-O2", "POST", "/api/v1/operator/tenants/" + targetTenant + "/adjustments", true},
	{"B-O3", "POST", "/api/v1/operator/tenants/" + targetTenant + "/refunds", true},
	{"B-O4", "GET", "/api/v1/operator/tenants/" + targetTenant + "/invoices", true},
	{"B-O5", "POST", "/api/v1/operator/billing/reconciliation-runs", false},
	{"B-O6", "GET", "/api/v1/operator/billing/reconciliation-runs/0193a8f0-1c2d-7e3f-9a4b-5c6d7e8f9a0b", false},
	{"B-O7", "GET", "/api/v1/operator/tenants/" + targetTenant + "/subscription", true},
	{"B-O8", "POST", "/api/v1/operator/tenants/" + targetTenant + "/conversion-reversals", true},
	{"B-O9", "POST", "/api/v1/operator/tenants/" + targetTenant + "/conversion-sagas/0193a8f0-1c2d-7e3f-9a4b-5c6d7e8f9a0c/actions", true},
	{"B-O10", "PUT", "/api/v1/operator/tenants/" + targetTenant + "/collection-pause", true},
	{"B-O11", "POST", "/api/v1/operator/billing/plan-prices", false},
	{"B-O12", "POST", "/api/v1/operator/billing/token-packs", false},
	{"B-O13", "POST", "/api/v1/operator/billing/webhook-events/stripe/evt_1QabcDEF/replay", false},
	{"B-O14", "POST", "/api/v1/operator/billing/provider-certifications", false},
	{"B-O15", "POST", "/api/v1/operator/billing/provider-certifications/0193a8f0-1c2d-7e3f-9a4b-5c6d7e8f9a0d/revoke", false},
	{"B-O16", "POST", "/api/v1/operator/tenants/" + targetTenant + "/invoices/0193a8f0-1c2d-7e3f-9a4b-5c6d7e8f9a0e/disposition", true},
	{"B-O17", "POST", "/api/v1/operator/billing/provider-certifications/0193a8f0-1c2d-7e3f-9a4b-5c6d7e8f9a0d/review", false},
	{"B-O18", "PUT", "/api/v1/operator/tenants/" + targetTenant + "/trial-addon-cap", true},
	{"B-O19", "GET", "/api/v1/operator/billing/reports/trial-addons?month=2026-11", false},
}

func TestOperator_BillingRoutes_AllowedWithRole(t *testing.T) {
	t.Parallel()
	checker := newOperatorChecker(&fixtures.FakeOrgMembershipClient{}, fixtures.NoopLogger{}, operatorIssuer)
	for _, r := range billingOperatorRoutes {
		d := checker.Check(context.Background(), operatorInput(r.method, r.path, domain.PlatformOperatorRole))
		require.True(t, d.Allow, "%s %s %s: %s", r.id, r.method, r.path, d.Reason)
		want := domain.NilTenantID
		if r.tenantInPath {
			want = targetTenant
		}
		assert.Equal(t, want, d.Headers[domain.HeaderTenantID], r.id)
		assert.Equal(t, operatorSub, d.Headers[domain.HeaderUserID], r.id)
		assert.Equal(t, domain.PlatformOperatorRole, d.Headers[domain.HeaderTenantRoles], r.id)
	}
}

func TestOperator_BillingRoutes_DeniedWithoutRole(t *testing.T) {
	t.Parallel()
	checker := newOperatorChecker(&fixtures.FakeOrgMembershipClient{}, fixtures.NoopLogger{}, operatorIssuer)
	for _, r := range billingOperatorRoutes {
		d := checker.Check(context.Background(), operatorInput(r.method, r.path, "commercial_trial_manager"))
		assert.False(t, d.Allow, r.id)
		assert.Equal(t, domain.DenyRoleInsufficient, d.Reason, r.id)
	}
}

func TestOperator_BillingTenantRoutes_MalformedTenantDenied(t *testing.T) {
	t.Parallel()
	checker := newOperatorChecker(&fixtures.FakeOrgMembershipClient{}, fixtures.NoopLogger{}, operatorIssuer)
	for _, r := range billingOperatorRoutes {
		if !r.tenantInPath {
			continue
		}
		path := strings.Replace(r.path, targetTenant, "acme", 1)
		d := checker.Check(context.Background(), operatorInput(r.method, path, domain.PlatformOperatorRole))
		assert.False(t, d.Allow, r.id)
		assert.Equal(t, domain.DenyMalformedIdentity, d.Reason, r.id)
	}
}

// usageMeteringOperatorRoutes are Commercial Usage & Metering's operator routes
// UM-O1..UM-O7 (Usage & Metering LLD 0.2 §5.3; UM-OQ-9). UM-O1 and UM-O2 are in
// the HLD §11.4 catalogue; UM-O3..UM-O7 were added by that LLD. Like Billing's,
// they sit under the admitted /api/v1/operator/ prefix, so these tests pin the
// tenant header and the role check rather than a route list.
var usageMeteringOperatorRoutes = []struct {
	id, method, path string
	tenantInPath     bool
}{
	{"UM-O1", "GET", "/api/v1/operator/tenants/" + targetTenant + "/usage?month=2026-10", true},
	{"UM-O2", "POST", "/api/v1/operator/usage/reconciliation-runs", false},
	{"UM-O3", "GET", "/api/v1/operator/usage/reconciliation-runs/0193a8f0-1c2d-7e3f-9a4b-5c6d7e8f9a0b", false},
	{"UM-O4", "POST", "/api/v1/operator/tenants/" + targetTenant + "/usage/corrections", true},
	{"UM-O5", "POST", "/api/v1/operator/tenants/" + targetTenant + "/usage/limit-sync", true},
	{"UM-O6", "GET", "/api/v1/operator/usage/reports/trial-usage?month=2026-10", false},
	{"UM-O7", "GET", "/api/v1/operator/usage/sync-drift", false},
}

func TestOperator_UsageMeteringRoutes_AllowedWithRole(t *testing.T) {
	t.Parallel()
	checker := newOperatorChecker(&fixtures.FakeOrgMembershipClient{}, fixtures.NoopLogger{}, operatorIssuer)
	for _, r := range usageMeteringOperatorRoutes {
		d := checker.Check(context.Background(), operatorInput(r.method, r.path, domain.PlatformOperatorRole))
		require.True(t, d.Allow, "%s %s %s: %s", r.id, r.method, r.path, d.Reason)
		want := domain.NilTenantID
		if r.tenantInPath {
			want = targetTenant
		}
		assert.Equal(t, want, d.Headers[domain.HeaderTenantID], r.id)
		assert.Equal(t, operatorSub, d.Headers[domain.HeaderUserID], r.id)
		assert.Equal(t, domain.PlatformOperatorRole, d.Headers[domain.HeaderTenantRoles], r.id)
	}
}

func TestOperator_UsageMeteringRoutes_DeniedWithoutRole(t *testing.T) {
	t.Parallel()
	checker := newOperatorChecker(&fixtures.FakeOrgMembershipClient{}, fixtures.NoopLogger{}, operatorIssuer)
	for _, r := range usageMeteringOperatorRoutes {
		d := checker.Check(context.Background(), operatorInput(r.method, r.path, "commercial_trial_manager"))
		assert.False(t, d.Allow, r.id)
		assert.Equal(t, domain.DenyRoleInsufficient, d.Reason, r.id)
	}
}

func TestOperator_UsageMeteringTenantRoutes_MalformedTenantDenied(t *testing.T) {
	t.Parallel()
	checker := newOperatorChecker(&fixtures.FakeOrgMembershipClient{}, fixtures.NoopLogger{}, operatorIssuer)
	for _, r := range usageMeteringOperatorRoutes {
		if !r.tenantInPath {
			continue
		}
		path := strings.Replace(r.path, targetTenant, "acme", 1)
		d := checker.Check(context.Background(), operatorInput(r.method, path, domain.PlatformOperatorRole))
		assert.False(t, d.Allow, r.id)
		assert.Equal(t, domain.DenyMalformedIdentity, d.Reason, r.id)
	}
}

// BL-OQ-31 / B-O18: PUT /api/v1/operator/tenants/:id/trial-addon-cap gets the
// path tenant and every platform-realm role, as Keycloak issues them.
func TestOperator_TrialAddonCap_TenantAndAllRoles(t *testing.T) {
	t.Parallel()
	checker := newOperatorChecker(&fixtures.FakeOrgMembershipClient{}, fixtures.NoopLogger{}, operatorIssuer)

	d := checker.Check(context.Background(),
		operatorInput("PUT", "/api/v1/operator/tenants/"+targetTenant+"/trial-addon-cap",
			"default-roles-bcbp-platform", "offline_access", "uma_authorization", domain.PlatformOperatorRole))
	require.True(t, d.Allow, d.Reason)
	assert.Equal(t, targetTenant, d.Headers[domain.HeaderTenantID])
	assert.Equal(t, operatorSub, d.Headers[domain.HeaderUserID])
	assert.Equal(t, "default-roles-bcbp-platform,offline_access,uma_authorization,platform_operator", d.Headers[domain.HeaderTenantRoles])
}

// A-10 (a) BL-OQ-26: all platform-realm roles are forwarded in x-tenant-roles so
// downstream services (e.g. Billing) can gate on pci_owner_reviewer themselves.
func TestOperator_AllPlatformRolesForwardedInTenantRoles(t *testing.T) {
	t.Parallel()
	checker := newOperatorChecker(&fixtures.FakeOrgMembershipClient{}, fixtures.NoopLogger{}, operatorIssuer)

	d := checker.Check(context.Background(),
		operatorInput("POST", "/api/v1/operator/billing/provider-certifications/d3e5f7a9-2b4c-6d8e-0f1a-3b5c7d9e1f2a/review",
			domain.PlatformOperatorRole, "pci_owner_reviewer"))
	require.True(t, d.Allow)
	assert.Equal(t, domain.PlatformOperatorRole+",pci_owner_reviewer", d.Headers[domain.HeaderTenantRoles],
		"pci_owner_reviewer must appear in x-tenant-roles alongside platform_operator")
	assert.Equal(t, domain.NilTenantID, d.Headers[domain.HeaderTenantID])
}

// A-10 (b) BL-OQ-26 / B-O17: POST /api/v1/operator/billing/provider-certifications/:id/review
// No tenant UUID in path → x-tenant-id = nil UUID; Billing gates on pci_owner_reviewer itself.
func TestOperator_ProviderCertificationReviewRoute_AllowAndDeny(t *testing.T) {
	t.Parallel()
	const certID = "d3e5f7a9-2b4c-6d8e-0f1a-3b5c7d9e1f2a"
	checker := newOperatorChecker(&fixtures.FakeOrgMembershipClient{}, fixtures.NoopLogger{}, operatorIssuer)

	path := "/api/v1/operator/billing/provider-certifications/" + certID + "/review"

	d := checker.Check(context.Background(), operatorInput("POST", path, domain.PlatformOperatorRole, "pci_owner_reviewer"))
	require.True(t, d.Allow, "platform_operator + pci_owner_reviewer must be allowed")
	assert.Equal(t, domain.NilTenantID, d.Headers[domain.HeaderTenantID], "no tenant in path → nil UUID")
	assert.Equal(t, domain.PlatformOperatorRole+",pci_owner_reviewer", d.Headers[domain.HeaderTenantRoles])

	d = checker.Check(context.Background(), operatorInput("POST", path))
	assert.False(t, d.Allow, "missing platform_operator must be denied")
	assert.Equal(t, domain.DenyRoleInsufficient, d.Reason)
}

// A-9 (a) BL-OQ-25 / B-O16: POST /api/v1/operator/tenants/:id/invoices/:invoice_id/disposition
// The tenant UUID is in the path; the invoice segment is opaque to AuthZ.
func TestOperator_InvoiceDispositionRoute_AllowAndDeny(t *testing.T) {
	t.Parallel()
	const invoiceID = "c2d4e6f8-1a3b-4c5d-9e0f-2a4b6c8d0e1f"
	checker := newOperatorChecker(&fixtures.FakeOrgMembershipClient{}, fixtures.NoopLogger{}, operatorIssuer)

	path := "/api/v1/operator/tenants/" + targetTenant + "/invoices/" + invoiceID + "/disposition"

	d := checker.Check(context.Background(), operatorInput("POST", path, domain.PlatformOperatorRole))
	require.True(t, d.Allow, "platform_operator + valid tenant UUID must be allowed")
	assert.Equal(t, targetTenant, d.Headers[domain.HeaderTenantID], "tenant UUID extracted from path")

	d = checker.Check(context.Background(), operatorInput("POST", path))
	assert.False(t, d.Allow, "missing platform_operator role must be denied")
	assert.Equal(t, domain.DenyRoleInsufficient, d.Reason)

	d = checker.Check(context.Background(),
		operatorInput("POST", "/api/v1/operator/tenants/not-a-uuid/invoices/"+invoiceID+"/disposition", domain.PlatformOperatorRole))
	assert.False(t, d.Allow, "malformed tenant UUID must be denied")
	assert.Equal(t, domain.DenyMalformedIdentity, d.Reason)
}

// The console's routes (O-8 tenant list, O-9 feature-flag read, O-10 members,
// CAT-6a departments, O-4 PATCH, O-7 reassign-owner). The prefix is the only
// allow-list, so this pins the injected headers for each shape.
var consoleOperatorRoutes = []struct {
	name, method, path string
	tenantInPath       bool
}{
	{"O-8 list tenants", "GET", "/api/v1/operator/tenants", false},
	{"O-8 list tenants with query", "GET", "/api/v1/operator/tenants?q=acme&limit=20", false},
	{"O-9 read flags", "GET", "/api/v1/operator/tenants/" + targetTenant + "/feature-flags", true},
	{"O-4 replace flags", "PATCH", "/api/v1/operator/tenants/" + targetTenant + "/feature-flags", true},
	{"O-10 members", "GET", "/api/v1/operator/tenants/" + targetTenant + "/members", true},
	{"O-7 reassign owner", "POST", "/api/v1/operator/tenants/" + targetTenant + "/reassign-owner", true},
	{"CAT-6a departments", "GET", "/api/v1/operator/departments", false},
}

func TestOperator_ConsoleRoutes_AdmitWithExactHeaders(t *testing.T) {
	t.Parallel()
	checker := newOperatorChecker(&fixtures.FakeOrgMembershipClient{}, fixtures.NoopLogger{}, operatorIssuer)
	const authTime int64 = 1699000000

	for _, r := range consoleOperatorRoutes {
		for _, withAuthTime := range []bool{true, false} {
			in := operatorInput(r.method, r.path, domain.PlatformOperatorRole, "pci_owner_reviewer")
			if withAuthTime {
				in.Claims.AuthTime = authTime
			}
			d := checker.Check(context.Background(), in)
			require.True(t, d.Allow, r.name)

			wantTenant := domain.NilTenantID
			if r.tenantInPath {
				wantTenant = targetTenant
			}
			want := map[string]string{
				domain.HeaderTenantID:      wantTenant,
				domain.HeaderUserID:        operatorSub,
				domain.HeaderTenantRoles:   "platform_operator,pci_owner_reviewer",
				domain.HeaderDepartments:   "",
				domain.HeaderPlan:          "",
				domain.HeaderFeatureFlags:  "",
				domain.HeaderResidencyMode: "",
			}
			if withAuthTime {
				want[domain.HeaderAuthTime] = time.Unix(authTime, 0).UTC().Format(time.RFC3339)
			}
			assert.Equal(t, want, d.Headers, "%s (auth_time=%v)", r.name, withAuthTime)
		}
	}
}

func TestOperator_ConsoleRoutes_DeniedWithoutRole(t *testing.T) {
	t.Parallel()
	checker := newOperatorChecker(&fixtures.FakeOrgMembershipClient{}, fixtures.NoopLogger{}, operatorIssuer)
	for _, r := range consoleOperatorRoutes {
		d := checker.Check(context.Background(), operatorInput(r.method, r.path, "offline_access"))
		assert.False(t, d.Allow, r.name)
		assert.Equal(t, domain.DenyRoleInsufficient, d.Reason, r.name)
	}
}

// OP-2: the prefix check must not be bypassable by a path that a downstream
// service would resolve elsewhere.
func TestOperator_NonCanonicalPaths_Denied(t *testing.T) {
	t.Parallel()
	checker := newOperatorChecker(&fixtures.FakeOrgMembershipClient{}, fixtures.NoopLogger{}, operatorIssuer)
	// Outside the prefix as written: refused as not an operator route.
	for _, path := range []string{
		"//api/v1/operator/departments",
		"/api/v1//operator/departments",
		"/API/V1/OPERATOR/departments",
	} {
		d := checker.Check(context.Background(), operatorInput("GET", path, domain.PlatformOperatorRole))
		assert.False(t, d.Allow, path)
		assert.Equal(t, domain.DenyRoleInsufficient, d.Reason, path)
	}
	// Inside the prefix but not canonical: malformed identity.
	for _, path := range []string{
		"/api/v1/operator/../tenants/" + targetTenant + "/members",
		"/api/v1/operator/tenants/" + targetTenant + "/../../../tenants/x",
		"/api/v1/operator/./departments",
		"/api/v1/operator//departments",
		"/api/v1/operator/%2e%2e/tenants/" + targetTenant + "/members",
		"/api/v1/operator/%2E%2E/tenants",
		"/api/v1/operator/tenants%2Fx",
		"/api/v1/operator/tenants%5Cx",
		`/api/v1/operator/tenants\x`,
	} {
		d := checker.Check(context.Background(), operatorInput("GET", path, domain.PlatformOperatorRole))
		assert.False(t, d.Allow, path)
		assert.Equal(t, domain.DenyMalformedIdentity, d.Reason, path)
	}
	// A trailing slash and the bare prefix stay admitted.
	for _, path := range []string{"/api/v1/operator/departments/", "/api/v1/operator/"} {
		assert.True(t, checker.Check(context.Background(),
			operatorInput("GET", path, domain.PlatformOperatorRole)).Allow, path)
	}
}

// A tenant-realm token (shared or dedicated) never becomes an operator: on an
// operator route it is decided by the tenant chain, which has no rule that
// admits /api/v1/operator/*, whether or not it carries the role claim.
func TestOperator_TenantRealmToken_NeverAdmittedOnOperatorRoute(t *testing.T) {
	t.Parallel()
	cache := fixtures.NewFakeCache()
	cache.SeedMembershipContext(tenant, user, domain.MembershipContext{Roles: []string{"tenant_admin", "tenant_owner"}}, domain.CacheFresh)
	cache.SeedTenantContext(tenant, domain.TenantContext{Plan: "pro", ResidencyMode: "standard"}, domain.CacheFresh)
	checker := usecase.NewChecker(cache, &fixtures.FakeOrgMembershipClient{},
		usecase.NewRealmMap(map[string]string{dedicatedIssuer: tenant}, 5*time.Second),
		usecase.NewRestrictedTenderSet(5*time.Second), fixtures.NoopLogger{}, usecase.NoopRecorder{},
		usecase.CheckerConfig{SharedRealmIssuer: sharedRealmIssuer, OperatorIssuer: operatorIssuer})

	for name, roles := range map[string][]string{
		"no_operator_role":     nil,
		"claims_platform_role": {domain.PlatformOperatorRole},
		"claims_all_operator":  {domain.PlatformOperatorRole, "pci_owner_reviewer"},
	} {
		for _, path := range []string{"/api/v1/operator/tenants", "/api/v1/operator/tenants/" + tenant + "/feature-flags", "/api/v1/operator/departments"} {
			d := checker.Check(context.Background(), usecase.CheckInput{
				Claims:  usecase.Claims{Subject: user, Issuer: dedicatedIssuer, Roles: roles},
				Request: policy.RequestFacts{Method: "GET", Path: path},
			})
			if d.Allow {
				assert.NotContains(t, d.Headers[domain.HeaderTenantRoles], domain.PlatformOperatorRole, "%s %s", name, path)
				assert.Equal(t, tenant, d.Headers[domain.HeaderTenantID], "%s %s: tenant token keeps its own tenant", name, path)
			}
		}
	}
}

// An operator-realm issuer must not leak into the shared-realm path: a token
// from an unknown issuer stays DENY_MALFORMED_IDENTITY, never an operator.
func TestOperator_UnknownIssuer_NotOperator(t *testing.T) {
	t.Parallel()
	checker := newOperatorChecker(&fixtures.FakeOrgMembershipClient{}, fixtures.NoopLogger{}, operatorIssuer)
	in := operatorInput("GET", "/api/v1/operator/departments", domain.PlatformOperatorRole)
	in.Claims.Issuer = operatorIssuer + "/"
	d := checker.Check(context.Background(), in)
	assert.False(t, d.Allow)
}
