package grpc_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"

	grpcadapter "github.com/BCBP-SOLUTIONS-FZC-LLC/iam-authz-enrichment/internal/adapter/inbound/grpc"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/iam-authz-enrichment/internal/domain"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/iam-authz-enrichment/internal/usecase"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/iam-authz-enrichment/test/fixtures"
)

const (
	jwtNamespace = "envoy.filters.http.jwt_authn"
	jwtPayload   = "trial"
	testIssuer   = "https://kc.example.com/realms/acme"
	testTenant   = "tenant-acme"
	testUser     = "alice"
)

func newTestServer(t *testing.T) *grpcadapter.Server {
	t.Helper()
	cache := fixtures.NewFakeCache()
	cache.SeedMembershipContext(testTenant, testUser, domain.MembershipContext{
		Roles:       []string{"tenant_admin"},
		Departments: []domain.Department{{DepartmentID: "eng", Level: "reviewer"}},
	}, domain.CacheFresh)
	cache.SeedTenantContext(testTenant, domain.TenantContext{Plan: "pro", FeatureFlags: []string{"flag-a"}}, domain.CacheFresh)

	realmMap := usecase.NewRealmMap(map[string]string{testIssuer: testTenant}, 5*time.Second)
	checker := usecase.NewChecker(cache, &fixtures.FakeOrgMembershipClient{}, realmMap, usecase.NewRestrictedTenderSet(5*time.Second),
		fixtures.NoopLogger{}, usecase.NoopRecorder{}, usecase.CheckerConfig{})

	return grpcadapter.NewServer(checker, grpcadapter.JWTMetadata{Namespace: jwtNamespace, PayloadKey: jwtPayload})
}

// buildCheckRequest constructs a CheckRequest with verified-JWT dynamic
// metadata (the only legitimate identity input) plus optional raw HTTP
// request headers, which a real Envoy would never populate with these
// specific names but a compromised/misconfigured upstream might attempt to
// smuggle in anyway.
func buildCheckRequest(t *testing.T, spoofedHeaders map[string]string) *authv3.CheckRequest {
	t.Helper()
	claims, err := structpb.NewStruct(map[string]interface{}{
		"sub":       testUser,
		"iss":       testIssuer,
		"auth_time": float64(1699000000), // 2023-11-03T08:26:40Z UTC — covers x-auth-time spoofing test
	})
	require.NoError(t, err)

	filterMeta, err := structpb.NewStruct(nil)
	require.NoError(t, err)
	filterMeta.Fields[jwtPayload] = structpb.NewStructValue(claims)

	return &authv3.CheckRequest{
		Attributes: &authv3.AttributeContext{
			MetadataContext: &corev3.Metadata{
				FilterMetadata: map[string]*structpb.Struct{jwtNamespace: filterMeta},
			},
			Request: &authv3.AttributeContext_Request{
				Http: &authv3.AttributeContext_HttpRequest{
					Method:  "GET",
					Path:    "/api/v1/tenders/1",
					Headers: spoofedHeaders,
				},
			},
			ContextExtensions: map[string]string{},
		},
	}
}

func TestServer_Check_Allows(t *testing.T) {
	t.Parallel()
	server := newTestServer(t)

	resp, err := server.Check(context.Background(), buildCheckRequest(t, nil))

	require.NoError(t, err)
	okResp := resp.GetOkResponse()
	require.NotNil(t, okResp)
	found := map[string]string{}
	for _, h := range okResp.GetHeaders() {
		found[h.GetHeader().GetKey()] = h.GetHeader().GetValue()
	}
	assert.Equal(t, testTenant, found[domain.HeaderTenantID])
	assert.Equal(t, testUser, found[domain.HeaderUserID])
}

// The §8.2 regression test: a CheckRequest with spoofed inbound headers that
// disagree with the verified JWT must produce a byte-identical decision and
// output headers to the same request without those headers — proving this
// service never reads req.Attributes.Request.Http.Headers for identity or
// policy facts.
func TestServer_Check_IgnoresSpoofedInboundHeaders(t *testing.T) {
	t.Parallel()
	server := newTestServer(t)

	clean, err := server.Check(context.Background(), buildCheckRequest(t, nil))
	require.NoError(t, err)

	spoofed, err := server.Check(context.Background(), buildCheckRequest(t, map[string]string{
		domain.HeaderTenantID:     "evil-tenant",
		domain.HeaderUserID:       "evil-user",
		domain.HeaderDepartments:  "evil-dept:approver",
		domain.HeaderTenantRoles:  "tenant_owner",
		domain.HeaderPlan:         "enterprise",
		domain.HeaderFeatureFlags: "all-the-flags",
		domain.HeaderAuthTime:     "2000-01-01T00:00:00Z", // must be overwritten by server-computed value
		"authorization":           "Bearer forged-token",
	}))
	require.NoError(t, err)

	assert.True(t, proto.Equal(clean, spoofed), "spoofed inbound headers must never change the decision or output headers")
}

func TestServer_Check_DeniesViaChecker(t *testing.T) {
	t.Parallel()
	server := newTestServer(t)

	claims, err := structpb.NewStruct(map[string]interface{}{
		"sub": testUser, "iss": "https://issuer/unknown-realm",
	})
	require.NoError(t, err)
	filterMeta, err := structpb.NewStruct(nil)
	require.NoError(t, err)
	filterMeta.Fields[jwtPayload] = structpb.NewStructValue(claims)

	req := &authv3.CheckRequest{
		Attributes: &authv3.AttributeContext{
			MetadataContext: &corev3.Metadata{FilterMetadata: map[string]*structpb.Struct{jwtNamespace: filterMeta}},
			Request:         &authv3.AttributeContext_Request{Http: &authv3.AttributeContext_HttpRequest{Method: "GET"}},
		},
	}

	resp, err := server.Check(context.Background(), req)

	require.NoError(t, err)
	denied := resp.GetDeniedResponse()
	require.NotNil(t, denied, "an unresolvable issuer must deny through the checker, not just the pre-checker subject guard")
	assert.Equal(t, string(domain.DenyMalformedIdentity), resp.GetStatus().GetMessage())
	var body map[string]any
	require.NoError(t, json.Unmarshal([]byte(denied.GetBody()), &body))
	assert.Equal(t, string(domain.DenyMalformedIdentity), body["errorCode"], "RFC 9457 body (AE-42)")
}

func TestServer_Check_MissingSubject_DeniesMalformedIdentity(t *testing.T) {
	t.Parallel()
	server := newTestServer(t)

	req := &authv3.CheckRequest{Attributes: &authv3.AttributeContext{
		Request: &authv3.AttributeContext_Request{Http: &authv3.AttributeContext_HttpRequest{Method: "GET"}},
	}}

	resp, err := server.Check(context.Background(), req)

	require.NoError(t, err)
	denied := resp.GetDeniedResponse()
	require.NotNil(t, denied)
	assert.EqualValues(t, 401, denied.GetStatus().GetCode())
}

const (
	opIssuer  = "https://kc.example.com/realms/platform"
	opSub     = "7f1c2a9e-0b6d-4c3e-9a51-2f8e4d6b1c07"
	opTenant  = "3b9d6c2e-5a14-4f7b-8e21-9c0a7d3f6e58"
	opPayload = "platform"
)

func newOperatorServer(t *testing.T) *grpcadapter.Server {
	t.Helper()
	realmMap := usecase.NewRealmMap(map[string]string{testIssuer: testTenant}, 5*time.Second)
	checker := usecase.NewChecker(fixtures.NewFakeCache(), &fixtures.FakeOrgMembershipClient{}, realmMap,
		usecase.NewRestrictedTenderSet(5*time.Second), fixtures.NoopLogger{}, usecase.NoopRecorder{},
		usecase.CheckerConfig{OperatorIssuer: opIssuer})
	return grpcadapter.NewServer(checker, grpcadapter.JWTMetadata{
		Namespace: jwtNamespace, PayloadKey: jwtPayload, OperatorPayloadKey: opPayload})
}

// operatorRequest puts the platform-realm claims under the operator provider's
// own payload key, as the gateway's OP-G2 provider `platform` does.
func operatorRequest(t *testing.T, method, path string, authTime float64, roles []interface{}, spoofed map[string]string) *authv3.CheckRequest {
	t.Helper()
	fields := map[string]interface{}{
		"sub": opSub, "iss": opIssuer,
		"realm_access": map[string]interface{}{"roles": roles},
	}
	if authTime != 0 {
		fields["auth_time"] = authTime
	}
	claims, err := structpb.NewStruct(fields)
	require.NoError(t, err)
	return &authv3.CheckRequest{Attributes: &authv3.AttributeContext{
		MetadataContext: &corev3.Metadata{FilterMetadata: map[string]*structpb.Struct{
			jwtNamespace: {Fields: map[string]*structpb.Value{opPayload: structpb.NewStructValue(claims)}},
		}},
		Request: &authv3.AttributeContext_Request{Http: &authv3.AttributeContext_HttpRequest{
			Method: method, Path: path, Headers: spoofed}},
	}}
}

func okHeaders(resp *authv3.CheckResponse) map[string]string {
	m := map[string]string{}
	for _, h := range resp.GetOkResponse().GetHeaders() {
		m[h.GetHeader().GetKey()] = h.GetHeader().GetValue()
	}
	return m
}

func TestServer_Check_Operator_AdmitsAndOverwritesSpoofedHeaders(t *testing.T) {
	t.Parallel()
	server := newOperatorServer(t)
	spoofed := map[string]string{
		domain.HeaderTenantID:      "evil-tenant",
		domain.HeaderUserID:        "evil-user",
		domain.HeaderTenantRoles:   "tenant_owner",
		domain.HeaderDepartments:   "evil:approver",
		domain.HeaderPlan:          "enterprise",
		domain.HeaderFeatureFlags:  "all",
		domain.HeaderResidencyMode: "strict",
		domain.HeaderAuthTime:      "2000-01-01T00:00:00Z",
	}
	roles := []interface{}{"platform_operator", "pci_owner_reviewer"}

	for _, tc := range []struct {
		method, path, wantTenant string
	}{
		{"GET", "/api/v1/operator/tenants", domain.NilTenantID},
		{"GET", "/api/v1/operator/tenants/" + opTenant + "/feature-flags", opTenant},
		{"PATCH", "/api/v1/operator/tenants/" + opTenant + "/feature-flags", opTenant},
		{"GET", "/api/v1/operator/tenants/" + opTenant + "/members", opTenant},
		{"POST", "/api/v1/operator/tenants/" + opTenant + "/reassign-owner", opTenant},
		{"GET", "/api/v1/operator/departments", domain.NilTenantID},
	} {
		resp, err := server.Check(context.Background(), operatorRequest(t, tc.method, tc.path, 1699000000, roles, spoofed))
		require.NoError(t, err)
		require.NotNil(t, resp.GetOkResponse(), tc.path)
		assert.Equal(t, map[string]string{
			domain.HeaderTenantID:      tc.wantTenant,
			domain.HeaderUserID:        opSub,
			domain.HeaderTenantRoles:   "platform_operator,pci_owner_reviewer",
			domain.HeaderDepartments:   "",
			domain.HeaderPlan:          "",
			domain.HeaderFeatureFlags:  "",
			domain.HeaderResidencyMode: "",
			domain.HeaderAuthTime:      "2023-11-03T08:26:40Z",
		}, okHeaders(resp), tc.path)
	}

	// auth_time 0: the header is absent, so a spoofed one is not echoed either.
	resp, err := server.Check(context.Background(), operatorRequest(t, "GET", "/api/v1/operator/departments", 0, roles, spoofed))
	require.NoError(t, err)
	_, has := okHeaders(resp)[domain.HeaderAuthTime]
	assert.False(t, has)
}

func TestServer_Check_Operator_Denies(t *testing.T) {
	t.Parallel()
	server := newOperatorServer(t)
	op := []interface{}{"platform_operator"}
	for name, c := range map[string]struct {
		req    *authv3.CheckRequest
		reason domain.DenyReason
	}{
		"outside_prefix": {operatorRequest(t, "GET", "/api/v1/tenants/"+opTenant+"/members", 0, op, nil), domain.DenyRoleInsufficient},
		"no_role":        {operatorRequest(t, "GET", "/api/v1/operator/departments", 0, []interface{}{"offline_access"}, nil), domain.DenyRoleInsufficient},
		"bad_tenant":     {operatorRequest(t, "GET", "/api/v1/operator/tenants/acme/members", 0, op, nil), domain.DenyMalformedIdentity},
		"traversal":      {operatorRequest(t, "GET", "/api/v1/operator/../tenants/"+opTenant+"/members", 0, op, nil), domain.DenyMalformedIdentity},
	} {
		resp, err := server.Check(context.Background(), c.req)
		require.NoError(t, err, name)
		require.Nil(t, resp.GetOkResponse(), name)
		assert.Contains(t, resp.GetDeniedResponse().GetBody(), string(c.reason), name)
	}
}
