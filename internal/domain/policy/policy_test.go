package policy_test

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/iam-authz-enrichment/internal/domain"
	"github.com/BCBP-SOLUTIONS-FZC-LLC/iam-authz-enrichment/internal/domain/policy"
)

func TestEvaluateBase_EditTenderSection(t *testing.T) {
	t.Parallel()
	membership := domain.NewMembershipContext()

	assert.True(t, policy.EvaluateBase(policy.Input{
		Subject:    "alice",
		Membership: membership,
		Request:    policy.RequestFacts{Action: policy.ActionEditTenderSection, AssigneeUserID: "alice"},
	}), "current assignee may edit the section")

	assert.False(t, policy.EvaluateBase(policy.Input{
		Subject:    "alice",
		Membership: membership,
		Request:    policy.RequestFacts{Action: policy.ActionEditTenderSection, AssigneeUserID: "bob"},
	}), "non-assignee may not edit the section")

	assert.False(t, policy.EvaluateBase(policy.Input{
		Subject:    "alice",
		Membership: membership,
		Request:    policy.RequestFacts{Action: policy.ActionEditTenderSection, AssigneeUserID: ""},
	}), "no assignee on record must not default-allow")
}

func TestEvaluateBase_OverrideWorkflowAssignee(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		roles []string
		want  bool
	}{
		{"tender_admin allowed", []string{"tender_admin"}, true},
		{"tenant_admin allowed (AE-50)", []string{"tenant_admin"}, true},
		{"tenant_owner allowed (AE-50)", []string{"tenant_owner"}, true},
		{"reviewer insufficient", []string{"reviewer"}, false},
		{"no roles insufficient", nil, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			m := domain.NewMembershipContext()
			m.Roles = c.roles
			got := policy.EvaluateBase(policy.Input{
				Membership: m,
				Request:    policy.RequestFacts{Action: policy.ActionOverrideWorkflowAssignee},
			})
			assert.Equal(t, c.want, got)
		})
	}
}

func TestEvaluateBase_ManageDepartmentMemberships(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		roles []string
		want  bool
	}{
		{"tenant_admin allowed", []string{"tenant_admin"}, true},
		{"tenant_owner allowed", []string{"tenant_owner"}, true},
		{"tender_admin insufficient", []string{"tender_admin"}, false},
		{"no roles insufficient", nil, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			m := domain.NewMembershipContext()
			m.Roles = c.roles
			got := policy.EvaluateBase(policy.Input{
				Membership: m,
				Request:    policy.RequestFacts{Action: policy.ActionManageDepartmentMemberships},
			})
			assert.Equal(t, c.want, got)
		})
	}
}

func TestEvaluateBase_ActionGeneric_AlwaysAllows(t *testing.T) {
	t.Parallel()
	assert.True(t, policy.EvaluateBase(policy.Input{
		Membership: domain.NewMembershipContext(),
		Request:    policy.RequestFacts{Action: policy.ActionGeneric},
	}))
}

func TestEvaluateBase_UnrecognizedAction_DefaultsToAllow(t *testing.T) {
	t.Parallel()
	assert.True(t, policy.EvaluateBase(policy.Input{
		Membership: domain.NewMembershipContext(),
		Request:    policy.RequestFacts{Action: policy.Action("some_future_action_this_code_does_not_know_about")},
	}), "an action this service doesn't recognize must fall back to the same unconditional allow as ActionGeneric")
}

func TestViolatesReadOnly(t *testing.T) {
	t.Parallel()
	assert.True(t, policy.ViolatesReadOnly(true, true), "mutation against read-only tenant must be denied")
	assert.False(t, policy.ViolatesReadOnly(true, false), "read methods are never affected")
	assert.False(t, policy.ViolatesReadOnly(false, true), "non-read-only tenant is never affected")
	assert.False(t, policy.ViolatesReadOnly(false, false))
}

// AE-52 / Billing hand-off AZ-1: only B-P14, on the token's own tenant, is
// exempt from the read-only gate; every near miss fails closed.
func TestReadOnlyExempt(t *testing.T) {
	t.Parallel()
	const tenant = "11111111-1111-1111-1111-111111111111"
	const other = "22222222-2222-2222-2222-222222222222"
	reactivate := "/api/v1/tenants/" + tenant + "/subscription/reactivate"
	cases := []struct {
		name, method, path, tenant string
		want                       bool
	}{
		{"B-P14 on own tenant", "POST", reactivate, tenant, true},
		{"query string ignored", "POST", reactivate + "?x=1", tenant, true},
		{"another tenant's path", "POST", "/api/v1/tenants/" + other + "/subscription/reactivate", tenant, false},
		{"PUT not exempt", "PUT", reactivate, tenant, false},
		{"DELETE not exempt", "DELETE", reactivate, tenant, false},
		{"trailing slash", "POST", reactivate + "/", tenant, false},
		{"deeper path", "POST", reactivate + "/extra", tenant, false},
		{"upper-case tenant", "POST", "/api/v1/tenants/" + strings.ToUpper("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa") + "/subscription/reactivate", "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", false},
		{"other subscription route", "POST", "/api/v1/tenants/" + tenant + "/subscription", tenant, false},
		{"billing-contact not exempt (HLD owner decides)", "PUT", "/api/v1/tenants/" + tenant + "/billing-contact", tenant, false},
		{"empty tenant", "POST", "/api/v1/tenants//subscription/reactivate", "", false},
		{"notif read", "POST", "/api/v1/notifications/abc-123/read", tenant, true},
		{"notif read uuid + query", "POST", "/api/v1/notifications/0b1f6c2e-1111-4222-8333-444455556666/read?x=1", tenant, true},
		{"notif read-all", "POST", "/api/v1/notifications/read-all", tenant, true},
		{"notif archive", "POST", "/api/v1/notifications/abc_123/archive", tenant, true},
		{"push register", "POST", "/api/v1/push-devices", tenant, true},
		{"push delete", "DELETE", "/api/v1/push-devices/dev-1", tenant, true},
		{"notif read no tenant bound", "POST", "/api/v1/notifications/abc/read", "", false},
		{"notif read wrong method PUT", "PUT", "/api/v1/notifications/abc/read", tenant, false},
		{"notif read wrong method DELETE", "DELETE", "/api/v1/notifications/abc/read", tenant, false},
		{"notif read-all wrong method", "DELETE", "/api/v1/notifications/read-all", tenant, false},
		{"notif read-all PATCH", "PATCH", "/api/v1/notifications/read-all", tenant, false},
		{"push register PUT", "PUT", "/api/v1/push-devices", tenant, false},
		{"push register DELETE", "DELETE", "/api/v1/push-devices", tenant, false},
		{"push delete POST", "POST", "/api/v1/push-devices/dev-1", tenant, false},
		{"push delete PUT", "PUT", "/api/v1/push-devices/dev-1", tenant, false},
		{"push delete without id", "DELETE", "/api/v1/push-devices/", tenant, false},
		{"push delete extra segment", "DELETE", "/api/v1/push-devices/a/b", tenant, false},
		{"push register trailing slash", "POST", "/api/v1/push-devices/", tenant, false},
		{"read-all trailing slash", "POST", "/api/v1/notifications/read-all/", tenant, false},
		{"read-all extra segment", "POST", "/api/v1/notifications/read-all/extra", tenant, false},
		{"read empty id", "POST", "/api/v1/notifications//read", tenant, false},
		{"read extra segments", "POST", "/api/v1/notifications/a/b/read", tenant, false},
		{"read trailing slash", "POST", "/api/v1/notifications/abc/read/", tenant, false},
		{"read extra suffix", "POST", "/api/v1/notifications/abc/read/x", tenant, false},
		{"read dot-dot id", "POST", "/api/v1/notifications/../read", tenant, false},
		{"read dot id", "POST", "/api/v1/notifications/./read", tenant, false},
		{"read encoded slash id", "POST", "/api/v1/notifications/a%2Fb/read", tenant, false},
		{"read encoded dot id", "POST", "/api/v1/notifications/%2e%2e/read", tenant, false},
		{"read backslash id", "POST", "/api/v1/notifications/a\\b/read", tenant, false},
		{"read upper-case route", "POST", "/api/v1/Notifications/abc/read", tenant, false},
		{"notif delete route", "DELETE", "/api/v1/notifications/abc", tenant, false},
		{"notif unarchive not exempt", "POST", "/api/v1/notifications/abc/unarchive", tenant, false},
		{"notif settings PUT not exempt", "PUT", "/api/v1/tenant/notification-settings", tenant, false},
		{"similar prefix", "POST", "/api/v1/notifications-x/abc/read", tenant, false},
		{"similar push prefix", "POST", "/api/v1/push-devices-x", tenant, false},
		{"v2 path", "POST", "/api/v2/push-devices", tenant, false},
		{"notification list GET", "GET", "/api/v1/notifications", tenant, false},
		{"id is read-all/read still id shape", "POST", "/api/v1/notifications/read-all/read", tenant, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, tc.want, policy.ReadOnlyExempt(tc.method, tc.path, tc.tenant))
		})
	}
}

func TestRequestFacts_IsMutation(t *testing.T) {
	t.Parallel()
	for _, m := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		assert.True(t, policy.RequestFacts{Method: m}.IsMutation(), m)
	}
	for _, m := range []string{"GET", "HEAD"} {
		assert.False(t, policy.RequestFacts{Method: m}.IsMutation(), m)
	}
}

func TestRequestFacts_RequiresApproverGate(t *testing.T) {
	t.Parallel()
	assert.True(t, policy.RequestFacts{RequiredDepartmentLevel: policy.LevelApprover}.RequiresApproverGate())
	assert.False(t, policy.RequestFacts{RequiredDepartmentLevel: policy.LevelReviewer}.RequiresApproverGate())
	assert.False(t, policy.RequestFacts{}.RequiresApproverGate())
}

func TestRequestFacts_RequiresTenderACL(t *testing.T) {
	t.Parallel()
	assert.True(t, policy.RequestFacts{TenderID: "t1", TenderRestricted: true}.RequiresTenderACL())
	assert.False(t, policy.RequestFacts{TenderID: "t1", TenderRestricted: false}.RequiresTenderACL(), "unrestricted tender skips the overlay entirely")
	assert.False(t, policy.RequestFacts{TenderID: "", TenderRestricted: true}.RequiresTenderACL(), "not tender-scoped at all")
}

func TestMeetsDepartmentLevel(t *testing.T) {
	t.Parallel()
	m := domain.NewMembershipContext()
	m.Departments = []domain.Department{{DepartmentID: "eng", Level: "reviewer"}}

	assert.True(t, policy.MeetsDepartmentLevel(m, "eng", policy.LevelPreparator), "reviewer exceeds preparator")
	assert.True(t, policy.MeetsDepartmentLevel(m, "eng", policy.LevelReviewer))
	assert.False(t, policy.MeetsDepartmentLevel(m, "eng", policy.LevelApprover), "reviewer does not meet approver")
	assert.False(t, policy.MeetsDepartmentLevel(m, "sales", policy.LevelPreparator), "no membership in that department at all")
}
