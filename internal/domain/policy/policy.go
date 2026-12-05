package policy

import (
	"strings"

	"github.com/BCBP-SOLUTIONS-FZC-LLC/iam-authz-enrichment/internal/domain"
)

// Input is everything a base policy predicate needs to decide. It carries no
// behavior of its own — construction and population happen in the usecase
// layer, which is the only layer allowed to talk to caches/sibling services.
type Input struct {
	Subject    string
	Membership domain.MembershipContext
	Request    RequestFacts
}

// hasRole reports whether the subject holds the given tenant-level role.
func hasRole(roles []string, want string) bool {
	for _, r := range roles {
		if r == want {
			return true
		}
	}
	return false
}

// departmentLevel returns the acting subject's effective level in
// departmentID, and whether any membership grants access to it at all.
func departmentLevel(m domain.MembershipContext, departmentID string) (DepartmentLevel, bool) {
	best := DepartmentLevel("")
	found := false
	rank := map[DepartmentLevel]int{LevelPreparator: 1, LevelReviewer: 2, LevelApprover: 3}
	consider := func(level string) {
		l := DepartmentLevel(level)
		if !found || rank[l] > rank[best] {
			best, found = l, true
		}
	}
	for _, d := range m.Departments {
		if d.DepartmentID == departmentID {
			consider(d.Level)
		}
	}
	return best, found
}

// MeetsDepartmentLevel reports whether the subject's effective level in
// departmentID is at least `required`.
func MeetsDepartmentLevel(m domain.MembershipContext, departmentID string, required DepartmentLevel) bool {
	rank := map[DepartmentLevel]int{LevelPreparator: 1, LevelReviewer: 2, LevelApprover: 3}
	level, ok := departmentLevel(m, departmentID)
	if !ok {
		return false
	}
	return rank[level] >= rank[required]
}

// EvaluateBase evaluates the base role/department policy (§3.1 step 3): the
// three HLD-seed predicates keyed by Input.Request.Action, or an
// unconditional Allow for ActionGeneric (the doc's explicit fallback — no
// named base policy restricts requests it doesn't recognize).
func EvaluateBase(in Input) bool {
	switch in.Request.Action {
	case ActionEditTenderSection:
		return in.Request.AssigneeUserID != "" && in.Request.AssigneeUserID == in.Subject
	case ActionOverrideWorkflowAssignee:
		return hasRole(in.Membership.Roles, "tender_admin") ||
			hasRole(in.Membership.Roles, "tenant_admin") ||
			hasRole(in.Membership.Roles, "tenant_owner")
	case ActionManageDepartmentMemberships:
		return hasRole(in.Membership.Roles, "tenant_admin") || hasRole(in.Membership.Roles, "tenant_owner")
	case ActionGeneric:
		return true
	default:
		return true
	}
}

// ViolatesReadOnly reports whether a mutation request against a read-only
// tenant must be denied (§3.1 step 2). Read methods are never affected —
// callers must not call this for GET/HEAD (RequestFacts.IsMutation() gates it).
func ViolatesReadOnly(readOnly bool, mutation bool) bool {
	return readOnly && mutation
}

// Reactivate route (Billing B-P14), split around the tenant segment.
const (
	reactivatePathPrefix = "/api/v1/tenants/"
	reactivatePathSuffix = "/subscription/reactivate"
)

// Notification self-service writes (C-IAM-11, AE-54). They change only the
// caller's own notification state; Notification itself restricts every route
// to rows whose user_id equals x-user-id. The paths carry no tenant.
const (
	notificationsPrefix = "/api/v1/notifications/"
	pushDevicesPath     = "/api/v1/push-devices"
	pushDevicesPrefix   = pushDevicesPath + "/"
)

// notificationSegment reports whether s is a valid ":id" path segment: one
// non-empty segment of letters, digits, '-' or '_' (UUID/ULID shaped). Anything
// else (empty, '.', '..', '%', '\\', '/', ';') fails closed.
func notificationSegment(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '-', c == '_':
		default:
			return false
		}
	}
	return true
}

// notificationWriteExempt matches the five Notification writes by exact method
// and path shape (query already removed).
func notificationWriteExempt(method, path string) bool {
	switch method {
	case "POST":
		if path == pushDevicesPath || path == notificationsPrefix+"read-all" {
			return true
		}
		if rest, ok := strings.CutPrefix(path, notificationsPrefix); ok {
			if id, ok := strings.CutSuffix(rest, "/read"); ok {
				return notificationSegment(id)
			}
			if id, ok := strings.CutSuffix(rest, "/archive"); ok {
				return notificationSegment(id)
			}
		}
	case "DELETE":
		if id, ok := strings.CutPrefix(path, pushDevicesPrefix); ok {
			return notificationSegment(id)
		}
	}
	return false
}

// ReadOnlyExempt reports whether a mutation is exempt from the read-only gate
// (§3.1 step 2, LLD §8.7, AE-52, AE-54). Six requests are: five Notification
// self-service writes (see notificationWriteExempt; no tenant in the path, so
// the token tenant, already the caller's, only has to be resolved) and the
// one below, paying to leave the
// read-only state, Billing's B-P14
// `POST /api/v1/tenants/{tenant}/subscription/reactivate`. Without it a
// cancelled tenant could only come back through support (Billing hand-off
// AZ-1, BL-OQ-30).
//
// The match is exact and fails closed: method POST, the path with any query
// removed, and the path tenant equal to the token's resolved tenant — so a
// read-only tenant can never use the exemption on another tenant's path, and
// a trailing slash, a different case or an encoded variant is not exempt.
// Only the read-only gate is skipped; every later check still runs, and
// Billing still checks its own `subscription.manage` permission, which is what
// limits the route to the owner: AuthZ admits any active member of the tenant.
func ReadOnlyExempt(method, path, tenant string) bool {
	if tenant == "" {
		return false
	}
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	if method != "POST" {
		return notificationWriteExempt(method, path)
	}
	return path == reactivatePathPrefix+tenant+reactivatePathSuffix ||
		notificationWriteExempt(method, path)
}
