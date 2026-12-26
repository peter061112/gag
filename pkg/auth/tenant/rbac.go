package tenant

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/peter061112/gag/pkg/spi"
)

// Action identifies a canonical RBAC action evaluated against a Principal.
type Action string

const (
	ActionReadOwn       Action = "read_own"
	ActionReadCrossUser Action = "read_cross_user"
	ActionApprove       Action = "approve"
	ActionWriteOwn      Action = "write_own"
	ActionManageSystem  Action = "manage_system"
)

// Valid reports whether a is a canonical RBAC Action.
func (a Action) Valid() bool {
	switch a {
	case ActionReadOwn, ActionReadCrossUser, ActionApprove, ActionWriteOwn, ActionManageSystem:
		return true
	default:
		return false
	}
}

// IsMutating reports whether a modifies state or makes governance decisions and
// must therefore be hard-blocked for read-only accounts (global_readonly, shared_token).
func (a Action) IsMutating() bool {
	switch a {
	case ActionWriteOwn, ActionApprove, ActionManageSystem:
		return true
	default:
		return false
	}
}

// Resource describes the target resource being accessed during RBAC evaluation.
type Resource struct {
	OwnerID    string // Canonical "<tenant>:<subject>" of target resource (empty for unscoped/new)
	TenantID   string // Target tenant ID (optional; inferred from OwnerID prefix if empty)
	Domain     string // Domain / AppScope identifier for domain_approver authorization
	BoundScope string // Required bound scope for SharedToken read views
	IsPrivate  bool   // True for private user/tenant resources subject to anti-enumeration 404
	IsUpsert   bool   // True for Upsert/import operations targeting a specific ID (409 on foreign owner)
	Exists     bool   // Indicates whether the target resource ID already exists
}

func (r Resource) effectiveTenantID() string {
	if t := strings.TrimSpace(r.TenantID); t != "" {
		return t
	}
	if idx := strings.IndexByte(r.OwnerID, ':'); idx > 0 {
		return strings.TrimSpace(r.OwnerID[:idx])
	}
	return ""
}

// Decision captures the deterministic outcome of an RBAC policy evaluation.
type Decision struct {
	Allowed    bool
	HTTPStatus int
	ErrorCode  string
	Err        error
}

// DomainAuthorizer optionally customizes domain_approver domain matching.
type DomainAuthorizer func(p spi.Principal, res Resource) bool

// EvaluatorConfig configures an RBAC policy Evaluator.
type EvaluatorConfig struct {
	ExpectedAppScope string
	DomainAuthorizer DomainAuthorizer
}

// Evaluator evaluates Principal roles and credentials against RBAC actions,
// enforcing hard read-only blocks and anti-enumeration 404 / 409 semantics.
type Evaluator struct {
	expectedAppScope string
	domainAuthorizer DomainAuthorizer
}

// NewEvaluator constructs an RBAC policy Evaluator.
func NewEvaluator(cfg EvaluatorConfig) *Evaluator {
	return &Evaluator{
		expectedAppScope: strings.TrimSpace(cfg.ExpectedAppScope),
		domainAuthorizer: cfg.DomainAuthorizer,
	}
}

// Evaluate determines whether p is permitted to perform action on res.
func (e *Evaluator) Evaluate(p spi.Principal, action Action, res Resource) Decision {
	norm := NormalizePrincipal(p)
	if err := ValidatePrincipal(norm); err != nil {
		return Decision{
			Allowed:    false,
			HTTPStatus: http.StatusUnauthorized,
			ErrorCode:  "unauthorized",
			Err:        err,
		}
	}
	if !action.Valid() {
		return Decision{
			Allowed:    false,
			HTTPStatus: http.StatusForbidden,
			ErrorCode:  "forbidden",
			Err:        fmt.Errorf("%w: unknown action %q", ErrForbidden, action),
		}
	}
	if e != nil && e.expectedAppScope != "" && norm.AppScope != e.expectedAppScope {
		return Decision{
			Allowed:    false,
			HTTPStatus: http.StatusForbidden,
			ErrorCode:  "app_scope_mismatch",
			Err:        ErrAppScopeMismatch,
		}
	}

	// 1. Hard read-only block for global_readonly and shared_token on EVERY mutating action.
	if norm.IsReadOnly() && action.IsMutating() {
		return Decision{
			Allowed:    false,
			HTTPStatus: http.StatusForbidden,
			ErrorCode:  "read_only_account",
			Err:        spi.ErrReadOnlyAccount,
		}
	}

	// 2. SharedToken credential/role is strictly bound to its read-only scopes.
	if norm.AuthType == spi.AuthTypeSharedToken || norm.HasRole(spi.RoleSharedToken) {
		return e.evaluateSharedToken(norm, action, res)
	}

	// 3. global_admin has full access across all actions (unless read-only, caught above).
	if norm.HasRole(spi.RoleGlobalAdmin) {
		return Decision{Allowed: true, HTTPStatus: http.StatusOK}
	}

	// 4. global_readonly has own + cross-user read access; all mutations already blocked above.
	if norm.HasRole(spi.RoleGlobalReadOnly) {
		if action == ActionReadOwn || action == ActionReadCrossUser {
			return Decision{Allowed: true, HTTPStatus: http.StatusOK}
		}
		return Decision{
			Allowed:    false,
			HTTPStatus: http.StatusForbidden,
			ErrorCode:  "read_only_account",
			Err:        spi.ErrReadOnlyAccount,
		}
	}

	// 5. domain_approver has domain-scoped read/approve and own-domain write, but NO system management.
	if norm.HasRole(spi.RoleDomainApprover) {
		return e.evaluateDomainApprover(norm, action, res)
	}

	// 6. Standard user: own resources only, anti-enumeration 404 on cross-user access, 409 on foreign Upsert.
	if norm.HasRole(spi.RoleUser) {
		return e.evaluateUser(norm, action, res)
	}

	// Fail-closed for any principal lacking recognized privileges.
	return Decision{
		Allowed:    false,
		HTTPStatus: http.StatusForbidden,
		ErrorCode:  "forbidden",
		Err:        ErrForbidden,
	}
}

func (e *Evaluator) evaluateSharedToken(p spi.Principal, action Action, res Resource) Decision {
	if action.IsMutating() {
		return Decision{
			Allowed:    false,
			HTTPStatus: http.StatusForbidden,
			ErrorCode:  "read_only_account",
			Err:        spi.ErrReadOnlyAccount,
		}
	}
	if len(p.Scopes) == 0 {
		return Decision{
			Allowed:    false,
			HTTPStatus: http.StatusForbidden,
			ErrorCode:  "insufficient_scope",
			Err:        ErrInsufficientScope,
		}
	}
	if targetTenant := res.effectiveTenantID(); targetTenant != "" && targetTenant != p.TenantID {
		if res.IsPrivate {
			return notFoundDecision()
		}
		return Decision{
			Allowed:    false,
			HTTPStatus: http.StatusForbidden,
			ErrorCode:  "forbidden",
			Err:        ErrForbidden,
		}
	}
	if reqScope := strings.TrimSpace(res.BoundScope); reqScope != "" && !p.HasScope(reqScope) {
		return Decision{
			Allowed:    false,
			HTTPStatus: http.StatusForbidden,
			ErrorCode:  "insufficient_scope",
			Err:        ErrInsufficientScope,
		}
	}
	return Decision{Allowed: true, HTTPStatus: http.StatusOK}
}

func (e *Evaluator) evaluateDomainApprover(p spi.Principal, action Action, res Resource) Decision {
	switch action {
	case ActionManageSystem:
		return Decision{
			Allowed:    false,
			HTTPStatus: http.StatusForbidden,
			ErrorCode:  "forbidden",
			Err:        ErrForbidden,
		}
	case ActionReadOwn:
		if res.OwnerID != "" && res.OwnerID != p.OwnerID() {
			if e.isDomainAuthorized(p, res) {
				return Decision{Allowed: true, HTTPStatus: http.StatusOK}
			}
			return notFoundDecision()
		}
		return Decision{Allowed: true, HTTPStatus: http.StatusOK}
	case ActionReadCrossUser:
		if e.isDomainAuthorized(p, res) {
			return Decision{Allowed: true, HTTPStatus: http.StatusOK}
		}
		if res.IsPrivate || res.OwnerID != "" {
			return notFoundDecision()
		}
		return Decision{
			Allowed:    false,
			HTTPStatus: http.StatusForbidden,
			ErrorCode:  "forbidden",
			Err:        ErrForbidden,
		}
	case ActionApprove:
		if e.isDomainAuthorized(p, res) {
			return Decision{Allowed: true, HTTPStatus: http.StatusOK}
		}
		return Decision{
			Allowed:    false,
			HTTPStatus: http.StatusForbidden,
			ErrorCode:  "forbidden",
			Err:        ErrForbidden,
		}
	case ActionWriteOwn:
		if res.OwnerID != "" && res.OwnerID != p.OwnerID() {
			if res.IsUpsert {
				return conflictDecision()
			}
			return notFoundDecision()
		}
		if res.Domain != "" && !e.isDomainAuthorized(p, res) {
			return Decision{
				Allowed:    false,
				HTTPStatus: http.StatusForbidden,
				ErrorCode:  "forbidden",
				Err:        ErrForbidden,
			}
		}
		return Decision{Allowed: true, HTTPStatus: http.StatusOK}
	default:
		return Decision{
			Allowed:    false,
			HTTPStatus: http.StatusForbidden,
			ErrorCode:  "forbidden",
			Err:        ErrForbidden,
		}
	}
}

func (e *Evaluator) isDomainAuthorized(p spi.Principal, res Resource) bool {
	if e != nil && e.domainAuthorizer != nil {
		return e.domainAuthorizer(p, res)
	}
	targetTenant := res.effectiveTenantID()
	if targetTenant != "" && targetTenant != p.TenantID {
		return false
	}
	domain := strings.TrimSpace(res.Domain)
	if domain == "" {
		// Fail closed unless target belongs to caller's tenant and caller has an explicit domain scope or matching owner.
		if res.OwnerID != "" && res.OwnerID == p.OwnerID() {
			return true
		}
		return targetTenant != "" && targetTenant == p.TenantID && p.AppScope != ""
	}
	if p.AppScope != "" && p.AppScope == domain {
		return true
	}
	return p.HasScope("domain:"+domain) || p.HasScope(domain)
}

func (e *Evaluator) evaluateUser(p spi.Principal, action Action, res Resource) Decision {
	switch action {
	case ActionManageSystem:
		return Decision{
			Allowed:    false,
			HTTPStatus: http.StatusForbidden,
			ErrorCode:  "forbidden",
			Err:        ErrForbidden,
		}
	case ActionReadCrossUser:
		// Anti-enumeration 404 for standard users attempting cross-user inspection.
		return notFoundDecision()
	case ActionReadOwn:
		if res.OwnerID != "" && res.OwnerID != p.OwnerID() {
			return notFoundDecision()
		}
		return Decision{Allowed: true, HTTPStatus: http.StatusOK}
	case ActionApprove:
		// Standard users may only approve items they own/control.
		if res.OwnerID == "" || res.OwnerID != p.OwnerID() {
			return notFoundDecision()
		}
		return Decision{Allowed: true, HTTPStatus: http.StatusOK}
	case ActionWriteOwn:
		if res.OwnerID != "" && res.OwnerID != p.OwnerID() {
			if res.IsUpsert {
				return conflictDecision()
			}
			return notFoundDecision()
		}
		return Decision{Allowed: true, HTTPStatus: http.StatusOK}
	default:
		return Decision{
			Allowed:    false,
			HTTPStatus: http.StatusForbidden,
			ErrorCode:  "forbidden",
			Err:        ErrForbidden,
		}
	}
}

func notFoundDecision() Decision {
	return Decision{
		Allowed:    false,
		HTTPStatus: http.StatusNotFound,
		ErrorCode:  "not_found",
		Err:        spi.ErrNotFound,
	}
}

func conflictDecision() Decision {
	return Decision{
		Allowed:    false,
		HTTPStatus: http.StatusConflict,
		ErrorCode:  "conflict",
		Err:        spi.ErrConflict,
	}
}

// CheckOwnership enforces strict single-owner access with anti-enumeration
// spi.ErrNotFound for missing or cross-owner private resources.
func CheckOwnership(p spi.Principal, resourceOwnerID string) error {
	owner := p.OwnerID()
	if owner == "" {
		return ErrMissingPrincipal
	}
	if strings.TrimSpace(resourceOwnerID) == "" || resourceOwnerID != owner {
		return spi.ErrNotFound
	}
	return nil
}

// CheckUpsertOwnership enforces cross-owner Upsert conflict semantics:
// attempting to upsert an ID already occupied by a different owner returns
// spi.ErrConflict without leaking the existing owner identifier.
func CheckUpsertOwnership(p spi.Principal, existingOwnerID string, exists bool) error {
	owner := p.OwnerID()
	if owner == "" {
		return ErrMissingPrincipal
	}
	if exists && existingOwnerID != owner {
		return spi.ErrConflict
	}
	return nil
}
